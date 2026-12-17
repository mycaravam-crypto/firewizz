#!/usr/bin/env bash
# Direct-versus-proxied benchmark (#5). Loopback only. Needs go, oha, jq and python3.
# Usage: tools/benchmark/run.sh [seconds-per-run] [offered-rate]
# Prints a Markdown table of aggregate results; no payloads are recorded.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
seconds="${1:-10}"
rate="${2:-1000}"
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT

cargo build --release --locked --quiet
go build -o "$work/backend" tools/benchmark/backend.go
cp tools/benchmark/openapi.yaml "$work/"
cat >"$work/firewizz.toml" <<'EOF'
listen = "127.0.0.1:18090"
upstream = "http://127.0.0.1:18091"
policy = "openapi.yaml"
EOF
"$work/backend" 127.0.0.1:18091 &
pids+=($!)

typical='{"name":"widget","quantity":3,"tags":["red","blue"]}'
large="{\"text\":\"$(head -c 65000 /dev/zero | tr '\0' 'a')\"}"
printf '%s' "$typical" >"$work/typical.json"
printf '%s' "$large" >"$work/large.json"
# The largest body the fixed 1 MiB limit admits: 16 string chunks, 1,048,576 bytes.
python3 -c 'import json, sys
chunks = ["a" * 65536] * 15 + ["a" * 65476]
sys.stdout.write(json.dumps({"chunks": chunks}, separators=(",", ":")))' >"$work/max.json"
[[ $(wc -c <"$work/max.json") == 1048576 ]]

wait_for() {
  for _ in $(seq 1 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  return 1
}
wait_for 18091

# name, method, path, body file (or -), offered rate (default: the second argument)
scenarios=(
  "get GET /items/7?verbose=true -"
  "post-typical POST /items typical.json"
  "put-64KiB PUT /documents large.json"
  "put-1MiB PUT /archives max.json 100"
)

load() { # port method path body concurrency [rate]
  local args=(-z "${seconds}s" -c "$5" --disable-keepalive --no-tui --output-format json -m "$2")
  if [[ -n "${6:-}" ]]; then args+=(-q "$6" --latency-correction); fi
  if [[ "$4" != - ]]; then args+=(-T application/json -D "$work/$4"); fi
  oha "${args[@]}" "http://127.0.0.1:$1$3"
}

row() { # label json
  jq -r --arg label "$1" '
    def ms: . * 1000 | . * 100 | round / 100;
    [$label,
     (.summary.requestsPerSec | round),
     (.latencyPercentiles.p50 | ms), (.latencyPercentiles.p95 | ms), (.latencyPercentiles.p99 | ms),
     ((.statusCodeDistribution["200"] // 0) as $ok
      | ([.statusCodeDistribution[]] | add // 0) as $all
      # Requests still in flight when the run ends are not failures.
      | (.errorDistribution | del(.["aborted due to deadline"]) | [.[]] | add // 0) as $errors
      | (($all - $ok + $errors) / (($all + $errors) | if . == 0 then 1 else . end) * 100 | . * 100 | round / 100))]
    | "| " + join(" | ") + " |"' <<<"$2"
}

echo "commit $(git rev-parse --short HEAD), $(rustc --version), $(uname -sr), $(nproc) CPUs, $(awk '/MemTotal/ {print $2/1024 " MiB"}' /proc/meminfo)"
echo "stripped binary: $(wc -c <target/release/firewizz) bytes; ${seconds}s per run; offered rate ${rate}/s; new connection per request"
echo
echo "| run | req/s | p50 ms | p95 ms | p99 ms | non-200 % |"
echo "|---|---:|---:|---:|---:|---:|"
for scenario in "${scenarios[@]}"; do
  read -r name method path body offered <<<"$scenario"
  offered="${offered:-$rate}"
  ./target/release/firewizz serve --config "$work/firewizz.toml" >/dev/null &
  fw=$!
  pids+=("$fw")
  wait_for 18090
  for concurrency in 1 8 32; do
    row "$name c$concurrency direct" "$(load 18091 "$method" "$path" "$body" "$concurrency" "$offered")"
    row "$name c$concurrency proxied" "$(load 18090 "$method" "$path" "$body" "$concurrency" "$offered")"
  done
  row "$name c32 direct, max rate" "$(load 18091 "$method" "$path" "$body" 32)"
  row "$name c32 proxied, max rate" "$(load 18090 "$method" "$path" "$body" 32)"
  echo "| $name peak RSS (VmHWM) | $(awk '/VmHWM/ {print $2 " KiB"}' "/proc/$fw/status") | | | | |"
  kill "$fw"
  wait "$fw" 2>/dev/null || true
done

# Slow clients on a fresh process, so its peak RSS is theirs alone: 32 clients
# (the admission limit) each trickle a maximum-size body over 4 s, inside the
# 5 s body read timeout, all at the same time.
./target/release/firewizz serve --config "$work/firewizz.toml" >/dev/null &
fw=$!
pids+=("$fw")
wait_for 18090
statuses=$(python3 tools/benchmark/slow_clients.py 18090 /archives 32 "$work/max.json" 4)
echo "| put-1MiB 32 slow clients, 4 s each | statuses $statuses | | | | |"
echo "| put-1MiB slow clients peak RSS (VmHWM) | $(awk '/VmHWM/ {print $2 " KiB"}' "/proc/$fw/status") | | | | |"
