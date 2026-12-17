#!/usr/bin/env bash
# Differential test against ASP.NET Core (#5). Loopback only; needs docker,
# python3 and the Rust toolchain. Builds the ASP.NET backend image (pinned
# .NET 10 images), starts it on 127.0.0.1:18100 and Firewizz (enforce mode,
# examples/openapi.yaml) on 127.0.0.1:18101, then runs tools/differential/run.py.
# Usage: tools/differential/run.sh [--markdown]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
work=$(mktemp -d)
container="firewizz-diff-$$"
fw=""
cleanup() {
  [[ -n "$fw" ]] && kill "$fw" 2>/dev/null || true
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker build --quiet --tag firewizz-diff-aspnet tools/differential/aspnet >/dev/null
docker run --detach --rm --name "$container" --publish 127.0.0.1:18100:8080 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true firewizz-diff-aspnet >/dev/null
cargo build --release --locked --quiet
cp examples/openapi.yaml "$work/"
cat >"$work/firewizz.toml" <<'TOML'
listen = "127.0.0.1:18101"
upstream = "http://127.0.0.1:18100"
policy = "openapi.yaml"
TOML
./target/release/firewizz serve --config "$work/firewizz.toml" >/dev/null &
fw=$!

ready() { curl --silent --fail --max-time 1 --output /dev/null "$@"; }
for _ in $(seq 1 60); do
  if ready http://127.0.0.1:18100/api/health && ready http://127.0.0.1:18101/api/health; then break; fi
  sleep 1
done
ready http://127.0.0.1:18100/api/health
ready http://127.0.0.1:18101/api/health
python3 tools/differential/run.py 18101 18100 "$@"
