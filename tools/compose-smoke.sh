#!/usr/bin/env bash
# Runs the real serve command and mounted policy. Never substitutes a test policy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../deploy"
export COMPOSE_PROJECT_NAME="firewizz-smoke-$$"
# Mount a scratch copy so the reload checks never modify the checked-in fixture.
FIREWIZZ_FILES=$(mktemp -d)
export FIREWIZZ_FILES
cp firewizz.toml openapi.yaml "$FIREWIZZ_FILES/"
# The container user must read the files, and list the directory when it is mounted.
chmod 755 "$FIREWIZZ_FILES"
chmod 644 "$FIREWIZZ_FILES"/*
cleanup() {
  status=$?
  if [[ "$status" != 0 ]]; then docker compose logs --no-color >&2 || true; fi
  docker compose down --volumes --remove-orphans || true
  rm -rf "$FIREWIZZ_FILES"
  exit "$status"
}
trap cleanup EXIT
docker compose config --quiet
if [[ -n "${FIREWIZZ_IMAGE:-}" ]]; then
  # Test the supplied release image as-is; do not rebuild it from this checkout.
  docker image inspect "$FIREWIZZ_IMAGE" >/dev/null
else
  docker compose build firewizz
fi
docker compose run --rm --no-deps firewizz check
docker compose up -d
for _ in $(seq 1 30); do
  id=$(docker compose ps -q firewizz)
  if [[ -n "$id" && "$(docker inspect --format '{{.State.Health.Status}}' "$id")" == healthy ]]; then break; fi
  sleep 1
done
[[ -n "$id" && "$(docker inspect --format '{{.State.Health.Status}}' "$id")" == healthy ]]
# The edge terminates TLS with a certificate from Caddy's local CA. Trust only
# that CA, so every request below is verified TLS: client -> TLS -> Firewizz -> API.
url=https://localhost:18443
# The port is published on IPv4 loopback only.
pin=localhost:18443:127.0.0.1
ca="$FIREWIZZ_FILES/edge-root.crt"
ready=0
for _ in $(seq 1 30); do
  if docker compose exec -T edge cat /data/caddy/pki/authorities/local/root.crt >"$ca" 2>/dev/null &&
    curl --silent --fail --max-time 2 --resolve "$pin" --cacert "$ca" "$url/health" >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
[[ "$ready" == 1 ]] || { docker compose logs; exit 1; }
code() { curl --silent --show-error --max-time 20 --resolve "$pin" --cacert "$ca" --output /dev/null --write-out '%{http_code}' "$@"; }
# Without the local CA the certificate is refused: no fallback to unverified TLS.
if curl --silent --max-time 5 --resolve "$pin" --output /dev/null "$url/health"; then
  echo "edge certificate accepted without the local CA" >&2
  exit 1
fi
# The edge publishes only its TLS port.
if curl --silent --max-time 5 --output /dev/null http://127.0.0.1:18080/health; then
  echo "plaintext HTTP reachable on the host" >&2
  exit 1
fi
[[ "$(code -H 'Content-Type: application/json' --data '{"name":"ok"}' "$url/items")" == 200 ]]
before=$(docker compose logs --no-color api | grep -c 'received POST')
[[ "$before" == 1 ]]
[[ "$(code -H 'Content-Type: application/json' --data '{"name":""}' "$url/items")" == 400 ]]
[[ "$(code "$url/unknown")" == 404 ]]
after=$(docker compose logs --no-color api | grep -c 'received POST')
[[ "$before" == "$after" ]]

# Trusted proxy setting (docs/PROXY.md, #38): Caddy's own values reach the API,
# values a client tries to inject do not, proxy-chain metadata is removed, and
# Firewizz logs the client truncated to its /24.
spoof=203.0.113.9
[[ "$(code -H "X-Forwarded-For: $spoof" -H "X-Real-IP: $spoof" \
  -H "Forwarded: for=$spoof" "$url/health")" == 200 ]]
seen=$(docker compose logs --no-color --no-log-prefix api | grep '^received GET ' | tail -n 1)
seen=${seen#received GET }
client=$(jq -r '."X-Forwarded-For"' <<<"$seen")
[[ "$client" =~ ^[0-9]+(\.[0-9]+){3}$ ]]
[[ "$client" != "$spoof" ]]
[[ "$(jq -r '."X-Forwarded-Proto"' <<<"$seen")" == https ]]
[[ "$(jq -r '."X-Forwarded-Host"' <<<"$seen")" == localhost:18443 ]]
for header in X-Forwarded-Port X-Real-IP Forwarded Via; do
  [[ "$(jq -r --arg h "$header" '.[$h]' <<<"$seen")" == null ]]
done
truncated="${client%.*}.0"
[[ "$truncated" != "$client" ]]
for _ in $(seq 1 10); do
  logged=$(docker compose logs --no-color --no-log-prefix firewizz |
    jq -Rr 'fromjson? | select(.kind == "request" and .operation == "/health") | .client' |
    tail -n 1)
  [[ "$logged" == "$truncated" ]] && break
  sleep 1
done
[[ "$logged" == "$truncated" ]]
events=$(docker compose logs --no-color firewizz)
if grep -qF -e "\"$client\"" -e "$spoof" <<<"$events"; then
  echo "full or spoofed client address logged" >&2
  exit 1
fi
# Neither the API nor Firewizz may publish host ports.
for service in api firewizz; do
  id=$(docker compose ps -q "$service")
  [[ -n "$id" ]]
  [[ "$(docker inspect --format '{{len .HostConfig.PortBindings}}' "$id")" == 0 ]]
done
id=$(docker compose ps -q firewizz)
[[ "$(docker inspect --format '{{.Config.User}}' "$id")" == "65532:65532" ]]
[[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$id")" == true ]]
# Distroless image (#6): no shell to run in it.
image=$(docker inspect --format '{{.Config.Image}}' "$id")
if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  echo "the firewizz image contains a shell" >&2
  exit 1
fi

# SIGHUP policy reload through the documented bind mounts (docs/DOCKER-COMPOSE.md).
reloads() {
  docker compose logs --no-color --no-log-prefix firewizz |
    jq -Rc 'fromjson? | select(.kind == "policy_reloaded" or .kind == "policy_reload_rejected")'
}
# Prints the event that answers one SIGHUP.
reload() {
  local before all
  before=$(reloads | wc -l)
  docker compose kill -s HUP firewizz >/dev/null
  for _ in $(seq 1 30); do
    all=$(reloads)
    if (( $(wc -l <<<"$all") > before )) && [[ -n "$all" ]]; then
      tail -n 1 <<<"$all"
      return
    fi
    sleep 1
  done
  echo "no reload event" >&2
  return 1
}
field() { jq -r ".$1" <<<"$2"; }
posts() { docker compose logs --no-color api | grep -c 'received POST' || true; }
valid_post() { code -H 'Content-Type: application/json' --data '{"name":"ok"}' "$url/items"; }
original="$FIREWIZZ_FILES/original.yaml"
cp openapi.yaml "$original"
# The same fixture without the POST operation.
health_only="$FIREWIZZ_FILES/health-only.yaml"
sed '/^  \/items:/,$d' openapi.yaml >"$health_only"
grep -q '^  /health:' "$health_only"
if grep -q 'items' "$health_only"; then echo "fixture still declares /items" >&2; exit 1; fi
initial=$(docker compose logs --no-color --no-log-prefix firewizz |
  jq -Rr 'fromjson? | select(.kind == "ready") | .policy_digest')
[[ ${#initial} == 64 ]]

# 1. Single-file mount, file overwritten in place (same inode): the reload sees it.
cat "$health_only" >"$FIREWIZZ_FILES/openapi.yaml"
event=$(reload)
[[ "$(field kind "$event")" == policy_reloaded ]]
[[ "$(field previous_digest "$event")" == "$initial" ]]
reduced=$(field policy_digest "$event")
[[ "$reduced" != "$initial" ]]
before=$(posts)
[[ "$(valid_post)" == 404 ]]
[[ "$(posts)" == "$before" ]]

# 2. Single-file mount, file renamed into place (new inode): the container keeps
# the old inode, so the reload recompiles the policy it already has.
cp "$original" "$FIREWIZZ_FILES/openapi.yaml.new"
mv "$FIREWIZZ_FILES/openapi.yaml.new" "$FIREWIZZ_FILES/openapi.yaml"
event=$(reload)
[[ "$(field kind "$event")" == policy_reloaded ]]
[[ "$(field policy_digest "$event")" == "$reduced" ]]
[[ "$(valid_post)" == 404 ]]

# 3. An invalid policy is rejected and the active policy stays in force.
printf 'openapi: 3.1.0\n' >"$FIREWIZZ_FILES/openapi.yaml.new"
docker compose -f compose.yaml -f compose.directory-mount.yaml up -d --no-deps --force-recreate firewizz
# The recreated container mounts the directory and sees the original policy again.
for _ in $(seq 1 30); do
  if [[ "$(code "$url/health")" == 200 ]]; then break; fi
  sleep 1
done
[[ "$(valid_post)" == 200 ]]
mv "$FIREWIZZ_FILES/openapi.yaml.new" "$FIREWIZZ_FILES/openapi.yaml"
event=$(reload)
[[ "$(field kind "$event")" == policy_reload_rejected ]]
[[ "$(field reason "$event")" == invalid_policy ]]
[[ "$(field policy_digest "$event")" == "$initial" ]]
[[ "$(valid_post)" == 200 ]]
# Still serving the active policy, so still healthy (#31).
docker compose exec -T firewizz firewizz health

# 4. Directory mount, file renamed into place: the reload sees it.
cp "$health_only" "$FIREWIZZ_FILES/openapi.yaml.new"
mv "$FIREWIZZ_FILES/openapi.yaml.new" "$FIREWIZZ_FILES/openapi.yaml"
event=$(reload)
[[ "$(field kind "$event")" == policy_reloaded ]]
[[ "$(field previous_digest "$event")" == "$initial" ]]
[[ "$(field policy_digest "$event")" == "$reduced" ]]
before=$(posts)
[[ "$(valid_post)" == 404 ]]
[[ "$(posts)" == "$before" ]]

# 5. Roll back: restore the previous validated policy. The event's digest
# confirms that the original policy is live again, and the operation is back.
cp "$original" "$FIREWIZZ_FILES/openapi.yaml.new"
mv "$FIREWIZZ_FILES/openapi.yaml.new" "$FIREWIZZ_FILES/openapi.yaml"
event=$(reload)
[[ "$(field kind "$event")" == policy_reloaded ]]
[[ "$(field previous_digest "$event")" == "$reduced" ]]
[[ "$(field policy_digest "$event")" == "$initial" ]]
[[ "$(valid_post)" == 200 ]]
docker compose stop api
[[ "$(code "$url/health")" == 502 ]]
# A backend outage is not a Firewizz readiness failure.
docker compose exec -T firewizz firewizz health
docker compose stop firewizz
# Capture first: with pipefail, grep -q could SIGPIPE the log writer.
events=$(docker compose logs --no-color firewizz)
grep -q '"kind":"shutdown"' <<<"$events"
echo "Compose smoke checks passed"
