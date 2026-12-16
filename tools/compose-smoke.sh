#!/usr/bin/env bash
# Runs the real serve command and mounted policy. Never substitutes a test policy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../deploy"
export COMPOSE_PROJECT_NAME="firewizz-smoke-$$"
cleanup() {
  status=$?
  if [[ "$status" != 0 ]]; then docker compose logs --no-color >&2 || true; fi
  docker compose down --volumes --remove-orphans || true
  exit "$status"
}
trap cleanup EXIT
docker compose config --quiet
docker compose build firewizz
docker compose run --rm --no-deps firewizz check
docker compose up -d
url=http://127.0.0.1:18080
ready=0
for _ in $(seq 1 30); do
  if curl --silent --fail --max-time 2 "$url/health" >/dev/null; then ready=1; break; fi
  sleep 1
done
[[ "$ready" == 1 ]] || { docker compose logs; exit 1; }
code() { curl --silent --show-error --max-time 20 --output /dev/null --write-out '%{http_code}' "$@"; }
[[ "$(code -H 'Content-Type: application/json' --data '{"name":"ok"}' "$url/items")" == 200 ]]
before=$(docker compose logs --no-color api | grep -c 'received POST')
[[ "$before" == 1 ]]
[[ "$(code -H 'Content-Type: application/json' --data '{"name":""}' "$url/items")" == 400 ]]
[[ "$(code "$url/unknown")" == 404 ]]
after=$(docker compose logs --no-color api | grep -c 'received POST')
[[ "$before" == "$after" ]]
# Neither the API nor Firewizz may publish host ports.
for service in api firewizz; do
  id=$(docker compose ps -q "$service")
  [[ -n "$id" ]]
  [[ "$(docker inspect --format '{{len .HostConfig.PortBindings}}' "$id")" == 0 ]]
done
id=$(docker compose ps -q firewizz)
[[ "$(docker inspect --format '{{.Config.User}}' "$id")" == "65532:65532" ]]
[[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$id")" == true ]]
docker compose stop api
[[ "$(code "$url/health")" == 502 ]]
docker compose stop firewizz
# Capture first: with pipefail, grep -q could SIGPIPE the log writer.
events=$(docker compose logs --no-color firewizz)
grep -q '"kind":"shutdown"' <<<"$events"
echo "Compose smoke checks passed"
