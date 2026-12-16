#!/usr/bin/env bash
# Requires the integrated real serve command. Never substitutes a test policy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../deploy"
export COMPOSE_PROJECT_NAME="firewizz-smoke-$$"
cleanup() { docker compose down --volumes --remove-orphans; }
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
[[ "$(code -H 'Content-Type: application/json' --data '{"name":""}' "$url/items")" == 400 ]]
[[ "$(code "$url/unknown")" == 404 ]]
after=$(docker compose logs --no-color api | grep -c 'received POST')
[[ "$before" == "$after" ]]
docker compose stop api
[[ "$(code "$url/health")" == 502 ]]
docker compose stop firewizz
docker compose logs --no-color firewizz | grep -q '"kind":"shutdown"'
echo "Compose smoke checks passed"
