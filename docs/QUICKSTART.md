# Quick start

Run Firewizz locally in front of a test backend in about five minutes. This is a development walkthrough on loopback, not a production deployment; see [Docker Compose integration](DOCKER-COMPOSE.md) and [SECURITY.md](SECURITY.md) before routing real traffic.

You need Linux x86-64, [rustup](https://rustup.rs), Python 3 (for the test backend) and curl.

## 1. Build

```sh
git clone https://github.com/mycaravam-crypto/firewizz.git
cd firewizz
cargo build --release --locked
```

rustup installs the pinned toolchain from `rust-toolchain.toml` on first use. The binary is `target/release/firewizz`.

## 2. Write a policy and configuration

Firewizz only forwards requests your OpenAPI 3.0 document describes. Start from the example policy, which declares `/api/health`, `GET` and `DELETE /api/items/{id}`, and `POST /api/items`:

```sh
mkdir quickstart
cp examples/openapi.yaml quickstart/
cat > quickstart/firewizz.toml <<'EOF'
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:9000"
policy = "openapi.yaml"
EOF
```

The policy path is relative to the configuration file. Only `listen`, `upstream`, `policy` and an optional `mode` are accepted.

## 3. Check it offline

```sh
./target/release/firewizz check --config quickstart/firewizz.toml
# policy valid: 4 operations; digest=…
```

`check` never opens a port. If the policy uses something outside the [supported profile](POLICY.md), it exits with code 3 and points to the rejected location with a JSON pointer.

## 4. Start a backend and Firewizz

In one terminal, start a throwaway backend:

```sh
python3 -m http.server 9000 --bind 127.0.0.1
```

In a second terminal, start Firewizz:

```sh
./target/release/firewizz serve --config quickstart/firewizz.toml
```

`serve` runs the same check before binding, so an invalid policy never opens the listener. Events are written to stdout as JSON lines. In another terminal, `./target/release/firewizz health --config quickstart/firewizz.toml` exits 0 once the configured listener accepts connections (the server only binds after loading its policy); otherwise it exits 1. The probe has a fixed 500 ms timeout and maps wildcard listen addresses to loopback.

## 5. Send requests

In a third terminal:

```sh
# Allowed: matches GET /api/items/{id} with its required header and a valid query.
curl -i -H 'X-Tenant: alpha' 'http://127.0.0.1:8080/api/items/7?verbose=true'

# Blocked (400): the required X-Tenant header is missing.
curl -i 'http://127.0.0.1:8080/api/items/7?verbose=true'

# Blocked (400): quantity must be between 1 and 100.
curl -i -X POST -H 'Content-Type: application/json' \
  -d '{"name":"pen","quantity":0}' http://127.0.0.1:8080/api/items

# Blocked (404): undeclared route.
curl -i http://127.0.0.1:8080/admin
```

The allowed request reaches the backend. Python's file server then answers `404 File not found` itself, because it has no such file, and that response is passed through. Blocked requests get a short `request rejected` body from Firewizz and never reach the backend. Unknown routes and undeclared methods both return 404, so clients cannot enumerate routes.

Each request produces one event, for example:

```json
{"schema_version":1,"mode":"enforce","kind":"request","operation":"/api/items/{id}","method":"GET","decision":"block","reason":"invalid_parameter","status":400,…}
```

Events contain the policy's route template and a stable reason code, never raw paths, query values, headers or bodies. The full catalogue is in [PROXY.md](PROXY.md).

## 6. Update the policy without a restart

Edit `quickstart/openapi.yaml`, check it, then send SIGHUP to the running process from another terminal:

```sh
./target/release/firewizz check --config quickstart/firewizz.toml
kill -HUP "$(pgrep -x firewizz)"
```

New requests use the new policy and requests already in progress finish under the old one. Firewizz logs `policy_reloaded` with the previous and new digests. If the policy is invalid, or `listen`, `upstream`, `mode` or `trusted_proxy` changed, it logs `policy_reload_rejected` with a reason code and keeps serving with the active policy; details go to stderr. Write the new policy to a temporary file and rename it into place, so a half-written file is never read. (A half-written file is rejected, but you would have to signal again.)

## 7. Stop

Press Ctrl-C (or send SIGTERM). Firewizz stops accepting connections, drains in-flight requests within a bounded deadline, logs `shutdown`, and exits with code 0.

## Next steps

- Adapt your API's OpenAPI document to the [strict policy profile](POLICY.md). Objects need `additionalProperties: false`; strings, arrays and numbers need explicit bounds unless a supported format or enum bounds them; and application headers your clients send must be declared (standard and browser metadata headers such as `Authorization`, `Accept` or `Origin` are exempt). [Integrating an existing API](INTEGRATION.md) walks through this for a generated spec.
- To try a policy against real traffic without blocking it, set `mode = "observe"`. Every request that fails the policy is then forwarded and logged as `would_block` with its reason; only malformed HTTP and the size and time limits still block. See [PROXY.md](PROXY.md#enforcement-and-observe-mode) for when to switch to enforce.
- Deploy behind your existing TLS terminator with [Docker Compose](DOCKER-COMPOSE.md), and keep the backend reachable only through Firewizz.
- For a container deployment, use the `linux/amd64` release image by its immutable digest from the [release notes](https://github.com/mycaravam-crypto/firewizz/releases): `ghcr.io/mycaravam-crypto/firewizz@sha256:…`. The package must be public for unauthenticated pulls; build from a pinned source commit only for unreleased changes.

Firewizz is in development and not production ready until the M5 security and M6 deployment gates pass.
