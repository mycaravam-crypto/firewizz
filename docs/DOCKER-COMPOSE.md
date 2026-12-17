# Docker Compose integration

This guide describes the local Compose integration fixture and the intended deployment contract. The release image and final M6 verification remain pending.

## Add one service to an existing stack

Keep your existing TLS proxy and API. Insert Firewizz between them:

```text
Before: Client -> existing TLS proxy -> api:8080
After:  Client -> existing TLS proxy -> firewizz:8080 -> api:8080
```

No application code changes, database, extra public port or additional proxy. Protect API routes only; retain existing UI routes. One instance protects one fixed upstream.

### 1. Supply the policy

Place the following files alongside your existing compose.yaml:

```text
firewizz/
  firewizz.toml
  openapi.yaml
```

Use the API's existing OpenAPI 3.0.x specification. The supported strict profile must be checked before activation; ordinary OpenAPI documents may contain unsupported or overly permissive schemas. Initially only the supported REST/JSON subset is in scope.

M2 TOML configuration, validated by `firewizz check`:

```toml
listen = "0.0.0.0:8080"
upstream = "http://api:8080"
policy = "/etc/firewizz/openapi.yaml"
# The reverse proxy is Firewizz's only client; log client addresses truncated.
trusted_proxy = "truncated"
```

`trusted_proxy` lets the reverse proxy's `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` reach the API, so the backend sees the real client address, and adds the client to Firewizz's request events (`"full"` or `"truncated"`). It trusts whoever reaches Firewizz, so keep the reverse proxy its only client: only the proxy and Firewizz on the internal `firewall` network, and no published Firewizz port. Without the key, all forwarding headers are removed and events carry no client. See the [trusted proxy setting](PROXY.md#trusted-proxy-setting).

Blocking is the default. M3 defines transport limits. Do not include secrets in the policy. See [the supported OpenAPI profile](POLICY.md).

### 2. Extend compose.yaml

Illustrative fragment, not a standalone Compose file. Merge with existing service definitions, retaining their image, environment, storage and required private networks. Set FIREWIZZ_IMAGE to the digest reference from the [release notes](https://github.com/mycaravam-crypto/firewizz/releases), for example `ghcr.io/mycaravam-crypto/firewizz@sha256:…`. Releases before 1.0.0 are development pre-releases.

```yaml
services:
  firewizz:
    image: ${FIREWIZZ_IMAGE:?set a verified release image}
    volumes:
      - ./firewizz/firewizz.toml:/etc/firewizz/firewizz.toml:ro
      - ./firewizz/openapi.yaml:/etc/firewizz/openapi.yaml:ro
    networks: [firewall, protected]
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "firewizz", "health"]
      interval: 5s
      timeout: 1s
      retries: 12
      start_period: 5s
    # Peak RSS stays under 96 MiB at 32 concurrent maximum-size bodies (M5,
    # docs/decisions/m5-budgets.md); connection and body limits are fixed.
    mem_limit: 128m

  api:
    networks: [protected]
    # Remove published API ports and edge network membership.

  reverse-proxy:
    depends_on:
      firewizz:
        condition: service_healthy
    networks: [edge, firewall]
    # Retain existing public TLS ports and its existing network.

networks:
  edge: {}
  firewall:
    internal: true
  protected:
    internal: true
```

The planned non-root image supplies its entrypoint and default config path. M6 must verify that no command override is required. Compose service names provide DNS; localhost is not the backend.

Firewizz joins only internal networks: it is reachable from the proxy and reaches the API, but has no outbound internet access, so a compromised or misconfigured instance cannot call out. `edge` stands for the proxy's existing public network. Keep necessary database networks private. An internal network can affect backend outbound dependencies; assess these explicitly. Do not attach the public proxy to protected or Firewizz to edge, publish the API port or configure a direct-backend fallback. Docker networks are not per-container authorization: limit protected network membership to trusted services. Host administrators remain trusted.

### 3. Change the existing API route

Example for an existing Caddy site (replace only the API handler):

```caddyfile
handle /api/* {
    reverse_proxy firewizz:8080
}
```

Preserve the path and query; include any exact /api route if your application uses it. Keep existing TLS, non-API routes and authentication. Do not strip the path unless the policy and backend intentionally use that representation. Caddy's default `reverse_proxy` already sets what the [trusted proxy setting](PROXY.md#trusted-proxy-setting) expects; [INTEGRATION.md](INTEGRATION.md#reverse-proxy-and-client-addresses) has the Caddy and nginx details. For Nginx or Traefik, likewise change the existing API upstream to firewizz:8080.

### 4. Validate and start (after M6)

- Set FIREWIZZ_IMAGE in the Compose environment to the digest reference of a release.
- Run `docker compose config --quiet`.
- Run the offline policy check with the same mounted files: `docker compose run --rm --no-deps firewizz check`. The release image's entrypoint and default config path make this work without a command override.
- Run `docker compose up -d` and inspect `docker compose logs firewizz`.
- Wait for `docker compose ps` to report Firewizz as healthy. The image healthcheck runs `firewizz health`, which validates the mounted config and performs a 500 ms TCP connect to the configured listener (mapping wildcard addresses to loopback). It does not read the policy: `serve` binds only after the policy validates, and a policy edit that a reload rejected leaves the running server healthy on its active policy. It does not check the backend either. The probe opens no HTTP/admin endpoint and requires no shell. The reverse proxy uses `depends_on: condition: service_healthy`.
- Send known valid and invalid requests via the existing TLS endpoint; verify denied requests never reach the backend. Verify application authorization and absence of direct backend exposure.

### Policy updates

Validate offline, replace the trusted policy file and run `docker compose up -d --force-recreate firewizz` to pick up replaced bind mounts. Check the active policy digest and repeat smoke tests. Roll back by restoring the previous validated policy and verified image and recreating. Never bypass the firewall on failure. A single instance may briefly interrupt availability.

To update the policy without interrupting availability, send SIGHUP instead of recreating: `docker compose kill -s HUP firewizz`. Then confirm a `policy_reloaded` event with the expected digest in `docker compose logs firewizz`. A `policy_reload_rejected` event means the previous policy is still active. Changes to `listen`, `upstream`, `mode` or `trusted_proxy` are rejected on reload and still need a recreate.

With the single-file bind mounts shown above, the container keeps seeing the file's original inode. If the host replaces the policy by renaming a new file into place, as many editors and deployment tools do, the container does not see the change, and a reload compiles the old policy again. Check the digest in the `policy_reloaded` event. For SIGHUP reloads, either overwrite the file in place (a partially written file is rejected; signal again once it is complete), or mount the directory instead (`./firewizz:/etc/firewizz:ro`) and rename new files into it. The Compose smoke test (`tools/compose-smoke.sh`) checks each of these cases: in-place overwrite and rename with single-file mounts, and rename with a directory mount.

## Local development without an existing proxy

For local tests only, publish Firewizz on a loopback-bound port (for example 127.0.0.1:8080:8080), keeping the API unpublished. Do not expose plaintext HTTP publicly; production requires a TLS terminator.

## Release requirements

M6 verifies the non-root image, working example policy/config, exact CLI and image reference, resource settings, Compose example, readiness, rollback, and allowed/denied/outage smoke tests. Keep the primary integration to one new service, two read-only files, private backend networking and one existing routing change.
