# Deployment verification

Development fixture, not a released image. The container runs `firewizz serve` with the mounted policy; no permissive test policy is used.

Run on Linux x86-64 with Docker Compose (2.24 or later, for `!override`), curl and jq:

```sh
bash tools/compose-smoke.sh
```

The fixture builds a locked release, checks the mounted policy offline, starts an isolated backend, waits for the Firewizz healthcheck (`firewizz health`, [#31](https://github.com/mycaravam-crypto/firewizz/issues/31)) before starting a loopback-only Caddy proxy, probes a declared health operation, verifies allowed and denied requests, checks the backend POST count, checks the trusted proxy setting (Caddy's client address reaches the API; client-injected `X-Forwarded-For`, `X-Real-IP` and `Forwarded` values do not; Firewizz logs the client truncated to its /24 and never in full), tests SIGHUP policy reload through the bind mounts, and tests backend outage and shutdown. Firewizz stays healthy after a rejected reload and during the backend outage. The reload checks run against a scratch copy of the mounted files, so the checked-in fixture is never modified. With the single-file mounts of `compose.yaml`, an in-place overwrite is reloaded, and a file renamed into place is not seen: the reload recompiles the policy already active. An invalid policy is rejected and the active policy stays in force. With the directory mount of `compose.directory-mount.yaml`, a file renamed into place is reloaded. Removing an operation by reload stops it reaching the backend. Port 18080 must be free. CI runs the same script in the compose-smoke job on every pull request and push to main. Cleanup removes only the generated Compose project. Local HTTP is intentional; production TLS remains at the existing terminator.

The image currently uses glibc and Debian slim as a development candidate, not the final scratch/distroless decision. Image tags are development references, not verified digest pins. M5 must compare libc/footprint before choosing the final base. The final image needs generated third-party notices, SBOM, digest-pinned bases, measured resource limits and a verified release entrypoint. No public admin endpoint is introduced.

Firewizz readiness is `firewizz health`: one TCP connect to the configured listen address (an unspecified address is reached through loopback) with a fixed one-second timeout. `serve` binds only after the policy validates, so a connection means the policy is loaded. It sends no HTTP request, needs no shell or admin port, and reads only the configuration, so a broken policy edit that a reload rejected does not mark the running server unhealthy. Exit codes: 0 ready, 1 not listening, 2 usage error, 3 invalid configuration. End-to-end readiness is still a declared API health operation through the proxy; `firewizz health` does not check the backend. The offline check verifies the policy, not availability. The smoke fixture does not establish production readiness or full network isolation; verify the real deployment separately.

## Benchmark evidence (M5)

Use the integrated binary and the same representative backend for direct and proxied runs. Record exact commit, lockfile, compiler, host/kernel, CPU, memory, payload, offered request rate, concurrency, error rate and keep-alive behavior. Use an open-loop load generator such as wrk2; report p50/p95/p99, throughput, peak RSS and stripped binary size. Compare identical workloads and report proxied minus direct latency. Exercise small, typical and near-limit bodies, concurrency 1/8/32, slow clients and saturated connections. Retain raw aggregate results, not request payloads or credentials.

The fixture backend is for smoke testing only, not a performance baseline. Numeric release budgets remain unset until measurements exist. Fuzzing and real-backend parser differential verification remain separate M5 tasks.

## Additional resilience evidence

The transport suite now includes connection saturation and bounded shutdown tests using the existing loopback fixture. These do not replace real-policy tests. The Compose smoke test also inspects host port bindings, numeric runtime user and read-only root filesystem. The compose-smoke CI job executes these checks against the built container.
