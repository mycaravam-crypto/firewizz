# Deployment verification

Development fixture. By default it builds the image from the checkout; with `FIREWIZZ_IMAGE` set it tests that image as-is, as the release workflow does. The container runs `firewizz serve` with the mounted policy; no permissive test policy is used.

Run on Linux x86-64 with Docker Compose (2.24 or later, for `!override`), curl and jq:

```sh
bash tools/compose-smoke.sh
```

The fixture builds a locked release, checks the mounted policy offline, starts an isolated backend and a loopback-only Caddy TLS terminator, probes a declared health operation, verifies allowed and denied requests, checks the backend POST count, checks the trusted proxy setting (Caddy's client address reaches the API; client-injected `X-Forwarded-For`, `X-Real-IP` and `Forwarded` values do not; Firewizz logs the client truncated to its /24 and never in full), tests SIGHUP policy reload through the bind mounts, and tests backend outage and shutdown. It waits for the Firewizz healthcheck before using the proxy, and checks that `firewizz health` still succeeds after a rejected reload and during the backend outage. The reload checks run against a scratch copy of the mounted files, so the checked-in fixture is never modified. With the single-file mounts of `compose.yaml`, an in-place overwrite is reloaded, and a file renamed into place is not seen: the reload recompiles the policy already active. An invalid policy is rejected and the active policy stays in force. With the directory mount of `compose.directory-mount.yaml`, a file renamed into place is reloaded. Removing an operation by reload stops it reaching the backend, and restoring the previous file rolls it back: the `policy_reloaded` event reports the original digest again and the operation is served. Port 18443 must be free. CI runs the same script in the compose-smoke job on every pull request and push to main. Cleanup removes only the generated Compose project. Every request goes through verified TLS: Caddy issues a `localhost` certificate from its own local CA (`tls internal`), the test trusts exactly that CA, checks that the certificate is refused without it and that no plaintext port is published, and checks that the API sees `X-Forwarded-Proto: https`. Caddy to Firewizz and Firewizz to the API stay plain HTTP on internal Compose networks. A production deployment keeps its existing certificates at its existing terminator.

The release image uses glibc on Debian slim with a digest-pinned base and carries the generated third-party licence notices. The final base (scratch or distroless, glibc or musl) remains an M5/M6 decision based on footprint data; an SBOM and measured resource limits are still outstanding. No public admin endpoint is introduced.

Firewizz readiness is `firewizz health` ([#31](https://github.com/mycaravam-crypto/firewizz/issues/31)): it reads only the configuration and connects to the listener, which `serve` binds only after the policy validates. End-to-end readiness, including the backend, is a declared API health operation through the proxy, not the offline check. The offline check verifies the policy, not availability. The smoke fixture does not establish production readiness or full network isolation; verify the real deployment separately.

## Benchmark evidence (M5)

Use the integrated binary and the same representative backend for direct and proxied runs. Record exact commit, lockfile, compiler, host/kernel, CPU, memory, payload, offered request rate, concurrency, error rate and keep-alive behavior. Use an open-loop load generator such as wrk2; report p50/p95/p99, throughput, peak RSS and stripped binary size. Compare identical workloads and report proxied minus direct latency. Exercise small, typical and near-limit bodies, concurrency 1/8/32, slow clients and saturated connections. Retain raw aggregate results, not request payloads or credentials.

The fixture backend is for smoke testing only, not a performance baseline. `tools/benchmark/run.sh` implements this protocol on loopback with its own backend and policy; the first results and the release budgets are in [m5-budgets.md](decisions/m5-budgets.md). Slow-client and saturation behavior is covered by the loopback tests rather than the benchmark. Fuzzing and real-backend parser differential verification remain separate M5 tasks.

## Additional resilience evidence

The transport suite now includes connection saturation and bounded shutdown tests using the existing loopback fixture. These do not replace real-policy tests. The Compose smoke test also inspects host port bindings, numeric runtime user and read-only root filesystem. The compose-smoke CI job executes these checks against the built container.
