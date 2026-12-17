# Firewizz

A small, self-hosted API firewall written in Rust. Firewizz is designed to enforce an explicit OpenAPI request allowlist in front of a REST API. Requests that do not conform to the active policy are rejected before reaching the backend.

**Status:** development, pre-1.0. `firewizz serve` enforces the compiled OpenAPI policy in a fixed-upstream HTTP/1.1 proxy and logs JSONL events. The M5 security and M6 deployment gates have recorded evidence ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5), [#6](https://github.com/mycaravam-crypto/firewizz/issues/6)); no release has been published yet ([#29](https://github.com/mycaravam-crypto/firewizz/issues/29)), and 0.x releases are pre-releases. Read the [limitations](#limitations) and [residual risks](docs/SECURITY.md#residual-risks) before relying on it. This is a request-allowlist reverse proxy, not a general-purpose WAF.

## Goals

- Positive security model: explicitly described operations and valid requests only.
- Small footprint: one headless binary, bounded resources, no database or control plane.
- Deterministic validation, clear rejection reasons and metadata-only operational events.
- Local configuration and policy files; no external service or AI dependency.

## Intended deployment

```text
Client -> TLS terminator -> Firewizz -> private API backend
                              ^
                        OpenAPI policy
```

The backend must not be reachable through a path that bypasses Firewizz. Authentication, authorization and business rules remain the backend's responsibility.

The first release targets HTTP/1.1 REST traffic, OpenAPI 3.0.x and a documented JSON request subset. Unsupported policy constructs must be rejected, not silently ignored.

New here? Follow the [quick start](docs/QUICKSTART.md) to run Firewizz locally in front of a test backend.

## Check a local policy

```sh
cargo run --locked -- check --config examples/firewizz.toml
```

Provide the API's OpenAPI 3.0.x document and the TOML configuration (three required keys). See the [strict supported policy profile](docs/POLICY.md) before adapting an existing contract. The check is offline and reports the compiled operation count and policy digest. No listener is started.

## Serve

```sh
cargo run --locked -- serve --config examples/firewizz.toml
```

`serve` loads and compiles the same configuration and policy as `check`, and only then binds the configured listener. It forwards a request to the fixed upstream only after the complete request passes the policy, and writes one JSONL event per line to stdout (see [PROXY.md](docs/PROXY.md)). SIGTERM or Ctrl-C stops accepting connections and drains in-flight requests within a bounded deadline. SIGHUP reloads the policy without closing the listener: the configuration and policy are checked exactly as at startup, and only a valid policy replaces the active one. A rejected reload keeps the active policy and logs `policy_reload_rejected`. Changes to `listen`, `upstream`, `mode` or `trusted_proxy` still require a restart. Run it behind a TLS terminator and keep the backend unreachable except through Firewizz.

## Development baseline

The pinned Rust toolchain is also the MSRV (see rust-toolchain.toml and Cargo.toml). The first benchmark/build target is x86_64-unknown-linux-gnu; the deployment target will be decided using M5 evidence.

```sh
cargo run --locked -- --help
cargo run --locked -- --version
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked --target x86_64-unknown-linux-gnu
cargo deny check
wc -c < target/x86_64-unknown-linux-gnu/release/firewizz
```

Install cargo-deny separately for the dependency check. CI records the stripped release executable size in its job summary. M1 baseline: 294,720 bytes for x86_64-unknown-linux-gnu with rustc 1.100.1 (CI on ubuntu-24.04, reproduced locally). M2 (offline check with the Draft 4 validator, YAML, TOML and SHA-256): 6,236,488 bytes with the same target and toolchain (CI on ubuntu-24.04). With `serve` (Hyper and Tokio linked in): 6,906,536 bytes, measured locally; 7,175,464 bytes after the drop-in protections (#33, #36, #37, #39). CI fails above the 8,000,000-byte budget; latency and memory budgets and the first direct-versus-proxied benchmark are in [m5-budgets.md](docs/decisions/m5-budgets.md). Where the size goes and the options for reducing it are in the [footprint investigation](docs/decisions/m5-footprint.md). Most of the increase comes from the schema validator's regex and Unicode dependencies; reducing it is tracked under the M5 footprint budget ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Release uses LTO, one codegen unit and stripping; panics unwind, so a panic ends only the connection it happened on ([#3](https://github.com/mycaravam-crypto/firewizz/issues/3), see [ARCHITECTURE.md](docs/ARCHITECTURE.md#errors)).

| Exit code | Meaning |
|---|---|
| 0 | Success (help/version, check, no arguments, or serve stopped by a signal) |
| 1 | Runtime failure (for example the listener cannot be bound, or events could not be written) |
| 2 | Invalid CLI arguments |
| 3 | Invalid or unreadable configuration or policy |

Help, version, check success and serve events go to stdout; errors and configuration warnings go to stderr.

## Limitations

- **Not supported** (requests or policies using them are rejected, not passed through): OpenAPI 3.1, multipart and streaming request bodies, compressed request bodies, protocol upgrades and CONNECT, HTTP/2, more than one upstream.
- **Not provided:** native TLS (use a TLS terminator), response validation, authentication beyond credential presence, rate limiting and per-client connection limits, attack signatures, a management API or UI.
- **Single instance:** policy changes reload without dropping connections (SIGHUP), but listener, upstream, mode and trusted-proxy changes need a restart. Firewizz fails closed; never route around it.
- **Fixed limits:** 32 concurrent connections, 1 MiB bodies, fixed timeouts ([PROXY.md](docs/PROXY.md#initial-fixed-limits)). Slow clients can occupy all 32 connections; limit connections per client at the TLS terminator.
- **Strict input:** clients must send canonical values (for example `true`, not `True`). Run observe mode first.

Deferred features and the reasons are in [PLAN.md](PLAN.md#deferred-until-justified); accepted risks are in [SECURITY.md](docs/SECURITY.md#residual-risks).

## Documentation

- [Quick start](docs/QUICKSTART.md)
- [Engineering plan and scope](PLAN.md)
- [Architecture and runtime contract](docs/ARCHITECTURE.md)
- [Strict OpenAPI policy and offline check](docs/POLICY.md)
- [Integrating an existing API](docs/INTEGRATION.md)
- [Docker Compose integration (planned)](docs/DOCKER-COMPOSE.md)
- [Security boundaries and threat model](docs/SECURITY.md)
- [Verification and release criteria](docs/TESTING.md)
- [Engineering instructions](AGENTS.md)
- [Versioning and releases](docs/RELEASING.md)
- [Implementation backlog](https://github.com/mycaravam-crypto/firewizz/issues)

## License

Apache-2.0. See [LICENSE](LICENSE).
