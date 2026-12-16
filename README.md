# Firewizz

A small, self-hosted API firewall written in Rust. Firewizz is designed to enforce an explicit OpenAPI request allowlist in front of a REST API. Requests that do not conform to the active policy are rejected before reaching the backend.

**Status:** design and initial backlog only. No executable or security enforcement is available yet.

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

## Documentation

- [Engineering plan and scope](PLAN.md)
- [Architecture and runtime contract](docs/ARCHITECTURE.md)
- [Security boundaries and threat model](docs/SECURITY.md)
- [Verification and release criteria](docs/TESTING.md)
- [Engineering instructions](AGENTS.md)
- [Implementation backlog](https://github.com/mycaravam-crypto/firewizz/issues)

## License

Apache-2.0. See [LICENSE](LICENSE).
