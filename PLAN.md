# Engineering plan

Status: M1 and M2 complete; `serve` integrates the compiled policy with the M3/M4 transport, pending the remaining M3/M4 acceptance criteria. Issues are the source of truth for acceptance and progress.

## Product boundary

Build a lightweight inbound API security gate, not a general-purpose gateway. The first useful increment validates a complete request against an explicit policy and forwards it only after an allow decision.

| Milestone | Outcome | Issue |
|---|---|---|
| M1 | Reproducible Rust build and CI | [#1](https://github.com/mycaravam-crypto/firewizz/issues/1) |
| M2 | Offline policy compiler and strict supported profile | [#2](https://github.com/mycaravam-crypto/firewizz/issues/2) |
| M3 | Fixed-upstream blocking reverse proxy | [#3](https://github.com/mycaravam-crypto/firewizz/issues/3) |
| M4 | Metadata events and explicit observe mode | [#4](https://github.com/mycaravam-crypto/firewizz/issues/4) |
| M5 | Security and resource verification | [#5](https://github.com/mycaravam-crypto/firewizz/issues/5) |
| M6 | Minimal Linux deployment | [#6](https://github.com/mycaravam-crypto/firewizz/issues/6) |
| M7 | Validated policy reload on SIGHUP | [#18](https://github.com/mycaravam-crypto/firewizz/issues/18) |

Complete increments in dependency order. A milestone is done only when its acceptance criteria are demonstrated. Prefer a small working slice over broad partial support.

## Engineering decisions

- Rust stable, edition 2024, one crate and binary. Start with a flat source layout; split on actual responsibility.
- Prefer Hyper 1 and Tokio, with minimal required features, subject to a compatibility spike. Do not write an HTTP parser.
- Use the strict raw input profile and maintained Draft 4 schema validator, as defined in [POLICY.md](docs/POLICY.md). No typed OpenAPI model; audit and release footprint evidence remain quality gates.
- Compile policies before serving. Each compiled policy is immutable. Updates take a validated restart or a SIGHUP reload (M7): the candidate passes the startup check off the request path and is swapped atomically; an invalid candidate is rejected and the active policy stays in force.
- Linux first; delegate public TLS termination to existing infrastructure.
- No shared Wizz library until genuine reuse justifies it. JSONL and command exit codes are sufficient integration boundaries.
- Record trade-offs here or in the relevant issue; do not create an ADR hierarchy without a need.

## Deferred until justified

OpenAPI 3.1, response validation, multipart and streaming bodies, native TLS, HTTP/2, automatic file-watch reload, multiple upstreams, rate limiting, JWT validation, GraphQL, attack signatures, management API, UI, database, distributed state, Kubernetes-specific packaging. No stubs for these.

A new feature needs a concrete use case, security impact assessment, acceptance criteria and evidence that it is preferable to existing infrastructure.

## Deployment usability

The primary installation path is an existing Docker Compose stack: add one Firewizz service, mount two local read-only files, isolate backend networking and change the existing reverse proxy upstream. See [Docker Compose integration](docs/DOCKER-COMPOSE.md). M6 must verify image defaults and configuration so no custom wrapper is required.

## Definition of done

The issue criteria pass; relevant negative and failure-path tests exist; format/lint/build/test checks pass; new dependencies and resource impact are reviewed; documentation accurately describes behavior and limitations. Security findings and unverified assumptions are explicit. No production claim until M5 and M6 are verified.
