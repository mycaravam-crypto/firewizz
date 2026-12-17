# Architecture

Status: proposed, to be verified by implementation and tests.

## Runtime

A single process loads typed configuration and compiles a local OpenAPI policy before opening the listener. For each request:

1. HTTP transport enforces framing, connection, header and time limits.
2. Resolve a unique policy operation from the method and path.
3. Validate parameters, media type and the entire bounded body.
4. Produce a typed allow or deny decision.
5. On allow, forward to the fixed configured upstream; on deny, return a bounded generic error without opening a request to the upstream.
6. Emit minimal structured metadata.

Use the same validated representation for forwarding; do not introduce interpretation differences through rewriting. Preserve valid end-to-end semantics, remove hop-by-hop fields and handle trusted proxy metadata explicitly: only with `trusted_proxy` set are the reverse proxy's validated forwarding headers passed on (see [PROXY.md](PROXY.md#trusted-proxy-setting)). Do not follow upstream redirects automatically. Connection reuse is bounded; no automatic request retries. Accept only origin-form request targets. Request bodies are read completely and validated before any upstream connection is used; how a chunked client body is forwarded (for example re-framed with an explicit length) is an M3 decision covered by tests.

Suggested modules (create only when needed): main, config, proxy, policy, validate, event. The policy core does not depend on networking. Each compiled policy is immutable and shared across requests; a validated reload replaces it atomically, and every request uses the one snapshot it started with. No database or remote policy service.

## Initial supported policy profile

OpenAPI 3.0.x in YAML or JSON; locally resolved document references with bounded expansion. The exact supported subset, bounds and compiler behavior are defined in [POLICY.md](POLICY.md). At minimum the initial profile must explicitly define method/path, required and optional scalar parameters, JSON media types, required bodies, types, enums, object closure, numeric/string/array bounds and format behavior. Unsupported serialization styles, schema keywords or combinations that affect validation must fail policy compilation. Reject ambiguous routes and unresolved references. Do not reinterpret OpenAPI 3.0 schemas as another dialect without verified conversion. Note that OpenAPI 3.0 allows additional object properties by default, so object closure must be explicit in the policy, and `pattern` uses ECMA-262 regular expressions, which differ from Rust regex engines; untranslatable patterns fail compilation.

The profile may be narrower than ordinary OpenAPI. Document the distinction between contract conformance and extra Firewizz restrictions. Unknown query parameters are denied; protocol-required and infrastructure headers are handled separately from explicitly validated application headers. Define the allowed header policy, duplicate parameter handling and path interpretation (percent-encoding including encoded `/`, dot segments, empty segments, trailing slash, case) in M2/M3 tests; prefer rejection over normalization so Firewizz and the backend cannot disagree. JSON bodies with duplicate object keys, invalid UTF-8 or trailing data are rejected, because parsers resolve them differently. Policy documents get the same treatment: duplicate keys are a compile error and YAML aliases/anchors are disabled. Authentication declarations do not imply authentication enforcement; backend ownership must be explicit.

No compressed request bodies, multipart, upgrades or tunnels initially. Reject unsupported features rather than passing uninspected data. Response validation is deferred; responses still need bounded transport lifetime and safe streaming.

## Configuration and lifecycle

One local TOML configuration file: listener, fixed upstream, policy path, optional mode and optional trusted proxy setting. M2 validates these keys; initial policy limits are fixed. Blocking is default. An explicit observe mode (M4) may forward policy violations but never overrides transport safety or invalid startup policy. A validated restart or a SIGHUP reload activates a changed policy; deployment rollback restores the previous validated file and binary. The reload ([#18](https://github.com/mycaravam-crypto/firewizz/issues/18)) re-runs the startup check on the blocking pool, so the compile stays off the request path, and replaces the policy for requests that start afterwards. An invalid policy, or a change to listener, upstream, mode or the trusted proxy setting, is rejected, and the active policy stays in force. Reloads never run concurrently: triggers during a compile coalesce into one follow-up. Shutdown stops reloading, and an unfinished compile is abandoned after a bounded wait.

CLI: help/version, offline `firewizz check [--config <path>]` and `firewizz serve [--config <path>]`, which runs the same check before binding and on each SIGHUP. Invalid startup exits nonzero; graceful shutdown stops acceptance and drains within a bounded deadline.

## Errors

Use standard HTTP status semantics: 404 unknown route, 405 unsupported method (with appropriate Allow header), 400 invalid request, 415 unsupported media type, 413 oversized body, 502/504 upstream failure/timeout. Define consistent handling for other limits (for example 408, 411, 414, 431) and internal failures (500, never forwarded). Distinguishing 404 from 405 and sending `Allow` discloses which routes exist to unauthenticated clients; M3 therefore answers both unknown routes and undeclared methods with a uniform 404 (see [PROXY.md](PROXY.md#rejection-behavior)). After a denial with unread body data, close the connection instead of draining unbounded input. External errors contain no input values or schema excerpts. An internal validation failure is not an allow decision.

Panic strategy ([#3](https://github.com/mycaravam-crypto/firewizz/issues/3)): the release profile keeps the default `panic = "unwind"`. Every connection runs in its own task, so a panic while deciding or relaying one request ends that connection only, releases its admission permit, and never forwards the request; the listener and other connections keep serving (`a_policy_panic_ends_only_its_own_connection`). Shared state is never locked across code that can panic. `panic = "abort"` would save about 7% of the binary ([footprint investigation](decisions/m5-footprint.md)) but turn any such bug into a full outage, so it is not used. Panics are still bugs: compiling and validation are covered by the mutation campaigns, which fail on any panic.

## Resource envelope

Bound header/body size, policy file size, reference expansion, schema complexity, concurrent requests, connection pool, validation work, read/write deadlines and event queue. Account for aggregate memory, not just per-request limits. M5 sets numeric release budgets from reproducible measurements; no unmeasured performance promises.

## Implementation detail

See [reverse proxy and operational events](PROXY.md) for the M3/M4 draft's request lifecycle, limits, reason codes, and integration gates.
