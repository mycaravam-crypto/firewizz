# Security boundaries

Status: reviewed for the M5 release gate on 2026-12-17 against the implementation and the evidence linked below ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). The review was done in the project, not by an independent party; it is not an audit or certification.

## Trust model

Clients and their HTTP content are untrusted. Configuration and OpenAPI files are trusted operator-controlled inputs, still validated before use. The TLS terminator and backend are explicitly configured infrastructure; isolate their network paths. Only authorized operators may modify policy or deployment files. The backend remains responsible for identity, authorization, tenant isolation and business invariants.

## Threats and controls

| Risk | Required control | Verification |
|---|---|---|
| Undocumented API access | Unique method/path match; default deny | `denied_requests_never_open_an_upstream_connection`, `compiled_policy_forwards_only_conforming_requests`; zero upstream connections for every denial |
| Invalid or incomplete validation | Strict supported profile; reject unsupported input; fail closed | Policy contract tests; coverage-guided fuzz targets `policy_compile`, `request_body`, `path_query` with independent oracles ([TESTING.md](TESTING.md#coverage-guided-fuzzing)) |
| Divergent HTTP interpretation (request smuggling, parser differentials) | Standard HTTP parser plus a raw pre-check; reject conflicting `Content-Length`/`Transfer-Encoding`, non-origin-form targets, ambiguous path encodings, duplicate JSON keys and invalid Host; one request per connection; forward the validated representation | 26 smuggling vectors in both modes; `pipelined_requests_cannot_ride_behind_a_valid_one`; `invalid_host_headers_are_denied_before_upstream_use`; `raw_http` fuzz target and mutation campaign; [ASP.NET Core differential test](decisions/m5-differential-aspnet.md): 57 cases, no divergence |
| Unintended outbound access | Fixed upstream; local refs only; no client-controlled destinations; Host rewritten to the upstream | Upstream tests; Compose smoke test on internal networks with no published backend port |
| Resource exhaustion | Bounded aggregate work, memory, time and connections | Limit, timeout and saturation tests; [M5 budgets](decisions/m5-budgets.md): peak RSS 93 MiB at 32 concurrent 1 MiB bodies, 46 MiB with 32 slow clients; 128 MiB container limit |
| Policy tampering | Read-only trusted deployment files; digest in events; validated reload and rollback | Reload tests; Compose smoke test (reload variants, rejected reload, rollback to the original digest) |
| Sensitive data leakage | Metadata-only events and generic client errors | Redaction assertions in `valid_request_preserves_target_and_removes_untrusted_transport_headers`; `upstream_failure_returns_generic_bad_gateway` |
| Dependency compromise | Locked dependencies, advisory and license checks, minimal runtime privileges | `cargo deny` in CI; release SBOM and licence notices; non-root, read-only image with all capabilities dropped |
| Logging failure | Bounded queue; explicit failure behavior; no security bypass | `blocked_writer_drops_events_without_blocking_producers`, `writer_failure_is_reported_at_shutdown` |
| Accidental non-enforcement | Blocking by default; observe mode only by explicit configuration, announced at startup and recorded in every event | Mode tests; the observe-mode startup warning in `tests/serve_cli.rs` |
| Missing credentials | Declared `security` enforced as credential presence | `secured_operations_require_and_forward_declared_credentials` |

## Review findings (M5)

- **Fixed: Host ports were not checked** ([#56](https://github.com/mycaravam-crypto/firewizz/pull/56)). `http::Authority` accepts any text after the last colon, so `Host: name:port` was forwarded. Host and the trusted `X-Forwarded-Host` now require a numeric port within range.
- **No divergence with ASP.NET Core.** Everything Firewizz forwards is bound to the same values. ASP.NET Core accepts 26 of the non-canonical forms Firewizz rejects (for example `007`, `True`, case-variant JSON keys, numbers as strings). That confirms the value of strict validation in front of it, and is an integration cost for clients that send such forms.
- **No fuzz or mutation finding in Firewizz.** One oracle error (an optional query treated as required) was fixed in the test.
- **The connection limit is a cheap denial-of-service target** (see residual risks).

## M2 policy boundary

The compiler uses strict, bounded JSON/YAML input, exact request schema keyword admission, local reference expansion and a maintained schema validator. The [supported policy profile](POLICY.md) defines deliberately rejected constructs and parser restrictions. Declared `security` is enforced as credential presence only ([#39](https://github.com/mycaravam-crypto/firewizz/issues/39)); validated requests must still be authenticated and authorized by the backend. A SHA-256 digest identifies the effective local configuration and exact policy bytes; it is not an authenticity proof. The proxy validates the exact representation it forwards (M3), and M5 reviewed differential behavior against ASP.NET Core.

## Invariants

- In blocking mode denied requests never reach the backend.
- An invalid or unsupported policy cannot become active, at startup or on reload. A rejected reload keeps the previous policy; there is never a moment without an active policy. Each request is validated against one policy snapshot.
- Observe mode is explicit, visibly non-enforcing and does not relax hard transport/resource limits.
- Raw request/response data, credentials and client-provided path/query values are never written to events. Use policy route templates; unknown routes get a fixed marker. Client addresses are personal data: events carry one only with `trusted_proxy` set, in the configured form (`truncated` keeps the IPv4 /24 or IPv6 /48 for GDPR-friendly logs). Forwarding headers reach the backend only with that setting, after validation; anything else is stripped. The setting trusts every peer, so the reverse proxy must be Firewizz's only client; otherwise a client that bypasses it could choose the address the backend and the events see.
- No network retrieval of schema references. No CONNECT or protocol upgrades in the initial scope.
- Do not expose the backend directly, even when a firewall instance is unavailable.

## Limitations

Schema validity does not establish safety of arbitrary string contents or user intent. Declared `security` is enforced as credential presence only: a forged or expired token in the right place passes Firewizz, and only the backend can reject it ([#39](https://github.com/mycaravam-crypto/firewizz/issues/39)). In enforce mode, User-Agent and the browser metadata headers listed in [POLICY.md](POLICY.md) are removed before forwarding, so hostile values in them (for example a `${jndi:...}` User-Agent) never reach the backend. Origin, Accept, Accept-Encoding, Authorization, Cookie and Content-Type still reach it, but only in their fixed formats ([POLICY.md](POLICY.md), [#36](https://github.com/mycaravam-crypto/firewizz/issues/36)). A format is not a content check: RFC 6265 allows `${jndi:...}` as a cookie value, and a well-formed bearer token can still be forged. Validating credentials, and any decision based on these headers such as CORS or an Origin-based CSRF check, stays the backend's responsibility ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24), [#26](https://github.com/mycaravam-crypto/firewizz/issues/26)). Fractional JSON numbers are compared after IEEE-754 double rounding, so a value within rounding distance of a `number` bound is judged as the backend's double parser would judge it. Firewizz does not replace application authorization, secure coding, upstream TLS, volumetric protection or incident monitoring. Initial releases do not validate response bodies. Deploy only the documented API subset and test compatibility before enabling blocking.

## Residual risks

Accepted for this release; each needs a control outside Firewizz or a later issue.

| Risk | Why it remains | Mitigation |
|---|---|---|
| Connection-slot exhaustion | 32 inbound connections, each held up to 5 s for the head, 5 s for the body and 15 s for the request. A client that opens 32 slow connections makes Firewizz refuse new ones (`connection_limit`) for that long. | Rate- and connection-limit per client at the TLS terminator, and keep its request buffering and timeouts on. Firewizz has no per-client accounting. |
| Credential validity | Presence only; a forged or expired token passes. | The backend authenticates every request. |
| Backend interpretation | Verified for ASP.NET Core 10 on the listed cases only. | Check the [backend assumptions](decisions/m5-differential-aspnet.md#backend-assumptions) for other frameworks; rerun the differential test after major upgrades. |
| Responses | Streamed unvalidated, within deadlines. | The backend must not leak data in responses; response validation is out of scope. |
| Availability | A single instance and a restart for listener or upstream changes. Firewizz fails closed. | Run more instances behind the terminator if availability matters; never bypass Firewizz. |
| `trusted_proxy` | Trusts every peer. | Firewizz's only client must be the reverse proxy (internal network). |
| Validator and parser dependencies | `jsonschema`, `serde_json`, `hyper` and `httparse` defects would affect decisions. | Pinned versions, `cargo deny` advisories, fuzzing, and regression fixtures for any finding. |
| Volumetric attacks | Out of scope. | Upstream network protection. |

## Dependency audit

`cargo deny check` runs in CI on every pull request and in the release workflow: advisories (RustSec database, no ignored advisories), licences (an allowlist of permissive licences), bans (no wildcard versions) and sources (crates.io only). On 2026-12-17 it reported `advisories ok, bans ok, licenses ok, sources ok` for 130 locked crates. Duplicate versions are reported as warnings. Each release publishes the licence notices of every shipped crate and a CycloneDX SBOM ([RELEASING.md](RELEASING.md)). The fuzz crate (`fuzz/`) and the differential backend (`tools/differential/`) are test tools, never shipped, with their own lockfile or pinned images.

Report suspected vulnerabilities privately through GitHub private vulnerability reporting (Security tab → Report a vulnerability) for this repository. Do not publish sensitive reproduction details in public issues.
