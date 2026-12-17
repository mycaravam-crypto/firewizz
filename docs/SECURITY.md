# Security boundaries

Status: initial threat model, not an audit or certification.

## Trust model

Clients and their HTTP content are untrusted. Configuration and OpenAPI files are trusted operator-controlled inputs, still validated before use. The TLS terminator and backend are explicitly configured infrastructure; isolate their network paths. Only authorized operators may modify policy or deployment files. The backend remains responsible for identity, authorization, tenant isolation and business invariants.

## Threats and controls

| Risk | Required control | Verification |
|---|---|---|
| Undocumented API access | Unique method/path match; default deny | Negative contract and recording-backend tests |
| Invalid or incomplete validation | Strict supported profile; reject unsupported input; fail closed | Policy and request fixtures |
| Divergent HTTP interpretation (request smuggling, parser differentials) | Standard HTTP parser; reject conflicting `Content-Length`/`Transfer-Encoding`, non-origin-form targets, ambiguous path encodings and duplicate JSON keys; forward the validated representation | Transport integration tests; differential tests against representative backends |
| Unintended outbound access | Fixed upstream; local refs only; no client-controlled destinations | Network isolation tests |
| Resource exhaustion | Bounded aggregate work, memory, time and connections | Concurrent-limit and slow-client tests |
| Policy tampering | Read-only trusted deployment files; digest in events; validated rollback | Deployment smoke tests |
| Sensitive data leakage | Metadata-only events and generic client errors | Redaction tests |
| Dependency compromise | Locked dependencies, advisory and license checks, minimal runtime privileges | CI and release evidence |
| Logging failure | Bounded queue; explicit failure behavior; no security bypass | Fault-injection tests |
| Accidental non-enforcement | Blocking by default; observe mode only by explicit configuration, announced at startup and recorded in every event | Mode tests and startup output checks |

## M2 policy boundary

The compiler uses strict, bounded JSON/YAML input, exact request schema keyword admission, local reference expansion and a maintained schema validator. The [supported policy profile](POLICY.md) defines deliberately rejected constructs and parser restrictions. Authentication declarations are advisory only; validated requests must still be authorized by the backend. A SHA-256 digest identifies the effective local configuration and exact policy bytes; it is not an authenticity proof. M3 must validate the exact representation it forwards and M5 must review differential behavior against a named backend framework.

## Invariants

- In blocking mode denied requests never reach the backend.
- An invalid or unsupported policy cannot become active, at startup or on reload. A rejected reload keeps the previous policy; there is never a moment without an active policy. Each request is validated against one policy snapshot.
- Observe mode is explicit, visibly non-enforcing and does not relax hard transport/resource limits.
- Raw request/response data, credentials and client-provided path/query values are never written to events. Use policy route templates; unknown routes get a fixed marker. Client addresses are personal data: events carry one only with `trusted_proxy` set, in the configured form (`truncated` keeps the IPv4 /24 or IPv6 /48 for GDPR-friendly logs). Forwarding headers reach the backend only with that setting, after validation; anything else is stripped. The setting trusts every peer, so the reverse proxy must be Firewizz's only client; otherwise a client that bypasses it could choose the address the backend and the events see.
- No network retrieval of schema references. No CONNECT or protocol upgrades in the initial scope.
- Do not expose the backend directly, even when a firewall instance is unavailable.

## Limitations

Schema validity does not establish safety of arbitrary string contents or user intent. Declared `security` is enforced as credential presence only: a forged or expired token in the right place passes Firewizz, and only the backend can reject it ([#39](https://github.com/mycaravam-crypto/firewizz/issues/39)). In enforce mode, User-Agent and the browser metadata headers listed in [POLICY.md](POLICY.md) are removed before forwarding, so hostile values in them (for example a `${jndi:...}` User-Agent) never reach the backend. Origin, Accept, Accept-Encoding, Authorization, Cookie and Content-Type still reach it, but only in their fixed formats ([POLICY.md](POLICY.md), [#36](https://github.com/mycaravam-crypto/firewizz/issues/36)). A format is not a content check: RFC 6265 allows `${jndi:...}` as a cookie value, and a well-formed bearer token can still be forged. Validating credentials, and any decision based on these headers such as CORS or an Origin-based CSRF check, stays the backend's responsibility ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24), [#26](https://github.com/mycaravam-crypto/firewizz/issues/26)). Fractional JSON numbers are compared after IEEE-754 double rounding, so a value within rounding distance of a `number` bound is judged as the backend's double parser would judge it. Firewizz does not replace application authorization, secure coding, upstream TLS, volumetric protection or incident monitoring. Initial releases do not validate response bodies. Deploy only the documented API subset and test compatibility before enabling blocking.

Report suspected vulnerabilities privately through GitHub private vulnerability reporting (Security tab → Report a vulnerability) for this repository. Do not publish sensitive reproduction details in public issues.
