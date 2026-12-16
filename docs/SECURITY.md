# Security boundaries

Status: initial threat model, not an audit or certification.

## Trust model

Clients and their HTTP content are untrusted. Configuration and OpenAPI files are trusted operator-controlled inputs, still validated before use. The TLS terminator and backend are explicitly configured infrastructure; isolate their network paths. Only authorized operators may modify policy or deployment files. The backend remains responsible for identity, authorization, tenant isolation and business invariants.

## Threats and controls

| Risk | Required control | Verification |
|---|---|---|
| Undocumented API access | Unique method/path match; default deny | Negative contract and recording-backend tests |
| Invalid or incomplete validation | Strict supported profile; reject unsupported input; fail closed | Policy and request fixtures |
| Divergent HTTP interpretation | Standard HTTP parser; reject ambiguous inputs; consistent forwarding | Transport integration tests |
| Unintended outbound access | Fixed upstream; local refs only; no client-controlled destinations | Network isolation tests |
| Resource exhaustion | Bounded aggregate work, memory, time and connections | Concurrent-limit and slow-client tests |
| Policy tampering | Read-only trusted deployment files; digest in events; validated rollback | Deployment smoke tests |
| Sensitive data leakage | Metadata-only events and generic client errors | Redaction tests |
| Dependency compromise | Locked dependencies, advisory and license checks, minimal runtime privileges | CI and release evidence |
| Logging failure | Bounded queue; explicit failure behavior; no security bypass | Fault-injection tests |

## Invariants

- In blocking mode denied requests never reach the backend.
- An invalid or unsupported policy cannot become active.
- Observe mode is explicit, visibly non-enforcing and does not relax hard transport/resource limits.
- Raw request/response data, credentials and client-provided path/query values are never written to events. Use policy route templates; unknown routes get a fixed marker.
- No network retrieval of schema references. No CONNECT or protocol upgrades in the initial scope.
- Do not expose the backend directly, even when a firewall instance is unavailable.

## Limitations

Schema validity does not establish safety of arbitrary string contents or user intent. Firewizz does not replace application authorization, secure coding, upstream TLS, volumetric protection or incident monitoring. Initial releases do not validate response bodies. Deploy only the documented API subset and test compatibility before enabling blocking.

Report suspected vulnerabilities privately through the repository's private vulnerability reporting channel if enabled; otherwise contact the maintainer privately. Do not publish sensitive reproduction details in public issues.
