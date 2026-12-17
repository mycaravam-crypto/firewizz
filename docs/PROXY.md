# Reverse proxy and operational events

Status: development. `firewizz serve` runs this transport with the compiled M2 policy (`enforcement::CompiledPolicy`), the configured mode and the real policy digest. This document describes the implementation, not a production-ready release.

## Request lifecycle

1. Admit one HTTP/1.1 request per connection. Bound the raw header size and read deadline.
2. Use the same pinned httparse parser as Hyper to inspect raw framing before Hyper can normalize duplicate Content-Length or combined Transfer-Encoding/Content-Length. Require CRLF and reject obsolete folding. Replay all original bytes unchanged into Hyper. Keep-alive is disabled so a second request cannot bypass pre-admission.
3. Accept origin-form targets only; reject unsupported methods, ambiguous paths, unsupported encodings, trailers and upgrades. Expect is rejected before the body is polled.
4. Buffer the complete request within the body limit. Strip hop-by-hop and connection-nominated headers, reject nominations of framing/security fields, apply the [trusted proxy setting](#trusted-proxy-setting), set Host to the fixed upstream and reframe with the exact body length.
5. The mandatory RequestPolicy interface validates this representation. The gate independently verifies that an allowed operation matches the method and path. In enforcement mode, only an explicit allow can open an upstream connection. Internal failures deny.
6. Connect only to the configured HTTP service authority. No retries, redirects, client-selected destination or alternate upstream.
7. Stream the unvalidated response with absolute and idle deadlines. Close interrupted responses; strip hop-by-hop response headers and omit trailers.
8. Emit metadata-only JSONL events independently of forwarding.

The extra header preflight is justified by the upstream library's [HTTP/1 parser behavior](https://github.com/hyperium/hyper/blob/v1.12.0/src/proto/h1/role.rs): it can collapse duplicate equal lengths and remove Content-Length when transfer encoding is present. We do not implement a separate HTTP grammar; use the same maintained parser and a narrow raw framing check. Real loopback tests are required to establish agreement.

## Initial fixed limits

| Resource | Default |
|---|---:|
| Concurrent inbound connections (and at most one upstream each) | 32 |
| Header bytes / count | 16 KiB / 64 |
| Path / full request target | 2,048 / 4,096 bytes |
| Buffered request body | 1 MiB |
| Header / body read timeout | 5 s / 5 s |
| Request and upstream response deadline | 15 s |
| Upstream connect timeout | 3 s |
| Response body idle timeout | 5 s |
| Shutdown drain deadline | 5 s |
| Event queue | 1,024 records |

One request per client connection and one upstream connection per forwarded request are intentional first-slice constraints. No pool or automatic retry; measure the effect before introducing connection reuse. The maximum number of upstream connections is bounded by the inbound admission limit. M5 must establish representative footprint and latency budgets; these are provisional limits, not measured performance claims. The policy compiler must also bound synchronous validation work.

## Enforcement and observe mode

Enforce is the default mode and forwards a request only after an explicit allow from the policy. Observe mode is a deliberate non-enforcing choice for a first deployment ([#28](https://github.com/mycaravam-crypto/firewizz/issues/28)): every policy violation is forwarded unchanged and logged as `would_block` with the reason enforce would have given. That covers unknown routes, undeclared methods, invalid parameters and media types, malformed or duplicate-key JSON, unsafe body strings, missing or unexpected bodies, body schema violations, policy-side size limits and inconsistent policy results (`policy_failure`). The event's status is the upstream's.

The transport checks run before the policy and block in both modes: invalid framing (duplicate or conflicting `Content-Length`/`Transfer-Encoding`, bare LF), a missing or invalid Host, absolute-form or non-canonical targets, unsupported methods (`CONNECT`, `TRACE`), `Content-Encoding` other than identity, `Expect`, the size and time limits below, and the connection limit. Observe mode therefore forwards only well-framed HTTP within the limits, so it protects the backend at least as well as no Firewizz. An invalid policy still prevents startup. A valid Host is exactly one header holding a non-empty host without userinfo and an optional port of 1 to 5 digits up to 65535; an empty port (`host:`) is rejected as well, and a repeated Host is `invalid_framing`. The client's Host is never forwarded: the upstream receives the configured authority.

Switch to enforce once the `would_block` events are gone or explained. Over a period that covers every client flow (at least one access-token lifetime and every scheduled job), count them per method, operation and reason:

```sh
docker compose logs --no-log-prefix firewizz \
  | jq -Rr 'fromjson? | select(.decision == "would_block") | [.method, .operation, .reason] | @tsv' \
  | sort | uniq -c
```

An empty result means enforce would have blocked none of that traffic. Unknown routes are logged as `unmatched` with the method only, never the path; find the path in the reverse proxy's access log at the same time. Fix each finding in the client or in the backend's spec, reload the policy, and repeat. Changing `mode` needs a restart.

Only the policy-defined operation template is logged; unknown or inconsistent operations use unmatched. Operations that declare `security` must carry one of the declared credential combinations, otherwise `missing_credentials` ([POLICY.md](POLICY.md), [#39](https://github.com/mycaravam-crypto/firewizz/issues/39)); credential values are never logged, and their validity remains the backend's responsibility. The upstream Host is rewritten to the configured authority. Browser metadata headers (Referer, Accept-Language, Sec-Fetch-* and the others listed in [POLICY.md](POLICY.md)) and User-Agent are admitted but removed before forwarding in enforce mode; observe mode forwards them unchanged so it never alters what the backend receives. Origin, Accept and Accept-Encoding are forwarded for CORS and content negotiation ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24), [#26](https://github.com/mycaravam-crypto/firewizz/issues/26) A1). Forwarded infrastructure headers must match the fixed formats in [POLICY.md](POLICY.md); a mismatch is the policy reason `invalid_header` (`would_block` in observe mode) ([#36](https://github.com/mycaravam-crypto/firewizz/issues/36)). OpenAPI cookie parameters are validated against their schemas; enforce mode forwards only cookies declared by the matched operation, as parameters or `apiKey` security schemes, and strips every other cookie, while observe mode preserves the original Cookie header. `firewizz check` lists the forwarded cookie names and, for a policy that declares security but no cookies, warns that every cookie is stripped. Declare session or refresh-token cookies as `in: cookie` parameters or `apiKey` cookie schemes on the operations that read them. Use a private backend network and never configure a bypass.

## Trusted proxy setting

Firewizz runs behind a reverse proxy that terminates TLS ([#38](https://github.com/mycaravam-crypto/firewizz/issues/38), part of [#26](https://github.com/mycaravam-crypto/firewizz/issues/26) A4). The proxy is its only client, so the backend and Firewizz's events see the real client only through the proxy's forwarding headers. One setting controls this:

```toml
trusted_proxy = "truncated"  # or "full"; unset by default
```

| Header | `trusted_proxy` unset (default) | `trusted_proxy` set |
|---|---|---|
| X-Forwarded-For | Removed | At most one line of 1–16 comma-separated IP addresses (no ports or brackets); forwarded as `a, b` |
| X-Forwarded-Proto | Removed | At most one, exactly `http` or `https`; forwarded |
| X-Forwarded-Host | Removed | At most one valid authority without userinfo, port as for Host; forwarded lowercased |
| Forwarded, X-Real-IP, Via, any other X-Forwarded-* | Removed | Removed |

With the setting, a header that breaks these rules is denied with invalid_forwarding (400) before any upstream use, in both modes: it is a transport check, and it means the proxy is misconfigured. Request events gain `client`: the last `X-Forwarded-For` address, which is the one the proxy itself saw, so a value a client prepends never becomes the identifier. `"full"` logs it unchanged; `"truncated"` keeps the IPv4 /24 or the IPv6 /48 (`203.0.113.9` becomes `203.0.113.0`), for logs that must not hold full addresses. The backend always receives the full value. The field is omitted when the setting is unset or the header is absent or invalid. The proxy or fail2ban can then rate-limit or ban by `client` using Firewizz's decisions.

Firewizz does not check where a connection comes from: the setting trusts every peer. Keep the reverse proxy its only client (an internal network shared only with the proxy, no published port), and have the proxy overwrite, not append to, client-supplied `X-Forwarded-*` values. Caddy's default `reverse_proxy` does both; [INTEGRATION.md](INTEGRATION.md#reverse-proxy-and-client-addresses) has the nginx equivalent. The policy cannot declare these headers and treats the forwarded ones as infrastructure. Changing `trusted_proxy` needs a restart.

## Rejection behavior

| Reason codes | HTTP behavior |
|---|---|
| unknown_route, method_not_allowed | 404 (uniform to avoid route enumeration) |
| invalid_request, invalid_framing, invalid_host, invalid_forwarding, unsupported_method, invalid_parameter, invalid_header, invalid_json, unsafe_string, body_schema_violation, validation_limit | 400 |
| missing_credentials | 401 (what the backend would answer, so client login and refresh flows keep working) |
| request_timeout | 408 |
| request_too_large | 413 (the fixed limit, or an operation's schema-derived limit, see [POLICY.md](POLICY.md#per-operation-limits)) |
| uri_too_long | 414 |
| invalid_media_type, unsupported_encoding | 415 |
| unsupported_expectation | 417 |
| headers_too_large | 431 |
| policy_failure | 500 |
| upstream_unavailable | 502 |
| upstream_timeout | 504 |
| connection_limit, transport_failure | Connection may close before a response |
| response_interrupted | Truncate/close an already started response |

Reject bodies are generic or empty for pre-admission errors. A connection is closed after every request, including denial with unread data. No implicit HEAD or CORS preflight allow; these methods require a matching operation.

## Event schema v1

One JSON object per line, serialized by serde_json. Every record carries schema_version, UTC timestamp, mode and the policy digest. Request records carry a process-local generated request_id, method (null for unsupported methods), operation template or unmatched, decision (allow/block/would_block), reason, HTTP status, duration_ms (to response headers), optional upstream_failure, with `trusted_proxy` set the client address in the configured form (`client`, see [trusted proxy setting](#trusted-proxy-setting)), and, on forwarded requests, metadata_headers: the browser metadata header names present (removed in enforce, forwarded and only reported in observe). Before switching to enforce, check that the backend reads none of the reported headers. Transport events report stable codes and the request ID where available; response interruption is reported separately after headers.

Startup includes the application version and an explicit observe-mode warning. Ready, shutdown and dropped_events records share the same mode/digest context. No raw paths, query values, headers, payloads, credentials or validation excerpts are persisted, and client addresses only as described under [trusted proxy setting](#trusted-proxy-setting). Log output is intended for stdout; [Logwizz](https://github.com/mycaravam-crypto/logwizz) can consume collected JSONL without a runtime dependency.

The policy_digest of a request record, and of a response_interrupted transport record, is the digest of the policy snapshot that decided that request, even if a reload happened while it was in flight. Other records carry the policy active when they were emitted. SIGHUP reloads add two kinds of record. policy_reloaded carries the new digest, previous_digest and the new policy's operation count. policy_reload_rejected carries the still-active digest and one stable reason: config_unreadable, policy_unreadable, invalid_config, invalid_policy, restart_required (listen, upstream, mode or trusted_proxy changed) or reload_failure. Rejection details go to stderr only, the same text `check` prints.

The writer uses a bounded nonblocking queue. Full or failed queues drop and count records rather than stall traffic. When output is writable, emit changed drop counts periodically and a final count on shutdown. A permanently blocked writer is not allowed to delay process exit beyond the caller's bounded finish deadline. Writer failure is visible through EventStats/finish; the eventual CLI must report a failed or incomplete flush separately.

## Verification and integration gate

Unit tests exercise mode decisions, inconsistent policy results, header checks, raw framing, event format and writer backpressure/failure. Loopback integration fixtures exercise valid forwarding, full chunked-body validation/reframing, zero upstream connections for denials, malformed requests, observe boundaries, limits, timeouts, upstream failure and response interruption.

Transport edge cases use a test-only FixturePolicy. The compiled example policy is exercised separately over loopback: conforming requests are forwarded, every denial opens zero upstream connections, and observe mode forwards every policy violation (including an empty `{}` body to an operation without one) while transport violations still open no upstream connection. Process tests check that `serve` exits with code 3 before binding when the policy is invalid, exits with code 1 when the listener cannot be bound, and stops cleanly on SIGTERM with startup, ready, request, shutdown and dropped_events records. Reload tests ([#18](https://github.com/mycaravam-crypto/firewizz/issues/18)) send a real SIGHUP to `serve` and check that a valid policy applies on the same listener, that a removed operation opens no upstream connection, and that an invalid policy or a mode change is rejected while serving continues. In-process tests check that an in-flight request keeps its starting policy, that triggers during a compile coalesce into one follow-up, and that shutdown is not delayed by an unfinished compile.
Forwarding tests check, over loopback with the compiled policy, that by default all forwarding metadata is removed and events carry no client; that with the setting the three headers reach the backend normalized while other forwarding metadata is removed; that events carry the full or truncated client for allowed and denied requests; and that malformed headers are denied without upstream use, even in observe mode, without logging their values. The Compose smoke test checks the setting with a real Caddy: Caddy's client address reaches the API, a client's injected values do not, and the event carries the truncated address.

Remaining before release ([#3](https://github.com/mycaravam-crypto/firewizz/issues/3), [#4](https://github.com/mycaravam-crypto/firewizz/issues/4)):
- a benchmark of the one-request-per-connection decision;
- the M5/M6 production-readiness gates.

No production traffic should be routed to this draft.
