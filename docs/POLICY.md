# Strict OpenAPI request policy

Status: M2 implemented and verified in CI ([#2](https://github.com/mycaravam-crypto/firewizz/issues/2)). The offline compiler and check command do not start a network listener; `firewizz serve` enforces the same compiled policy (see [PROXY.md](PROXY.md)). The M5/M6 release gates are still required.

Firewizz intentionally implements a strict subset of OpenAPI 3.0.x, not a general OpenAPI validator. The compiler refuses unsupported request-relevant features rather than interpreting them permissively. Adapt your actual backend contract to the supported profile and verify parser consistency before enabling enforcement.

## Run the offline check

```sh
cargo run --locked -- check --config examples/firewizz.toml
# Installed binary (default configuration path):
firewizz check
# Or an explicitly selected file:
firewizz check --config ./firewizz/firewizz.toml
```

A successful check reports the operation count and 64-character SHA-256 digest. It does not open a port, contact the backend or retrieve any references. Exit codes: 0 success, 2 invalid command usage, 3 invalid/unreadable config or policy. Help/version remain unchanged. Configuration and policy errors go to stderr; compile errors contain a JSON pointer to the rejected contract location. Path items and operations compile independently, so `check` and a rejected `serve` start print one `error: invalid policy: <pointer>: <message>` line per error, ordered by path and then method, up to 100 lines followed by `error: invalid policy: N more errors omitted`. Document-wide errors (OpenAPI version, `info`, `servers`, `components`, top-level `security`, `$ref` targets, route syntax and ambiguity, the 512-operation limit and the shared schema-complexity budget) stop compilation where they occur. A rejected SIGHUP reload logs one line: the first error and how many more were found. A policy with any error is rejected; nothing is served from a partially compiled policy. Parse errors do not echo the input.

## Configuration

Three required keys; all others are rejected except the explicit optional mode and trusted_proxy.

```toml
listen = "0.0.0.0:8080"
upstream = "http://api:8080"
policy = "openapi.yaml"
# mode = "enforce"  # default; "observe" is an explicit M4 deployment choice
# trusted_proxy = "truncated"  # or "full"; default: unset; see PROXY.md
```

The listener is a numeric IP socket address with nonzero port. The upstream is a fixed HTTP service name or IPv4 address with an explicit nonzero port, no credentials, query or base path. TLS terminates outside Firewizz. Relative policy paths resolve relative to the config file, not the current working directory. Absolute paths are permitted for container mounts. `trusted_proxy` is `"full"` or `"truncated"`; any other value is rejected. Only trusted, local regular files are accepted. M3 transport limits use fixed initial defaults; no unused limit settings are introduced in M2.

Digest version 2: SHA-256 of the fixed domain separator "firewizz-policy-v2" followed by a NUL and, in order, the canonical listen address, canonical upstream authority URL (lowercase host), configured policy path, mode name, trusted proxy setting (`full`, `truncated`, or empty when unset), and original policy bytes. Version 1 had no trusted proxy field, so every digest changed with version 2. Each field is prefixed by its unsigned 64-bit big-endian byte length. Comments/order in TOML do not affect the digest; changes to raw policy bytes do. This is an identity/checksum, not a signature.

## Supported document and operation profile

| Area | Supported behavior |
|---|---|
| Version | OpenAPI 3.0.x only; info.title and info.version strings required |
| Encoding | UTF-8 YAML block document or JSON object; leading JSON delimiters select JSON with no fallback |
| YAML | Strict booleans; duplicate keys, aliases, anchors, merge keys, custom tags, includes and multiple documents denied; use quoted response codes and string versions |
| Servers | Absent or one canonical relative path such as /api; no variables, absolute URLs or operation/path overrides. Prefix is joined literally to every declared path |
| Routes | Canonical case-sensitive path, full-segment templates, no overlapping templates (even concrete/template overlap); no percent decoding or normalization; no trailing slash except root |
| Methods | GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS only if declared; no implicit HEAD or CORS preflight |
| Parameters | Path and operation scope, no duplicate/overriding declaration, every template variable required; scalar string, integer and boolean only |
| Parameters serialization | Path/header simple, explode=false; query/cookie form, explode=true. Explicit values must match defaults. deepObject, content-typed parameters, allowEmptyValue=true and allowReserved=true rejected |
| Query | One canonical nonempty name=value per declared key; no duplicate, unknown, empty, percent-encoded or plus-encoded keys/values |
| Parameter values | Nonempty ASCII RFC 3986 unreserved tokens only; integer text must be canonical decimal, boolean text true/false |
| Application headers | Declared scalar headers only, case-insensitive names, exactly one value; values must be printable visible ASCII (space through tilde) and satisfy the declared scalar schema |
| Infrastructure headers | Host, Content-Length, Content-Type, Authorization, Cookie, Accept, Accept-Encoding, User-Agent exempt from application declaration; no duplicates. M3 owns framing and strips hop-by-hop and forwarding metadata before validation; with `trusted_proxy` set, the proxy's validated X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host remain and are exempt too (they cannot be declared). Authorization, Cookie, Content-Type, Accept, Accept-Encoding and Origin must also match a fixed format within a length limit, otherwise `invalid_header` ([#36](https://github.com/mycaravam-crypto/firewizz/issues/36)): Authorization is a scheme and one token68 (Bearer, Basic; no Digest parameter lists), at most 4 KiB; Cookie is `name=value` pairs of RFC 6265 cookie-octets, at most 4 KiB; OpenAPI `in: cookie` parameters are schema-validated and enforce mode forwards only cookies declared by the matched operation; Content-Type and each Accept element are `type/subtype` with token or simple quoted parameters (no `\`, `,` or `;` inside quotes); Accept-Encoding is a list of codings; Origin is `null` or `http(s)://` plus a lowercase host or bracketed IPv6 and an optional port. Backend owns credentials: the format says nothing about validity |
| Browser metadata headers | Accept-Language, Origin, Referer, Cache-Control, Pragma, Priority, DNT, Sec-GPC, Sec-Fetch-Site/Mode/Dest/User, Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform: exempt from declaration so browsers work ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24)); exactly one value each; cannot be declared. In enforce mode all of them except Origin, plus User-Agent, are **removed before forwarding**, so their unvalidated values never reach the backend ([#26](https://github.com/mycaravam-crypto/firewizz/issues/26) A1). Origin is forwarded unvalidated for CORS; the backend owns any use of it |
| Body | JSON on POST/PUT/PATCH only if declared; absent body allowed only when optional; unexpected body denied |
| Safe strings | On by default, not configurable ([#37](https://github.com/mycaravam-crypto/firewizz/issues/37)). Every body string value and object key is rejected with `unsafe_string`, before schema validation, if it contains a control character other than tab or newline (C0, DEL, C1; so CR is rejected too), a direction embedding, override or isolate (U+202A–U+202E, U+2066–U+2069), a Unicode noncharacter (U+FDD0–U+FDEF and every U+xFFFE/U+xFFFF), or is not in Unicode NFC. A lone surrogate escape such as `\ud800` is `invalid_json`. Parameter and header values cannot contain any of these characters: the ASCII profiles in the next rows already exclude them, tab and newline included. The check is linear in the body size, which the body limit bounds |
| Media type | application/json only, case-insensitive, optional single charset=utf-8; no +json or other parameters. A policy may also list `text/json` and `application/*+json` next to `application/json` (ASP.NET MVC does); they compile out with a `check` warning and are never admitted. Any other media type fails compilation |
| Components | schemas and securitySchemes only; request schemas may use same-document #/components/schemas/Name references; no siblings, remote/file refs, other ref categories or cycles in expanded request schemas |
| Responses | Nonempty response map with quoted numeric keys or default. Response contents are not validated; references must still target local schemas |
| Security declarations | Root/operation requirements refer to declared securitySchemes. Each operation's effective requirement (its own `security`, else the root default) is enforced as credential presence ([#39](https://github.com/mycaravam-crypto/firewizz/issues/39)): requirements are alternatives, the schemes of one requirement must all be present, `{}` makes credentials optional and `security: []` removes the default. `http` needs `Authorization` with that auth-scheme (case-insensitive); `oauth2` and `openIdConnect` need a Bearer `Authorization`; `apiKey` needs its header, cookie or query key, and `apiKey` named `Authorization` accepts any scheme. Otherwise `missing_credentials` (401). An `apiKey` header is admitted and forwarded for the operations that require it, with a visible-ASCII value of at most 4 KiB; an `apiKey` cookie joins those operations' forwarded cookies; an `apiKey` query key must still be declared as a query parameter. Infrastructure or transport header names (except `Authorization`), cookie or query names outside unreserved characters, other scheme types, more than 16 alternatives or 8 schemes in one requirement are compile errors. Validity, expiry and authorization stay with the backend; `check` warns that presence is all Firewizz checks |
| Annotations | Recognized descriptions, examples, defaults, deprecated fields and documented operation metadata have no enforcement effect; defaults never injected. Unknown request-relevant fields fail compilation |

For path parameters and query tokens, strict rejection is intentional to avoid interpretation differences. APIs that need encoded or arbitrary Unicode paths/queries must not use this release unchanged. Some ordinary client headers (for example Origin or Accept-Language) require an explicitly declared compatible scalar header; do not broaden the allowlist without testing backend semantics.

## Request schema subset

The compiler admits only the following keywords with their type-specific constraints, then delegates actual instance validation to the maintained Draft 4 validator. References are expanded before validation. No unsupported OpenAPI-to-JSON-Schema coercion is performed.

| Type | Supported constraints |
|---|---|
| string | Required maxLength <= 65,536, optional minLength, scalar enum. With `format` `uuid`, `date` or `time` the length bounds are optional, because the format bounds the value |
| integer | Minimum and maximum required unless bounded otherwise: a scalar enum is its own bound and `format: int32` implies the signed 32-bit range. `check` warns, by JSON pointer, about every schema whose only bound is that implied range (at most 20 lines, then a count), since a generator that labels a wider type int32 blocks valid values ([#32](https://github.com/mycaravam-crypto/firewizz/issues/32)); declaring `minimum`/`maximum` silences it. Optional boolean exclusiveMinimum/exclusiveMaximum, positive integer multipleOf, optional int32/int64 format |
| number | Required finite minimum and maximum, optional boolean exclusiveMinimum/exclusiveMaximum, optional `format: double`; no multipleOf or enum. Request bodies only, not parameters |
| boolean | Scalar enum |
| array | Required maxItems <= 1,024 and a single items schema, optional minItems |
| object | Explicit properties and additionalProperties: false at every nesting level; optional required list, minProperties/maxProperties; at most 256 properties |
| any | `nullable: true` (OpenAPI 3.0) also admits JSON null; not combined with enum |

String formats are enforced, never just tolerated ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24)):

| Format | Accepted text | Enforced by |
|---|---|---|
| `date` | RFC 3339 full-date, for example `2026-12-16` | the Draft 4 validator |
| `uuid` | `8-4-4-4-12` hex digits, either case; no braces or compact form | a fixed anchored pattern owned by Firewizz (the Draft 4 validator does not check uuid) |
| `time` | `HH:mm:ss`, 00:00:00 to 23:59:59; no offset or fraction | a fixed anchored pattern owned by Firewizz (RFC 3339 full-time requires an offset; .NET `TimeOnly` and browsers send none) |

All integer values, including those declared int64, are limited to the exact interoperable range -9,007,199,254,740,991 through 9,007,199,254,740,991; int32 bounds must additionally fit the signed 32-bit range. Fractional and exponent JSON number tokens parse as IEEE-754 doubles, the representation .NET, JavaScript and most backends use, and only `type: number` accepts them: `type: integer` rejects every double, including 1.0 and 1e0, as a body schema violation. Out-of-range tokens such as 1e400 are invalid JSON; YAML .inf and .nan are rejected in policies. No coercion or injection. Null is accepted only where a schema is nullable. Strings are additionally capped by UTF-8 byte length at input parsing; schema lengths use JSON Schema character semantics.

Unsupported in this profile: pattern and every string format not listed above, such as date-time or email (rather than accepting potentially different ECMA-262 semantics); readOnly/writeOnly, allOf/oneOf/anyOf/not, discriminator, uniqueItems, unbounded objects/arrays/strings/numbers, non-scalar enums, arbitrary additionalProperties, external references, parameter/body references, callbacks, multipart, streaming and non-JSON bodies. Unknown or misspelled schema keywords are a compile error. Unsupported response-only schemas are not compiled unless reused by a request; there is no response enforcement.

## Resource envelope

| Limit | Value |
|---|---:|
| Configuration file | 64 KiB |
| Policy document / request body | 1 MiB each |
| Input nesting depth | 32 |
| Input nodes | 32,768 |
| Map/array entries | 1,024 |
| Key / scalar string length (UTF-8 bytes) | 256 / 65,536 |
| Routes / operations | 256 / 512 |
| Path length / segments | 2,048 bytes / 32 |
| Parameters / query bytes / header count | 32 / 2,048 / 64 |
| Expanded schema nodes / nesting / reference chain | 4,096 / 16 / 8 |
| YAML anchors/aliases/includes | 0 |

### Per-operation limits

The fixed limits above are absolute maximums and are not configurable. When the policy loads, each operation also gets tighter limits derived from its own schemas ([#33](https://github.com/mycaravam-crypto/firewizz/issues/33)); they are a function of the policy document, so the policy digest covers them:

- **Body:** the largest JSON text any valid body can take, assuming the worst case for a conforming client: every string character written as a `\uXXXX\uXXXX` escape (12 bytes), keys escaped too, numbers of `type: number` up to 32 bytes, booleans and null in full, and pretty-printing with a newline and up to 8 spaces of indentation per nesting level, plus 64 bytes around the body. `maxProperties` counts only the largest members. In enforce mode a `Content-Length` above the limit is refused with `request_too_large` (413) before any body byte is read, and a chunked body as soon as it passes the limit; the event names the operation. Observe mode reads up to the fixed 1 MiB, forwards, and logs `would_block` with the same reason. Operations whose bound reaches 1 MiB, and operations without a request body (so a stray body still reports `unexpected_body`), keep the fixed 1 MiB.
- **Query:** every declared query parameter at its longest text (`maxLength`, the fixed length of `date`, `uuid` and `time`, the longest enum value, the digits of the integer bounds, `false`), as `name=value` pairs joined by `&`. A longer query is `invalid_parameter`. The parameter count needs no separate limit: unknown and repeated query keys are already rejected.

`check` reports, by method and route, the operations whose body limit falls back to the fixed 1 MiB, and the int32-only bounds (#32), at most 20 lines each. The usual remaining-risk items (strings without `maxLength`, arrays without `maxItems`, integers or numbers without bounds, and bounds above a fixed maximum such as `maxItems` over 1,024) are compile errors in this profile rather than warnings, so a compiled policy has none of them.

All limits are provisional fixed safety bounds, not measured throughput or memory claims. The input visitor checks duplicate keys before inserting them into an object, including escaped JSON key aliases; malformed JSON, BOM, trailing documents and invalid UTF-8 fail. The YAML parser also receives independent structural limits.

## Validation and M3/M4 integration contract

Use CheckedPolicy::load before binding a listener; it returns typed configuration, an immutable Policy and its digest. The policy exposes its declared operations and validates a complete normalized request representation (method, raw path/query, end-to-end headers and bounded body). The result identifies a policy-defined operation and typed reason. Only Allow permits forwarding in enforce mode. In explicitly selected observe mode every denial is forwarded and logged as would_block with its reason ([PROXY.md](PROXY.md#enforcement-and-observe-mode)); transport framing and limits still block. In events, a missing or unexpected body is reported as invalid_request and a policy-side size limit as validation_limit. Transport framing, connection deadlines, client authority and hop-by-hop fields remain M3 responsibilities.

The backend still owns authentication, authorization, tenant isolation, method semantics and business rules. It must not be directly exposed. Policy conformance does not guarantee safe arbitrary string contents.

## Dependency and verification decision

Use raw serde-saphyr + strict Serde visitor and jsonschema 0.58.6 without default features, as measured in the M2.1 spike. Retain the existing route compiler. Do not hand-roll schema instance validation or adopt the larger typed OpenAPI model. serde_json is pinned to 1.0.157 and serde to 1.0.230 to address previously identified dependency concerns. MIT-0 is an explicitly accepted permissive license for a transitive package; advisory checks remain enabled with no ignores. sha2 provides the digest, toml provides strict configuration deserialization, and http supplies typed method/header/URI representations shared with M3. The committed lockfile passes Cargo --locked builds and cargo-deny in CI. The M2 release binary is 6,236,488 bytes (x86_64-unknown-linux-gnu, rustc 1.100.1, CI on ubuntu-24.04), up from the 294,720-byte M1 baseline; most of the increase comes from the validator's regex and Unicode dependencies, although this profile rejects pattern and string formats. A size budget is an M5 decision ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)).

Tests cover strict deserialization, schema constraints, local references, route/method and parameter decisions, body handling, unsupported policy constructs, configuration, digest stability and process-level check behavior. All quality gates must pass before M2 is marked complete. M3 real OpenAPI forwarding integration and M5 differential/fuzz/resource testing remain release requirements.
