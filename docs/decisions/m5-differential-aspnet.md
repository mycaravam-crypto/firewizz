# M5: differential test against ASP.NET Core

Status: first run, no divergence ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)).

## Method

`tools/differential/run.sh` builds an ASP.NET Core minimal API (`tools/differential/aspnet`; .NET 10 SDK and runtime images pinned by digest) that mirrors [examples/openapi.yaml](../../examples/openapi.yaml) with the framework's default binding: `{id:int}` route constraint, `[FromQuery] bool? verbose`, `[FromHeader(Name = "X-Tenant")] string tenant` and a `record Item(string Name, int Quantity, string[]? Tags)` body. It answers every request with what it bound and the raw request target it received. `tools/differential/run.py` sends each case twice over loopback: directly to the backend, and through Firewizz in enforce mode with the example policy.

The oracle is the strict reading of the raw request that Firewizz's [supported profile](../POLICY.md) defines: no percent-decoding, no case folding, canonical numbers, no duplicate keys or parameters. Whenever Firewizz forwards a request, the backend must accept it, receive the exact request target, and bind exactly the values of that strict reading. Anything else is a divergence and fails the run (and the [CI workflow](../../.github/workflows/differential.yml)). Following [TESTING.md](../TESTING.md), neither side is the correctness oracle: cases where Firewizz rejects what the backend would accept are expected and listed, not failures.

The harness detects divergence: with Firewizz in observe mode, which forwards policy violations, 15 of the 57 cases are reported as divergent.

## Results

Firewizz 4c81fe3 (main after PR #57), ASP.NET Core 10 (SDK 10.0.405), loopback.

| case | backend direct | through Firewizz | result |
|---|---:|---:|---|
| baseline GET | 200 | 200 | consistent |
| no query | 200 | 200 | consistent |
| leading zero id | 200 | 400 | Firewizz rejects; backend would accept |
| signed id | 200 | 400 | Firewizz rejects; backend would accept |
| percent-encoded id | 200 | 400 | Firewizz rejects; backend would accept |
| encoded space after id | 200 | 400 | Firewizz rejects; backend would accept |
| fractional id | 404 | 400 | Firewizz rejects |
| id above maximum | 200 | 400 | Firewizz rejects; backend would accept |
| id beyond int32 | 404 | 400 | Firewizz rejects |
| trailing slash | 200 | 400 | Firewizz rejects; backend would accept |
| double slash | 404 | 400 | Firewizz rejects |
| dot segment | 200 | 400 | Firewizz rejects; backend would accept |
| encoded dot segment | 200 | 400 | Firewizz rejects; backend would accept |
| encoded slash | 404 | 400 | Firewizz rejects |
| matrix parameter | 404 | 400 | Firewizz rejects |
| upper-case route | 200 | 404 | Firewizz rejects; backend would accept |
| boolean True | 200 | 400 | Firewizz rejects; backend would accept |
| boolean 1 | 400 | 400 | Firewizz rejects |
| upper-case query key | 200 | 400 | Firewizz rejects; backend would accept |
| repeated query key | 400 | 400 | Firewizz rejects |
| percent-encoded value | 200 | 400 | Firewizz rejects; backend would accept |
| percent-encoded key | 200 | 400 | Firewizz rejects; backend would accept |
| unknown query key | 200 | 400 | Firewizz rejects; backend would accept |
| empty query value | 400 | 400 | Firewizz rejects |
| query key without value | 400 | 400 | Firewizz rejects |
| semicolon in query | 400 | 400 | Firewizz rejects |
| plus in value | 200 | 400 | Firewizz rejects; backend would accept |
| repeated header | 200 | 400 | Firewizz rejects; backend would accept |
| lower-case header name | 200 | 200 | consistent |
| header with comma | 200 | 200 | consistent |
| empty header | 200 | 400 | Firewizz rejects; backend would accept |
| underscore header | 400 | 400 | Firewizz rejects |
| baseline POST | 200 | 200 | consistent |
| duplicate key | 200 | 400 | Firewizz rejects; backend would accept |
| case-variant key | 200 | 400 | Firewizz rejects; backend would accept |
| key and case variant | 200 | 400 | Firewizz rejects; backend would accept |
| escaped key | 200 | 200 | consistent |
| number as string | 200 | 400 | Firewizz rejects; backend would accept |
| fractional zero | 400 | 400 | Firewizz rejects |
| exponent | 400 | 400 | Firewizz rejects |
| fraction | 400 | 400 | Firewizz rejects |
| double rounding to bound | 400 | 400 | Firewizz rejects |
| negative zero | 200 | 400 | Firewizz rejects; backend would accept |
| huge exponent | 400 | 400 | Firewizz rejects |
| NaN | 400 | 400 | Firewizz rejects |
| null tags | 200 | 400 | Firewizz rejects; backend would accept |
| trailing comma | 400 | 400 | Firewizz rejects |
| comment | 400 | 400 | Firewizz rejects |
| trailing data | 400 | 400 | Firewizz rejects |
| two documents | 400 | 400 | Firewizz rejects |
| byte order mark | 200 | 400 | Firewizz rejects; backend would accept |
| lone surrogate | 400 | 400 | Firewizz rejects |
| NUL escape | 200 | 400 | Firewizz rejects; backend would accept |
| invalid UTF-8 | 400 | 400 | Firewizz rejects |
| UTF-16 body | 200 | 415 | Firewizz rejects; backend would accept |
| text/json | 415 | 415 | Firewizz rejects |
| upper-case media type | 200 | 200 | consistent |

57 cases: 7 consistent, 50 rejected by Firewizz, of which 26 the backend would have accepted. No divergence.

## Reading

- **Everything Firewizz forwards, ASP.NET Core binds to the same values.** That covers the canonical GET with and without the optional query, a lower-case header name, a header value containing a comma (bound as one string), the canonical POST, a JSON key written with a `\u` escape, and an upper-case media type.
- **ASP.NET Core accepts much that Firewizz rejects.** Its binding:
  - reads ids loosely: `007`, `+7`, `%37`, `7%20` and `10000` all bind;
  - matches routes case-insensitively and ignores a trailing slash and `..` segments;
  - parses booleans case-insensitively (`True`);
  - matches query keys case-insensitively and percent-decodes keys and values;
  - ignores unknown query keys;
  - binds the last of duplicate or case-variant JSON keys (`{"name":"a","Name":"b"}` binds `b`);
  - reads numbers from strings (`"5"`);
  - accepts `-0`, `null` for a non-nullable array, a byte order mark, `\u0000` in strings and a UTF-16 body.

  Each of these would let a request that differs from the contract reach application code. Firewizz rejects them all before the backend, which is the point of the contract-first design.
- **Firewizz rejects 26 cases that ASP.NET Core accepts.** This is the integration cost: a client that sends non-canonical forms is blocked. One case to check in practice: .NET's `bool.ToString()` produces `True`, so a .NET client building query strings by string formatting is rejected. Run [observe mode](../PROXY.md#enforcement-and-observe-mode) first and look for `would_block` events.

## Backend assumptions

These held for ASP.NET Core 10 in every case here. Check them for any other backend:

1. A request target Firewizz forwards reaches the backend byte for byte, and the backend reads canonical decimal path ids and lower-case `true`/`false` query values as written.
2. The backend binds a header value as one string. A comma in an allowed header is not split into a list. Binding the same header to `StringValues` or an array would split `alpha,beta` into two values that Firewizz validated as one.
3. The backend's JSON reader binds an object Firewizz accepted to the same values: unique, exact-case keys, numbers within the declared bounds, UTF-8 without a byte order mark.
4. Lenient options that change this mapping are not enabled for allowed fields. Examples: case-insensitive property matching that maps a second spelling onto a declared field, comments, trailing commas, or reading numbers from strings. Firewizz already rejects such input, but a backend that maps an *allowed* input differently would diverge.

Repeat the run for a new backend framework, or when ASP.NET Core changes major version. Add a case when an incident or review shows a new interpretation question.
