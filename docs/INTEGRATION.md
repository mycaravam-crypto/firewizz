# Integrating an existing API

How to put Firewizz in front of an API that already exists. The steps and pitfalls below come from the first real integration: an ASP.NET Core API with Swashbuckle and a Vue single-page frontend ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24)). Update this page with what each new integration teaches.

## The loop

1. **Export the spec from the running application**, not from a hand-written copy. Generated specs follow the code; hand-written ones drift. For Swashbuckle, start the API in `Development` (it needs no database to serve the spec) and fetch `/swagger/v1/swagger.json`. Firewizz reads JSON policies directly.
2. **Run `firewizz check`.** It stops at the first error and gives a JSON pointer to it. For a first pass over a large generated spec, fix or note that error in a scratch copy and run the check again until it passes, so you get the complete list before changing any code.
3. **Fix the cause in the backend, not in the exported file.** The policy is regenerated with every release, so hand edits to it get lost. Add the missing bounds where the type is declared (`[MaxLength]`, `[Range]`, or one schema filter for all of them), then export again.
4. **Replay real client traffic before enforcing.** Send the requests your frontend actually makes, headers included, through `firewizz serve` on loopback. Observe mode lets only body schema violations through; unknown headers, parameters and routes are blocked even there, so it can't find those for you.
5. **Deploy** as described in [Docker Compose integration](DOCKER-COMPOSE.md).

## Who fixes what

Firewizz admits what common generators emit when the meaning is unambiguous and bounded. It does not invent bounds the backend never declared.

| Generated construct | Firewizz | Backend |
|---|---|---|
| `format: uuid`, `date`, `time` strings | Enforced; the format bounds the length | nothing |
| `nullable: true` | Admits JSON null | nothing (not combined with `enum`) |
| C# enum: integer `enum`, no bounds | The enum is the bound | nothing |
| C# `int`: `format: int32`, no bounds | The 32-bit range is the bound | add `[Range]` if the real domain is smaller |
| `text/json`, `application/*+json` next to `application/json` | Compiled out, with a `check` warning | optional: `[Consumes("application/json")]` silences it |
| Plain string without `maxLength` | **Rejected** | `[MaxLength]` / `[StringLength]` |
| Array without `maxItems` | **Rejected** | `[MaxLength]` on the collection |
| `double`/`decimal` without `minimum`/`maximum` | **Rejected** | `[Range]` |
| `long` (`format: int64`) without bounds | **Rejected** | `[Range]` |
| `date-time`, `email`, other formats, `pattern` | **Rejected** | use `date`/`time`, or a bounded plain string |

Unbounded input is a security invariant, so those rows stay rejected. In the first integration (54 operations), what was left for the backend after the Firewizz changes was 32 missing bounds: 22 plain strings, 4 arrays and 6 doubles.

## Browser clients

- Browsers attach metadata to every fetch/XHR request. Firewizz passes the usual set (Accept-Language, Origin, Referer, Sec-Fetch-*, Sec-CH-UA*, Priority, Cache-Control, Pragma, DNT, Sec-GPC) through without validation; see [POLICY.md](POLICY.md). Any other header your client adds, such as `X-Requested-With` or a tenant header, must be declared in the policy, and its value must be a plain token.
- A cross-origin frontend sends CORS preflight `OPTIONS` requests. Declare `OPTIONS` on those routes, or serve the frontend from the same origin through the same reverse proxy (as the first integration does) so no preflight happens.
- `<input type="time">` yields `HH:mm`; `format: time` requires `HH:mm:ss`. The first integration's frontend already appended `:00`. Check that yours does too.
- Query values must be unreserved tokens. Dates and UUIDs are fine; values containing spaces, colons or commas are not.

## For the next integration

- Record the per-construct counts in the issue, as #24 did. Counts show whether a change belongs in Firewizz or in the backend.
- When Firewizz starts admitting a new generator shape, add a fixture under `tests/fixtures/` that is a faithful excerpt of the generator's output, and a contract test that enforces it.
