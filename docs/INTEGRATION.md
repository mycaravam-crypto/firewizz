# Integrating an existing API

How to put Firewizz in front of an API that already exists. The steps and pitfalls below come from the first real integration: an ASP.NET Core API with Swashbuckle and a Vue single-page frontend ([#24](https://github.com/mycaravam-crypto/firewizz/issues/24), deployed in [shifty#190](https://github.com/mycaravam-crypto/shifty/pull/190)). Friction that should move into Firewizz itself is tracked in [#26](https://github.com/mycaravam-crypto/firewizz/issues/26). Update this page with what each new integration teaches.

## The loop

1. **Export the spec from a fresh build of the application**, not from a hand-written copy. Generated specs follow the code; hand-written ones drift. Confirm the binary you run was built from the current source: in the first integration a silently failed build left an old binary in place, and several rounds of findings came from a spec that was missing endpoints. For Swashbuckle, start the API in `Development` (it needs no database to serve the spec) and fetch `/swagger/v1/swagger.json`, or read it from `ISwaggerProvider` in a test (below). Firewizz reads JSON policies directly.
2. **Run `firewizz check`.** It prints one line per error, each with a JSON pointer, so the first run over a large generated spec lists the work before you change any code. Each operation compiles on its own, so an error in one does not hide errors in others. Document-wide errors (OpenAPI version, `info`, `servers`, `components`, top-level `security`, references, route syntax, the operation and schema limits) still stop the check where they occur; fix those and run it again. At most 100 errors are listed, followed by a count of the rest.
3. **Fix the cause in the backend, not in the exported file.** The policy is regenerated with every release, so hand edits to it get lost. Before adding a bound, check whether the code already declares it and the generator drops it (see [ASP.NET Core and Swashbuckle](#aspnet-core-and-swashbuckle)); then export again.
4. **Check every client call against the spec, then replay the risky ones.** List the routes, query parameters and bodies your frontend sends and match them against the policy. Then send the unusual shapes (no body, an empty `{}` body, large numbers, optional filters) through `firewizz serve` on loopback, headers included. Observe mode forwards whatever the policy would block and logs it, so a mistake found here only saves a round trip, not an outage. Cookies need a separate look: enforce mode forwards only the cookies an operation declares with `in: cookie`, and observe mode forwards the original Cookie header without a `would_block`, so a session or refresh-token cookie the spec omits (the first integration's `refreshToken`) only breaks after the switch to enforce. Declare each cookie the backend reads, as an `in: cookie` parameter or an `apiKey` cookie security scheme; `firewizz check` lists the cookies enforce mode forwards.
5. **Keep the policy current automatically.** Commit the generated spec as the policy, add a test that regenerates it and fails when the committed copy is stale, and add a CI step that runs `firewizz check` on it. Firewizz refuses to start on a policy it can't compile, which takes every API route down.
6. **Deploy in observe mode** as described in [Docker Compose integration](DOCKER-COMPOSE.md), watch for `would_block` events, fix each one in the client or the spec, and switch to enforce once none remain ([PROXY.md](PROXY.md#enforcement-and-observe-mode) has the query). Use the release image by digest from the release notes: `image: ghcr.io/mycaravam-crypto/firewizz@sha256:…`. For unreleased changes, Compose can still build from a pinned commit (`build: context: https://github.com/mycaravam-crypto/firewizz.git#<sha>`), at the cost of a Rust compile on the server.

## Who fixes what

Firewizz admits what common generators emit when the meaning is unambiguous and bounded. It does not invent bounds the backend never declared.

| Generated construct | Firewizz | Backend |
|---|---|---|
| `format: uuid`, `date`, `time` strings | Enforced; the format bounds the length | nothing |
| `nullable: true` | Admits JSON null | nothing (not combined with `enum`) |
| C# enum: integer `enum`, no bounds | The enum is the bound | nothing |
| C# `int`: `format: int32`, no bounds | The 32-bit range is the bound | add `[Range]` if the real domain is smaller. **Check unsigned types:** Swashbuckle labels `uint` as int32, and Firewizz enforces that label |
| `text/json`, `application/*+json` next to `application/json` | Compiled out, with a `check` warning | optional: `[Consumes("application/json")]` silences it |
| Plain string without `maxLength` | **Rejected** | `[MaxLength]` / `[StringLength]` |
| Array without `maxItems` | **Rejected** | `[MaxLength]` on the collection |
| `double`/`decimal` without `minimum`/`maximum` | **Rejected** | `[Range]` |
| `long` (`format: int64`) without bounds | **Rejected** | `[Range]` |
| `date-time`, `email`, other formats, `pattern` | **Rejected** | use `date`/`time`, or a bounded plain string |

Unbounded input is a security invariant, so those rows stay rejected. In the first integration (60 operations) almost every "missing" bound was already declared in the code and dropped by Swashbuckle. Only nine request fields genuinely had no limit.

## ASP.NET Core and Swashbuckle

What the first integration needed, all in the backend ([shifty#190](https://github.com/mycaravam-crypto/shifty/pull/190) has the code):

- **Record parameters lose their attributes.** Swashbuckle reads validation attributes from properties only. On a positional record (`record CreateX([MaxLength(200)] string Name)`) the attribute sits on the constructor parameter, which MVC validates but Swashbuckle ignores, so the spec has no limits at all. A small `ISchemaFilter` that copies `[MaxLength]`, `[MinLength]`, `[StringLength]`, `[Range]` and `[Required]` from the constructor parameters fixes it. Don't use Swashbuckle's `ApplyValidationAttributes` for this: it also turns `[EmailAddress]` into `format: email` and `[RegularExpression]` into `pattern`, which Firewizz rejects.
- **`options.SupportNonNullableReferenceTypes()`**, otherwise every `string` is published as nullable.
- **`options.MapType<uint>(...)`** with `format: int64` and the 0–4294967295 range. Swashbuckle labels `uint` as int32; a `uint` row version (Postgres `xmin`) would be blocked past 2³¹.
- **Security schemes.** Firewizz requires the credentials an operation's `security` declares ([#39](https://github.com/mycaravam-crypto/firewizz/issues/39)), so publish them instead of declaring `X-Api-Key` as a header parameter on every operation. Define each scheme once and attach requirements only where the endpoint authorizes, so `[AllowAnonymous]` endpoints stay open:

  ```csharp
  options.AddSecurityDefinition("bearer", new OpenApiSecurityScheme
  {
      Type = SecuritySchemeType.Http, Scheme = "bearer", BearerFormat = "JWT",
  });
  options.AddSecurityDefinition("apiKey", new OpenApiSecurityScheme
  {
      Type = SecuritySchemeType.ApiKey, In = ParameterLocation.Header, Name = "X-Api-Key",
  });
  options.OperationFilter<SecurityRequirementsFilter>();

  sealed class SecurityRequirementsFilter : IOperationFilter
  {
      public void Apply(OpenApiOperation operation, OperationFilterContext context)
      {
          var metadata = context.ApiDescription.ActionDescriptor.EndpointMetadata;
          if (!metadata.OfType<IAuthorizeData>().Any() || metadata.OfType<IAllowAnonymous>().Any())
              return;
          var scheme = (string id) => new OpenApiSecurityScheme
          {
              Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = id },
          };
          // Two requirements are alternatives: a bearer token OR an API key.
          operation.Security.Add(new OpenApiSecurityRequirement { [scheme("bearer")] = [] });
          operation.Security.Add(new OpenApiSecurityRequirement { [scheme("apiKey")] = [] });
      }
  }
  ```

  Don't add a global `AddSecurityRequirement`: it becomes the root default and applies to anonymous endpoints too. A refresh token in a cookie needs its own `apiKey` scheme with `In = ParameterLocation.Cookie` on the refresh endpoint, or an `in: cookie` parameter. Firewizz checks presence only; the backend still validates the token.
- **Clients must send canonical values.** ASP.NET Core's binding accepts much that Firewizz rejects: `True`, `007`, case-variant query keys, numbers as strings, duplicate JSON keys ([differential test](decisions/m5-differential-aspnet.md)). Watch for .NET clients that build query strings with `bool.ToString()` (`True`) or `string.Format`; send lower-case `true`/`false`. Observe mode shows such requests as `would_block`.
- **A drift test** that reads the document from `ISwaggerProvider` (no database needed), serializes it with `SerializeAsJson(OpenApiSpecVersion.OpenApi3_0)` and compares it to the committed policy.

## Browser clients

- Browsers attach metadata to every fetch/XHR request. Firewizz admits the usual set (Accept-Language, Origin, Referer, Sec-Fetch-*, Sec-CH-UA*, Priority, Cache-Control, Pragma, DNT, Sec-GPC), but in enforce mode it removes everything except Origin, plus User-Agent, before forwarding. If your backend reads one of them (logging User-Agent, localizing by Accept-Language), it stops receiving it once you enforce: observe mode reports the names in each event's `metadata_headers`. See [POLICY.md](POLICY.md). Any other header your client adds, such as `X-Requested-With` or a tenant header, must be declared in the policy, and its value must be a plain token.
- A cross-origin frontend sends CORS preflight `OPTIONS` requests. Declare `OPTIONS` on those routes, or serve the frontend from the same origin through the same reverse proxy (as the first integration does) so no preflight happens.
- `<input type="time">` yields `HH:mm`; `format: time` requires `HH:mm:ss`. The first integration's frontend already appended `:00`. Check that yours does too.
- Query values must be unreserved tokens. Dates and UUIDs are fine; values containing spaces, colons or commas are not. Make clients drop empty filters (`teamId: value || undefined` in axios) instead of sending `teamId=`.
- A client that posts `{}` to an endpoint that declares no body is blocked in enforce mode (`invalid_request`); observe mode forwards it and logs `would_block`. The first integration's token refresh did this, which would have logged every user out after one access-token lifetime. Send no body instead.

## Reverse proxy and client addresses

Without configuration, Firewizz removes every forwarding header, so the backend's audit log and rate limits see only Firewizz's address, and Firewizz's events carry no client. Set `trusted_proxy = "truncated"` (or `"full"`) to pass the reverse proxy's validated `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` on and to log the client ([PROXY.md](PROXY.md#trusted-proxy-setting), [#38](https://github.com/mycaravam-crypto/firewizz/issues/38)). The setting trusts every peer, so the proxy must be Firewizz's only client, and the proxy must overwrite, not append to, what a client sends.

**Caddy.** The default `reverse_proxy firewizz:8080` is enough: it sets all three headers and ignores client-supplied values unless you configure Caddy's own `trusted_proxies` (only do that if another proxy sits in front of Caddy).

**nginx.** Overwrite the headers explicitly, and use HTTP/1.1 to the upstream; nginx defaults to HTTP/1.0, which Firewizz rejects:

```nginx
location /api/ {
    proxy_pass http://firewizz:8080;
    proxy_http_version 1.1;
    proxy_set_header X-Forwarded-For $remote_addr;  # not $proxy_add_x_forwarded_for, which keeps client values
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
}
```

If nginx itself sits behind a load balancer, set `$remote_addr` to the real client with the `real_ip` module first.

**Backend.** Let the framework read the headers only from Firewizz. In ASP.NET Core, enable `ForwardedHeadersMiddleware` for `XForwardedFor | XForwardedProto | XForwardedHost` and add Firewizz's network to `KnownNetworks` (by default only loopback is trusted), so `HttpContext.Connection.RemoteIpAddress` becomes the client.

**Events.** Request events then carry `client`; fail2ban or the proxy can ban by it, for example on repeated `block` decisions. Use `"truncated"` (IPv4 /24, IPv6 /48) when logs must not hold full addresses; the backend still receives the full one.

## For the next integration

- Record the per-construct counts in the issue, as #24 did. Counts show whether a change belongs in Firewizz or in the backend.
- When Firewizz starts admitting a new generator shape, add a fixture under `tests/fixtures/` that is a faithful excerpt of the generator's output, and a contract test that enforces it.
