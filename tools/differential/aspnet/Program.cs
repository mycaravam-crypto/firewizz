// Mirrors examples/openapi.yaml with ASP.NET Core's default binding, the way
// a typical minimal API would declare it. Every response echoes what the
// framework bound, plus the raw request target it received, so the harness
// can compare that with what Firewizz validated.
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateSlimBuilder(args);
builder.Logging.ClearProviders();
var app = builder.Build();

string RawTarget(HttpContext context) =>
    context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "";

app.MapGet("/api/health", (HttpContext context) =>
    Results.Json(new { backend = true, target = RawTarget(context) }));

app.MapGet("/api/items/{id:int}", (
    HttpContext context,
    int id,
    [FromQuery] bool? verbose,
    [FromHeader(Name = "X-Tenant")] string tenant) =>
    Results.Json(new { backend = true, target = RawTarget(context), id, verbose, tenant }));

app.MapDelete("/api/items/{id:int}", (HttpContext context, int id) =>
    Results.Json(new { backend = true, target = RawTarget(context), id }));

app.MapPost("/api/items", (HttpContext context, Item item) =>
    Results.Json(new
    {
        backend = true,
        target = RawTarget(context),
        name = item.Name,
        quantity = item.Quantity,
        tags = item.Tags,
    }));

app.Run();

record Item(string Name, int Quantity, string[]? Tags);
