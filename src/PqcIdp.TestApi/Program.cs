using System.Diagnostics;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;

var builder = WebApplication.CreateBuilder(args);

var routes = new PocRoutes(builder.Configuration);

using (var bootLog = LoggerFactory.Create(b => b.AddConsole()))
{
    PlatformStatus.CheckAtStartup(bootLog.CreateLogger("PqcIdp.TestApi"), "TestApi", mlDsaConfigured: routes.MlDsaEnabled);
}

var authority = builder.Configuration["Idp:Authority"]?.TrimEnd('/')
    ?? throw new InvalidOperationException("Idp:Authority is not configured.");
var requireHttps = builder.Configuration.GetValue("Idp:RequireHttpsMetadata", true);

// One JWT bearer scheme per API, each accepting exactly one algorithm (brief, Phase 4):
// a token signed with another published key is rejected even if its signature is valid.
var apis = routes.All.Select(r => (Api: r.Api, Algorithm: r.Algorithm)).ToArray();

var auth = builder.Services.AddAuthentication();
foreach (var (api, algorithm) in apis)
{
    auth.AddJwtBearer(api, o =>
    {
        o.Authority = authority;
        o.RequireHttpsMetadata = requireHttps;
        o.MapInboundClaims = false;
        // How soon an unknown key id may trigger a JWKS re-fetch. Default 5 minutes (IdentityModel);
        // the key rotation test lowers it (decisions D25).
        o.RefreshInterval = TimeSpan.FromSeconds(builder.Configuration.GetValue("Idp:JwksRefreshIntervalSeconds", 300));
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = authority,
            ValidAudience = api,
            ValidAlgorithms = [algorithm],
            ValidTypes = ["at+jwt"],
            NameClaimType = "name",
        };
        o.Events = new JwtBearerEvents
        {
            // Time the whole validation, for the Compare page; and keep what was validated.
            OnMessageReceived = ctx => { ctx.HttpContext.Items["validation-start"] = Stopwatch.GetTimestamp(); return Task.CompletedTask; },
            OnTokenValidated = ctx =>
            {
                if (ctx.HttpContext.Items["validation-start"] is long start)
                    ctx.HttpContext.Items["validation-ms"] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                ctx.HttpContext.Items["validated-token"] = ctx.SecurityToken;
                return Task.CompletedTask;
            },
        };
    });
}

builder.Services.AddAuthorization(o =>
{
    foreach (var (api, _) in apis)
    {
        o.AddPolicy(api, p => p
            .AddAuthenticationSchemes(api)
            .RequireAuthenticatedUser()
            .RequireClaim("scope", api));
    }
});

var app = builder.Build();
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
    app.UsePublicSiteHeaders();
}
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => Results.Ok(new { service = "PqcIdp.TestApi", platform = PlatformStatus.Current.ForPublic(app.Environment), apis = apis.Select(a => new { a.Api, a.Algorithm }) }));

foreach (var (api, algorithm) in apis)
{
    // Reports what the API validated. Never echoes the token itself.
    app.MapGet($"/{api}/whoami", (HttpContext http) =>
    {
        var token = http.Items["validated-token"] as JsonWebToken;
        return Results.Ok(new
        {
            api,
            expectedAlgorithm = algorithm,
            validatedAlgorithm = token?.Alg,
            keyId = token?.Kid,
            tokenType = token?.Typ,
            tokenLength = token?.EncodedToken.Length,
            signatureLength = token?.EncodedSignature.Length,
            validationMs = http.Items["validation-ms"],
            subject = http.User.FindFirst("sub")?.Value,
            claims = http.User.Claims.Select(c => new { c.Type, c.Value }),
        });
    }).RequireAuthorization(api);
}

app.Run();
