// A plain JWT bearer API on the framework's default IdentityModel version, used by
// integration test 7: it must keep accepting RS256 tokens while the IdP's JWKS also holds
// ML-DSA (AKP) keys that this version cannot read.
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
var authority = builder.Configuration["Idp:Authority"] ?? "http://localhost:5001";

builder.Services.AddAuthentication().AddJwtBearer(o =>
{
    o.Authority = authority;
    o.RequireHttpsMetadata = false; // local test stack only
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new TokenValidationParameters
    {
        ValidIssuer = authority,
        ValidAudience = builder.Configuration["Audience"] ?? "api-rs256",
    };
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/version", () => new
{
    identityModel = typeof(JsonWebKey).Assembly.GetName().Version?.ToString(),
    identityModelInformational = typeof(JsonWebKey).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion,
    jwtBearer = typeof(JwtBearerHandler).Assembly.GetName().Version?.ToString(),
});
app.MapGet("/whoami", (HttpContext http) => new { sub = http.User.FindFirst("sub")?.Value }).RequireAuthorization();
app.Run();
