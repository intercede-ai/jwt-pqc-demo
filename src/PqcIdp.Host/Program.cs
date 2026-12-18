using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IdentityServerHost.Quickstart.UI;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Host;
using PqcIdp.Shared;

var builder = WebApplication.CreateBuilder(args);

// The shared store written by the KeyTool. In containers it is mounted read-only.
builder.Configuration.AddUserSecrets(DevSecrets.UserSecretsId);

var routes = new PocRoutes(builder.Configuration);

// Before touching any key: log the platform, and stop with a clear message if ML-DSA is
// configured where the platform cannot do it (brief, section 4).
using (var bootLog = LoggerFactory.Create(b => b.AddConsole()))
{
    PlatformStatus.CheckAtStartup(bootLog.CreateLogger("PqcIdp.Host"), "Host", mlDsaConfigured: routes.MlDsaEnabled);
}

// RS256 from an X.509 certificate, so the JWKS carries x5c (brief, decision 6).
var pfx = builder.Configuration[DevSecrets.RsaSigningPfx]
    ?? throw new InvalidOperationException(
        "No RS256 signing certificate. Run: dotnet run --project src/PqcIdp.KeyTool -- init");
var rsaCertificate = X509CertificateLoader.LoadPkcs12(
    Convert.FromBase64String(pfx), password: null, X509KeyStorageFlags.EphemeralKeySet);

builder.Services.AddControllersWithViews();

var identityServer = builder.Services
    .AddIdentityServer(options =>
    {
        options.Events.RaiseErrorEvents = true;
        options.Events.RaiseFailureEvents = true;
        options.Events.RaiseInformationEvents = true;
        options.Events.RaiseSuccessEvents = true;
    })
    .AddInMemoryIdentityResources(Config.IdentityResources)
    .AddInMemoryApiScopes(Config.ApiScopes(routes))
    .AddInMemoryApiResources(Config.ApiResources(routes))
    .AddInMemoryClients(Config.Clients(routes, builder.Configuration).ToList())
    .AddTestUsers(TestUsers.Users)
    // Registered first, so RS256 stays the default for every client and API that names no
    // algorithm, and for back-channel logout tokens (brief, decision 4; PR #195).
    .AddSigningCredential(rsaCertificate);

// ML-DSA keys after the RSA key (brief, Phase 3), restored from the KeyTool's 32-byte seeds.
foreach (var route in routes.All.Where(r => r.IsMlDsa))
{
    var seedBase64 = builder.Configuration[DevSecrets.MlDsaSeed(route.Algorithm)]
        ?? throw new InvalidOperationException(
            $"No {route.Algorithm} signing key. Run: dotnet run --project src/PqcIdp.KeyTool -- init");
    var keyId = builder.Configuration[DevSecrets.MlDsaKeyId(route.Algorithm)]
        ?? throw new InvalidOperationException($"No key id for the {route.Algorithm} signing key.");

    byte[] seed = Convert.FromBase64String(seedBase64);
    try
    {
        // The MLDsa instance lives as long as the app; RSK signs with it on every request.
        var key = new MlDsaSecurityKey(MLDsa.ImportMLDsaPrivateSeed(route.MlDsaParameterSet!, seed)) { KeyId = keyId };
        identityServer.AddSigningCredential(key, route.Algorithm);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(seed);
    }
}

// Mark every cookie Secure. Browsers accept Secure cookies from http://localhost, which is
// how the POC runs locally; behind TLS (Azure) this is what you want anyway.
builder.Services.Configure<CookiePolicyOptions>(o => o.Secure = CookieSecurePolicy.Always);

var app = builder.Build();

app.Logger.LogInformation("Signing keys: RS256 (default, certificate {Thumbprint}){MlDsa}",
    rsaCertificate.Thumbprint,
    string.Concat(routes.All.Where(r => r.IsMlDsa).Select(r => $", {r.Algorithm} ({builder.Configuration[DevSecrets.MlDsaKeyId(r.Algorithm)]})")));

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}

app.UseStaticFiles();
app.UseCookiePolicy();
app.UseRouting();
app.UseIdentityServer();
app.UseAuthorization();
app.MapDefaultControllerRoute();

// Platform facts for the TestSite's home page. Nothing secret: no keys, no configuration values.
app.MapGet("/platform", () => Results.Ok(new { service = "PqcIdp.Host", platform = PlatformStatus.Current, mlDsaEnabled = routes.MlDsaEnabled }));

app.Run();
