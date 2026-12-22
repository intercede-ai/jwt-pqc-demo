using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IdentityServerHost.Quickstart.UI;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Host;
using PqcIdp.Host.EntraMfa;
using PqcIdp.Shared;

var builder = WebApplication.CreateBuilder(args);

// The IdP's own store, written by the KeyTool: signing keys and client secrets. In containers it
// is mounted read-only into the IdP only; the TestSite has a separate store (security review R1).
builder.Configuration.AddPocStore(DevSecrets.IdpStoreId);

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

// The IdP's one public address. RSK otherwise infers the issuer from each request's Host
// header, so a request naming another host got a discovery document, and tokens, for that
// host (security review R2). AllowedHosts in appsettings.json refuses other host names too.
var issuer = builder.Configuration["Idp:Authority"]?.TrimEnd('/')
    ?? throw new InvalidOperationException("Idp:Authority is not configured.");

// Microsoft Entra external MFA (docs/entra-external-mfa.md); off unless configured.
var entraMfa = builder.Configuration.GetSection(EntraMfaOptions.Section).Get<EntraMfaOptions>() ?? new EntraMfaOptions();

var identityServer = builder.Services
    .AddIdentityServer(options =>
    {
        options.IssuerUri = issuer;
        options.Events.RaiseErrorEvents = true;
        options.Events.RaiseFailureEvents = true;
        options.Events.RaiseInformationEvents = true;
        options.Events.RaiseSuccessEvents = true;
    })
    .AddInMemoryIdentityResources(Config.IdentityResources)
    .AddInMemoryApiScopes(Config.ApiScopes(routes))
    .AddInMemoryApiResources(Config.ApiResources(routes))
    .AddInMemoryClients([.. Config.Clients(routes, builder.Configuration), .. entraMfa.Enabled ? [EntraMfaExtensions.Client(entraMfa)] : Array.Empty<Open.IdentityServer.Models.Client>()])
    .AddTestUsers(PublicHosting.TestUsers(builder.Configuration, builder.Environment))
    // Registered first, so RS256 stays the default for every client and API that names no
    // algorithm, and for back-channel logout tokens (brief, decision 4; PR #195).
    .AddSigningCredential(RsaKeys.Credential(rsaCertificate, PocRoutes.RS256))
    .AddEntraMfa(entraMfa);

// RSA-3072 under RS384 for the rs3072 route (brief addendum). A separate algorithm name,
// because RSK picks a signing key by algorithm only, so a second RS256 key could never be used.
X509Certificate2 rsa3072Certificate = null;
if (routes.All.Any(r => r.Algorithm == PocRoutes.RS384))
{
    var pfx3072 = builder.Configuration[DevSecrets.Rsa3072SigningPfx]
        ?? throw new InvalidOperationException(
            "No RSA-3072 signing certificate. Run: dotnet run --project src/PqcIdp.KeyTool -- init");
    rsa3072Certificate = X509CertificateLoader.LoadPkcs12(
        Convert.FromBase64String(pfx3072), password: null, X509KeyStorageFlags.EphemeralKeySet);
    identityServer.AddSigningCredential(RsaKeys.Credential(rsa3072Certificate, PocRoutes.RS384));
}

// After an RSA rotation (KeyTool rotate RS256|RS384), keep publishing the previous certificate's
// public key until it is withdrawn, under the key id it had while it was signing (RsaKeys), so
// tokens it signed still find it in the JWKS.
var validationOnlyKeys = new List<string>();
foreach (var algorithm in new[] { PocRoutes.RS256, PocRoutes.RS384 }.Where(a => routes.All.Any(r => r.Algorithm == a)))
{
    if (builder.Configuration[DevSecrets.RsaPreviousCert(algorithm)] is not { } previousCert) continue;
    var previous = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(previousCert));
    identityServer.AddValidationKey(new Open.IdentityServer.Models.SecurityKeyInfo { Key = RsaKeys.Key(previous), SigningAlgorithm = algorithm });
    validationOnlyKeys.Add($"{algorithm} (certificate {previous.Thumbprint}, validation only)");
}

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

    // After a rotation (KeyTool rotate), keep publishing the previous public key until it is
    // withdrawn, so tokens it signed still validate until they expire (brief, Phase 5 test 6).
    if (builder.Configuration[DevSecrets.MlDsaPreviousPub(route.Algorithm)] is { } previousPub)
    {
        var previousKeyId = builder.Configuration[DevSecrets.MlDsaPreviousKeyId(route.Algorithm)]
            ?? throw new InvalidOperationException($"The previous {route.Algorithm} key has no key id.");
        var previous = new MlDsaSecurityKey(
            MLDsa.ImportMLDsaPublicKey(route.MlDsaParameterSet!, Convert.FromBase64String(previousPub))) { KeyId = previousKeyId };
        identityServer.AddValidationKey(new Open.IdentityServer.Models.SecurityKeyInfo
        {
            Key = previous,
            SigningAlgorithm = route.Algorithm,
        });
        validationOnlyKeys.Add($"{route.Algorithm} ({previousKeyId}, validation only)");
    }
}

// Mark every cookie Secure. Browsers accept Secure cookies from http://localhost, which is
// how the POC runs locally; behind TLS (Azure) this is what you want anyway.
builder.Services.Configure<CookiePolicyOptions>(o => o.Secure = CookieSecurePolicy.Always);

if (!builder.Environment.IsDevelopment()) builder.Services.AddLoginRateLimit();

var app = builder.Build();

app.Logger.LogInformation("Signing keys: RS256 (default, certificate {Thumbprint}){Rsa3072}{MlDsa}{Validation}",
    rsaCertificate.Thumbprint,
    rsa3072Certificate is null ? "" : $", RS384 (RSA-3072 certificate {rsa3072Certificate.Thumbprint})",
    string.Concat(routes.All.Where(r => r.IsMlDsa).Select(r => $", {r.Algorithm} ({builder.Configuration[DevSecrets.MlDsaKeyId(r.Algorithm)]})")),
    string.Concat(validationOnlyKeys.Select(k => $"; also published: {k}")));

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    // Public hosting (decisions D34). TLS ends at the platform's front end, which forwards the
    // original scheme and address (ASPNETCORE_FORWARDEDHEADERS_ENABLED).
    app.UseExceptionHandler("/home/error");
    app.UseHsts();
    app.UsePublicSiteHeaders();
    app.UseRateLimiter();
}

app.UseDiscoveryContentLength();
app.UseStaticFiles();
app.UseCookiePolicy();
app.UseRouting();
app.UseIdentityServer();
app.UseAuthorization();
app.MapDefaultControllerRoute();

// Platform facts for the TestSite's home page. Nothing secret: no keys, no configuration values.
app.MapGet("/platform", () => Results.Ok(new { service = "PqcIdp.Host", platform = PlatformStatus.Current.ForPublic(app.Environment), mlDsaEnabled = routes.MlDsaEnabled }));

app.Run();
