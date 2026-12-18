using System.Security.Cryptography.X509Certificates;
using IdentityServerHost.Quickstart.UI;
using Microsoft.AspNetCore.CookiePolicy;
using PqcIdp.Host;
using PqcIdp.Shared;

var builder = WebApplication.CreateBuilder(args);

// The shared store written by the KeyTool. In containers it is mounted read-only.
builder.Configuration.AddUserSecrets(DevSecrets.UserSecretsId);

using (var bootLog = LoggerFactory.Create(b => b.AddConsole()))
{
    PlatformStatus.CheckAtStartup(bootLog.CreateLogger("PqcIdp.Host"), "Host", mlDsaConfigured: false);
}

// RS256 from an X.509 certificate, so the JWKS carries x5c (brief, decision 6).
var pfx = builder.Configuration[DevSecrets.RsaSigningPfx]
    ?? throw new InvalidOperationException(
        "No RS256 signing certificate. Run: dotnet run --project src/PqcIdp.KeyTool -- init");
var rsaCertificate = X509CertificateLoader.LoadPkcs12(
    Convert.FromBase64String(pfx), password: null, X509KeyStorageFlags.EphemeralKeySet);

builder.Services.AddControllersWithViews();

builder.Services
    .AddIdentityServer(options =>
    {
        options.Events.RaiseErrorEvents = true;
        options.Events.RaiseFailureEvents = true;
        options.Events.RaiseInformationEvents = true;
        options.Events.RaiseSuccessEvents = true;
    })
    .AddInMemoryIdentityResources(Config.IdentityResources)
    .AddInMemoryApiScopes(Config.ApiScopes)
    .AddInMemoryApiResources(Config.ApiResources)
    .AddInMemoryClients(Config.Clients(builder.Configuration).ToList())
    .AddTestUsers(TestUsers.Users)
    .AddSigningCredential(rsaCertificate); // first registered = default for everything (RS256)

// Mark every cookie Secure. Browsers accept Secure cookies from http://localhost, which is
// how the POC runs locally; behind TLS (Azure) this is what you want anyway.
builder.Services.Configure<CookiePolicyOptions>(o => o.Secure = CookieSecurePolicy.Always);

var app = builder.Build();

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

app.Run();
