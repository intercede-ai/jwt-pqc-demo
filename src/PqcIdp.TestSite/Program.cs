using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddUserSecrets(DevSecrets.UserSecretsId);

using (var bootLog = LoggerFactory.Create(b => b.AddConsole()))
{
    PlatformStatus.CheckAtStartup(bootLog.CreateLogger("PqcIdp.TestSite"), "TestSite",
        mlDsaConfigured: PocRoutes.All.Any(r => r.IsMlDsa));
}

var authority = builder.Configuration["Idp:Authority"]?.TrimEnd('/')
    ?? throw new InvalidOperationException("Idp:Authority is not configured.");
var requireHttps = builder.Configuration.GetValue("Idp:RequireHttpsMetadata", true);

var auth = builder.Services
    .AddAuthentication(o =>
    {
        o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultChallengeScheme = PocRoutes.All[0].Scheme;
    })
    .AddCookie(o =>
    {
        o.Cookie.Name = "pqcidp.testsite";
        o.LoginPath = "/";
    });

// One OpenID Connect scheme per client, each with its own callback paths (brief, Phase 4).
foreach (var route in PocRoutes.All)
{
    auth.AddOpenIdConnect(route.Scheme, route.Label, o =>
    {
        o.Authority = authority;
        o.RequireHttpsMetadata = requireHttps;
        o.ClientId = route.ClientId;
        o.ClientSecret = builder.Configuration[DevSecrets.ClientSecret(route.ClientId)]
            ?? throw new InvalidOperationException(
                $"No client secret for {route.ClientId}. Run: dotnet run --project src/PqcIdp.KeyTool -- init");

        // Authorization code flow with PKCE (brief, decision 3).
        o.ResponseType = "code";
        o.UsePkce = true;

        o.CallbackPath = route.CallbackPath;
        o.SignedOutCallbackPath = route.SignedOutCallbackPath;
        o.RemoteSignOutPath = route.RemoteSignOutPath;

        o.Scope.Clear();
        foreach (var scope in new[] { "openid", "profile", "email", "offline_access", route.Api }) o.Scope.Add(scope);

        o.GetClaimsFromUserInfoEndpoint = true;
        o.MapInboundClaims = false;

        // Phase 2 keeps tokens in the authentication cookie. Phase 4 moves sessions to a
        // server-side ticket store and keeps this as a switch to show the cookie size problem.
        o.SaveTokens = true;

        // Accept ID tokens signed with this route's algorithm only.
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = authority,
            ValidAlgorithms = [route.Algorithm],
            NameClaimType = "name",
        };
    });
}

builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri(
    builder.Configuration["Api:BaseUrl"] ?? throw new InvalidOperationException("Api:BaseUrl is not configured.")));

// Mark every cookie Secure. Browsers accept Secure cookies from http://localhost.
builder.Services.Configure<CookiePolicyOptions>(o => o.Secure = CookieSecurePolicy.Always);

builder.Services.AddRazorPages(o =>
{
    o.Conventions.AuthorizeFolder("/");
    o.Conventions.AllowAnonymousToPage("/Index");
    o.Conventions.AllowAnonymousToPage("/SignedOut");
});

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseStaticFiles();
app.UseCookiePolicy();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// Sign in through one route's client.
app.MapGet("/signin/{suffix}", (string suffix) =>
    PocRoutes.Find(suffix) is { } route
        ? Results.Challenge(new AuthenticationProperties { RedirectUri = "/Session" }, [route.Scheme])
        : Results.NotFound());

// Sign out of the TestSite and, through the scheme that signed the user in, of the IdP.
app.MapPost("/signout", async (HttpContext http, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery) =>
{
    // The form carries an antiforgery token; minimal APIs do not check it on their own.
    if (!await antiforgery.IsRequestValidAsync(http)) return Results.BadRequest();

    var result = await http.AuthenticateAsync();
    var scheme = result.Properties?.Items[".AuthScheme"];
    var properties = new AuthenticationProperties { RedirectUri = "/SignedOut" };
    return scheme is null
        ? Results.SignOut(properties, [CookieAuthenticationDefaults.AuthenticationScheme])
        : Results.SignOut(properties, [CookieAuthenticationDefaults.AuthenticationScheme, scheme]);
}).RequireAuthorization();

app.MapRazorPages();
app.Run();
