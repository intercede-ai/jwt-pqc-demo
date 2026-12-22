using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;
using PqcIdp.TestSite;
using PqcIdp.TestSite.Measurements;
using PqcIdp.TestSite.Sessions;

var builder = WebApplication.CreateBuilder(args);
// The TestSite's own store: its client secrets only. It never sees a signing key (security review R1).
builder.Configuration.AddPocStore(DevSecrets.SiteStoreId);

var routes = new PocRoutes(builder.Configuration);
builder.Services.AddSingleton(routes);

using (var bootLog = LoggerFactory.Create(b => b.AddConsole()))
{
    PlatformStatus.CheckAtStartup(bootLog.CreateLogger("PqcIdp.TestSite"), "TestSite",
        mlDsaConfigured: routes.MlDsaEnabled);
}

var authority = builder.Configuration["Idp:Authority"]?.TrimEnd('/')
    ?? throw new InvalidOperationException("Idp:Authority is not configured.");
var requireHttps = builder.Configuration.GetValue("Idp:RequireHttpsMetadata", true);

var auth = builder.Services
    .AddAuthentication(o =>
    {
        o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultChallengeScheme = routes.All[0].Scheme;
    })
    .AddCookie(o =>
    {
        o.Cookie.Name = Measurer.AuthCookieName;
        o.LoginPath = "/";
    });

// Server-side sessions (brief, Phase 4): the ticket, tokens included, stays on the server and the
// cookie carries only a session key. TestSite:ServerSideSessions=false puts everything back in
// the cookie, to demonstrate the cookie size problem with ML-DSA tokens.
var serverSideSessions = builder.Configuration.GetValue("TestSite:ServerSideSessions", true);
builder.Services.AddSingleton(new SiteSettings(serverSideSessions));
builder.Services.AddMemoryCache();
if (serverSideSessions)
{
    builder.Services.AddSingleton<MemoryTicketStore>();
    builder.Services.AddSingleton<IPostConfigureOptions<CookieAuthenticationOptions>, TicketStoreSetup>();
}
builder.Services.AddScoped<Measurer>();
builder.Services.AddScoped<BackChannelLogout>();

// One OpenID Connect scheme per client, each with its own callback paths (brief, Phase 4).
foreach (var route in routes.All)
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

        // Send the authorize and end-session requests as auto-submitted form POSTs rather than
        // URLs: the end-session request carries the ID token as id_token_hint, and an ML-DSA
        // ID token (about 5-7 KB) is too long for a query string (IIS: 2,048 bytes by default;
        // Kestrel request line: 8 KB). RSK accepts POST at both endpoints (decisions D18).
        o.AuthenticationMethod = OpenIdConnectRedirectBehavior.FormPost;

        o.CallbackPath = route.CallbackPath;
        o.SignedOutCallbackPath = route.SignedOutCallbackPath;
        o.RemoteSignOutPath = route.RemoteSignOutPath;

        o.Scope.Clear();
        foreach (var scope in new[] { "openid", "profile", "email", "offline_access", route.Api }) o.Scope.Add(scope);

        o.GetClaimsFromUserInfoEndpoint = true;
        o.MapInboundClaims = false;

        // Tokens go into the authentication ticket: on the server with server-side sessions,
        // in the cookie without them.
        o.SaveTokens = true;

        o.Events = new OpenIdConnectEvents
        {
            // /signout signs the cookie out first (decisions D18), which with server-side sessions
            // also removes the stored ticket, so it hands over the ID token for id_token_hint here.
            OnRedirectToIdentityProviderForSignOut = ctx =>
            {
                if (string.IsNullOrEmpty(ctx.ProtocolMessage.IdTokenHint) && ctx.HttpContext.Items["id_token_hint"] is string hint)
                {
                    ctx.ProtocolMessage.IdTokenHint = hint;
                }
                return Task.CompletedTask;
            },
        };

        // Accept ID tokens signed with this route's algorithm only.
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = authority,
            ValidAlgorithms = [route.Algorithm],
            NameClaimType = "name",
        };
    });
}

builder.Services.AddHttpClient("idp", c => c.BaseAddress = new Uri(authority + "/"));
builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri(
    builder.Configuration["Api:BaseUrl"] ?? throw new InvalidOperationException("Api:BaseUrl is not configured.")));

// Mark every cookie Secure. Browsers accept Secure cookies from http://localhost.
builder.Services.Configure<CookiePolicyOptions>(o => o.Secure = CookieSecurePolicy.Always);

builder.Services.AddRazorPages(o =>
{
    o.Conventions.AuthorizeFolder("/");
    o.Conventions.AllowAnonymousToPage("/Index");
    o.Conventions.AllowAnonymousToPage("/SignedOut");
    o.Conventions.AllowAnonymousToPage("/Compare");
    o.Conventions.AllowAnonymousToPage("/Error");
});

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
    app.UsePublicSiteHeaders(SitePolicy.For(authority)); // security review R7
}

app.UseStaticFiles();
app.UseCookiePolicy();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// Sign in through one route's client, then return to a local page (default: Session).
app.MapGet("/signin/{suffix}", (string suffix, string? returnUrl) =>
{
    if (routes.Find(suffix) is not { } route) return Results.NotFound();
    var target = LocalUrl.IsLocal(returnUrl) ? returnUrl! : "/Session";
    return Results.Challenge(new AuthenticationProperties { RedirectUri = target }, [route.Scheme]);
});

// Sign out of the TestSite and, through the scheme that signed the user in, of the IdP.
app.MapPost("/signout", async (HttpContext http, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery) =>
{
    // The form carries an antiforgery token; minimal APIs do not check it on their own.
    if (!await antiforgery.IsRequestValidAsync(http)) return Results.BadRequest();

    var result = await http.AuthenticateAsync();
    var scheme = result.Properties?.Items[".AuthScheme"];
    http.Items["id_token_hint"] = result.Properties?.GetTokenValue("id_token");

    // Sign out of the cookie WITHOUT a RedirectUri. Given one, the cookie handler sets a 302 to
    // it; the OIDC handler's GET redirect used to overwrite that, but its form-post response
    // only writes a body, so the browser would follow the 302 and never reach the IdP's
    // end-session endpoint (found in Phase 3; decisions D18). With server-side sessions this
    // also deletes the stored ticket, so the ID token for id_token_hint was read above and is
    // handed to the OIDC handler through HttpContext.Items (OnRedirectToIdentityProviderForSignOut).
    await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    return scheme is null
        ? Results.Redirect("/SignedOut")
        : Results.SignOut(new AuthenticationProperties { RedirectUri = "/SignedOut" }, [scheme]);
}).RequireAuthorization();

// OpenID Connect Back-Channel Logout receiver (brief, Phase 5 test 9). Called by the IdP, not a browser.
app.MapPost("/backchannel-logout", (HttpContext http, BackChannelLogout handler) => handler.HandleAsync(http))
    .DisableAntiforgery();

// The last back-channel logout, for the integration tests: algorithm, key id, audience, sid
// and outcome only; never the token.
if (app.Environment.IsDevelopment()) // security review R6
{
    app.MapGet("/diagnostics/backchannel-logout", () =>
        BackChannelLogout.Last is { } last ? Results.Ok(last) : Results.NotFound());
}

app.MapRazorPages();
app.Run();
