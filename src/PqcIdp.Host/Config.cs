using Open.IdentityServer.Models;
using PqcIdp.Shared;

namespace PqcIdp.Host;

/// <summary>In-memory clients and resources: one client and one API per route (brief, Phase 3).</summary>
public static class Config
{
    public static IEnumerable<IdentityResource> IdentityResources =>
    [
        new IdentityResources.OpenId(),
        new IdentityResources.Profile(),
        new IdentityResources.Email(),
    ];

    public static IEnumerable<ApiScope> ApiScopes(PocRoutes routes) => routes.All.Select(r => new ApiScope(r.Api, $"Test API ({r.Algorithm})"));

    // Access tokens follow the resource's AllowedAccessTokenSigningAlgorithms. Each token
    // requests one API only, so resources never need an algorithm in common.
    public static IEnumerable<ApiResource> ApiResources(PocRoutes routes) => routes.All.Select(r => new ApiResource(r.Api, $"Test API ({r.Algorithm})")
    {
        Scopes = { r.Api },
        AllowedAccessTokenSigningAlgorithms = { r.Algorithm },
    });

    public static IEnumerable<Client> Clients(PocRoutes routes, IConfiguration config)
    {
        var siteBase = config["TestSite:BaseUrl"]?.TrimEnd('/')
            ?? throw new InvalidOperationException("TestSite:BaseUrl is not configured.");

        foreach (var r in routes.All)
        {
            var secret = config[DevSecrets.ClientSecret(r.ClientId)]
                ?? throw new InvalidOperationException(
                    $"No client secret for {r.ClientId}. Run: dotnet run --project src/PqcIdp.KeyTool -- init");

            yield return new Client
            {
                ClientId = r.ClientId,
                ClientName = $"TestSite ({r.Label})",
                ClientSecrets = { new Secret(secret.Sha256()) },

                // Authorization code flow with PKCE for every client (brief, decision 3).
                AllowedGrantTypes = GrantTypes.Code,
                RequirePkce = true,
                AllowPlainTextPkce = false,

                RedirectUris = { siteBase + r.CallbackPath },
                PostLogoutRedirectUris = { siteBase + r.SignedOutCallbackPath },

                AllowedScopes = { "openid", "profile", "email", r.Api },
                AllowOfflineAccess = true,

                // ID tokens follow the client's algorithm list.
                AllowedIdentityTokenSigningAlgorithms = { r.Algorithm },

                RequireConsent = config.GetValue("Host:RequireConsent", false),
            };
        }
    }
}
