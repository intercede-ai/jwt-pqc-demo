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
    // The user claims an enterprise API typically needs go into its access tokens, so the
    // "carol" user below produces realistically sized tokens (brief, Phase 5 test 10).
    public static IEnumerable<ApiResource> ApiResources(PocRoutes routes) => routes.All.Select(r => new ApiResource(r.Api, $"Test API ({r.Algorithm})")
    {
        Scopes = { r.Api },
        AllowedAccessTokenSigningAlgorithms = { r.Algorithm },
        UserClaims = { "role", "groups", "department", "employee_id" },
    });

    /// <summary>
    /// RSK's quickstart users (alice, bob), plus carol, who carries a claim set sized like a
    /// typical enterprise user: 8 roles and 25 group object ids, as an Entra-backed directory
    /// would emit them. Test identities only (brief, section 6).
    /// </summary>
    public static List<Open.IdentityServer.Test.TestUser> Users
    {
        get
        {
            var users = IdentityServerHost.Quickstart.UI.TestUsers.Users;
            var carol = new Open.IdentityServer.Test.TestUser
            {
                SubjectId = "52961048",
                Username = "carol",
                Password = "carol",
                Claims =
                {
                    new("name", "Carol Realistic-Claims"),
                    new("given_name", "Carol"),
                    new("family_name", "Realistic-Claims"),
                    new("email", "carol.realistic-claims@example.com"),
                    new("department", "Identity Platform Engineering"),
                    new("employee_id", "E-0052961048"),
                },
            };
            foreach (var role in new[] { "pki.operator", "pki.auditor", "helpdesk.agent", "card.issuer", "card.manager", "reports.viewer", "workflow.approver", "device.enroller" })
            {
                carol.Claims.Add(new("role", role));
            }
            // Deterministic GUID-shaped group ids, so token sizes are repeatable between runs.
            for (int i = 1; i <= 25; i++)
            {
                carol.Claims.Add(new("groups", new Guid(System.Security.Cryptography.MD5.HashData(System.Text.Encoding.UTF8.GetBytes($"group-{i}"))).ToString()));
            }
            users.Add(carol);
            return users;
        }
    }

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

                // RSK signs back-channel logout tokens with the default key (RS256), whatever
                // algorithm the client uses (PR #195; brief, Phase 5 test 9).
                BackChannelLogoutUri = siteBase + "/backchannel-logout",
                BackChannelLogoutSessionRequired = true,

                AllowedScopes = { "openid", "profile", "email", r.Api },
                AllowOfflineAccess = true,

                // ID tokens follow the client's algorithm list.
                AllowedIdentityTokenSigningAlgorithms = { r.Algorithm },

                RequireConsent = config.GetValue("Host:RequireConsent", false),
            };
        }
    }
}
