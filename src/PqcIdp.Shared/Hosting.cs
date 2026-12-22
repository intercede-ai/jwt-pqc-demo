using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;

namespace PqcIdp.Shared;

/// <summary>What differs between a developer's machine and a public deployment (decisions D34).</summary>
public static class Hosting
{
    /// <summary>
    /// A whole KeyTool store (the text of its secrets.json) in one setting, PqcIdp__Store. In Azure
    /// it is a Key Vault reference. One setting, because names such as SigningKeys:ML-DSA-65:Seed
    /// are not usable as App Service setting names.
    /// </summary>
    public const string StoreSetting = "PqcIdp:Store";

    /// <summary>Loads the app's own store: from <see cref="StoreSetting"/> when set, otherwise from user secrets.</summary>
    public static void AddPocStore(this ConfigurationManager config, string storeId)
    {
        var store = config[StoreSetting];
        if (string.IsNullOrWhiteSpace(store))
        {
            config.AddUserSecrets(storeId);
            return;
        }

        // Never include the value in the message: it holds keys.
        try
        {
            using var _ = JsonDocument.Parse(store);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException(
                $"{StoreSetting} is set but is not JSON. In Azure this usually means the Key Vault reference did not resolve: " +
                "check the app's managed identity and its access to the vault.");
        }
        config.AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(store)));
    }

    /// <summary>Headers for every response of a public deployment (security review R7).</summary>
    public static void UsePublicSiteHeaders(this IApplicationBuilder app, string? contentSecurityPolicy = null) =>
        app.Use((context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var headers = context.Response.Headers;
                headers.TryAdd("X-Content-Type-Options", "nosniff");
                headers.TryAdd("Referrer-Policy", "no-referrer");
                headers.TryAdd("X-Robots-Tag", "noindex, nofollow");
                if (contentSecurityPolicy is not null)
                {
                    headers.TryAdd("X-Frame-Options", "DENY");
                    headers.TryAdd("Content-Security-Policy", contentSecurityPolicy);
                }
                return Task.CompletedTask;
            });
            return next(context);
        });
}
