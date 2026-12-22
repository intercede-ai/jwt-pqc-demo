using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace PqcIdp.TestSite;

/// <summary>The TestSite's Content-Security-Policy (security review R7).</summary>
public static partial class SitePolicy
{
    [GeneratedRegex("<script[^>]*>(.*?)</script>", RegexOptions.Singleline)]
    private static partial Regex Script();

    /// <summary>
    /// The site has no scripts of its own. The one exception is the page the OpenID Connect handler
    /// writes to post the browser to the IdP. Its script is allowed by hash, taken from the
    /// library itself so that a library update cannot silently break sign-in.
    /// </summary>
    public static string For(string authority)
    {
        var page = new OpenIdConnectMessage { IssuerAddress = authority }.BuildFormPost();
        var script = Script().Match(page).Groups[1].Value;
        if (script.Length == 0) throw new InvalidOperationException("The OpenID Connect form post page has no script to allow.");
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        return $"default-src 'self'; script-src 'sha256-{hash}'; object-src 'none'; base-uri 'self'; " +
               $"frame-ancestors 'none'; form-action 'self' {new Uri(authority).GetLeftPart(UriPartial.Authority)}";
    }
}
