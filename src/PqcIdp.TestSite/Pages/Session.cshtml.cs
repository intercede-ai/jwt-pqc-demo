using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqcIdp.Shared;

namespace PqcIdp.TestSite.Pages;

public class SessionModel : PageModel
{
    public PocRoute? Route { get; private set; }
    public TokenInfo? IdToken { get; private set; }
    public TokenInfo? AccessToken { get; private set; }
    public bool HasRefreshToken { get; private set; }
    public int AuthCookieBytes { get; private set; }
    public int AuthCookieChunks { get; private set; }
    public int CookieHeaderBytes { get; private set; }

    public async Task OnGetAsync()
    {
        var result = await HttpContext.AuthenticateAsync();
        var scheme = result.Properties?.Items[".AuthScheme"];
        Route = PocRoutes.All.FirstOrDefault(r => r.Scheme == scheme);

        IdToken = TokenInfo.From("ID token", result.Properties?.GetTokenValue("id_token"));
        AccessToken = TokenInfo.From("Access token", result.Properties?.GetTokenValue("access_token"));
        HasRefreshToken = !string.IsNullOrEmpty(result.Properties?.GetTokenValue("refresh_token"));

        // The authentication cookie may be split into chunks (name, nameC1, nameC2, ...).
        var auth = Request.Cookies.Where(c => c.Key.StartsWith("pqcidp.testsite", StringComparison.Ordinal)).ToList();
        AuthCookieBytes = auth.Sum(c => c.Key.Length + 1 + c.Value.Length);
        AuthCookieChunks = auth.Count(c => c.Key != "pqcidp.testsite");
        CookieHeaderBytes = Request.Headers.Cookie.ToString().Length;
    }
}
