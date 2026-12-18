using System.Net;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests.Infrastructure;

/// <summary>The TestSite's real flows, driven through the Browser.</summary>
public static class SiteFlows
{
    /// <summary>Signs in through the TestSite with one route's client; returns the Session page.</summary>
    public static async Task<Browser.Page> SignInAsync(Stack stack, PocRoute route, Browser browser, string user = "alice")
    {
        browser.Login = (user, user);
        var page = await browser.GetAsync($"{stack.Site}/signin/{route.Suffix}");
        if (page.Url.AbsolutePath != "/Session" || page.Status != HttpStatusCode.OK)
        {
            throw new InvalidOperationException($"Sign-in ended at {page.Url} ({page.Status}): {Excerpt(page.Text)}");
        }
        return page;
    }

    /// <summary>
    /// Signs out through the TestSite's button, then does what the IdP's logged-out page does in a
    /// browser: loads its sign-out iframe and follows the link back to the TestSite.
    /// </summary>
    public static async Task<Browser.Page> SignOutAsync(Stack stack, Browser browser)
    {
        var any = await browser.GetAsync($"{stack.Site}/Session");
        var form = Html.Forms(any.Html).First(f => f.Action == "/signout");
        var page = await browser.PostAsync($"{stack.Site}/signout", form.Fields);
        return await FinishIdpLogoutAsync(page, browser);
    }

    /// <param name="trace">Optional: told what happened to the sign-out iframe, which is what makes
    /// the IdP send back-channel logout notifications. For a test's failure message.</param>
    public static async Task<Browser.Page> FinishIdpLogoutAsync(Browser.Page page, Browser browser, Action<string>? trace = null)
    {
        if (page.Url.AbsolutePath.Equals("/Account/Logout", StringComparison.OrdinalIgnoreCase)
            && Html.Forms(page.Html).FirstOrDefault(f => f.Fields.Any(x => x.Key == "logoutId")) is { } prompt)
        {
            // Logout prompt (shown when there is no valid id_token_hint): answer yes.
            page = await browser.PostAsync(new Uri(page.Url, prompt.Action).ToString(), prompt.Fields);
        }
        if (Html.IframeSrc(page.Html) is { } iframe)
        {
            var frame = await browser.GetAsync(new Uri(page.Url, iframe).ToString());
            trace?.Invoke($"sign-out iframe {new Uri(page.Url, iframe).AbsolutePath} returned {(int)frame.Status}");
        }
        else
        {
            trace?.Invoke($"no sign-out iframe on {page.Url.AbsolutePath} ({(int)page.Status}): {Excerpt(page.Text)}");
        }
        if (Html.AnchorHref(page.Html, "PostLogoutRedirectUri") is { } back)
        {
            page = await browser.GetAsync(new Uri(page.Url, back).ToString());
        }
        return page;
    }

    /// <summary>True if the IdP still has a session: a protected TestSite page signs straight in.</summary>
    public static async Task<bool> IdpSessionAliveAsync(Stack stack, Browser browser)
    {
        browser.Login = null;
        var page = await browser.GetAsync($"{stack.Site}/Session");
        return page.Url.AbsolutePath == "/Session";
    }

    public static string Excerpt(string text) =>
        System.Text.RegularExpressions.Regex.Replace(text, "\\s+", " ").Trim() is var t && t.Length > 400 ? t[..400] + "…" : text;
}
