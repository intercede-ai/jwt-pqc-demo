using System.Net;
using System.Text.RegularExpressions;

namespace PqcIdp.IntegrationTests.Infrastructure;

/// <summary>
/// Just enough of a browser to drive the real sign-in and sign-out flows over HTTP:
/// follows redirects, submits the auto-posting forms that ASP.NET Core and RSK emit,
/// fills RSK's login form, and keeps cookies the way a browser does on localhost
/// (shared across ports, Secure cookies sent over http://localhost).
/// </summary>
public sealed partial class Browser : IDisposable
{
    private readonly HttpClient _http;
    private readonly Dictionary<(string Host, string Name, string Path), string> _cookies = new();

    public Browser()
    {
        _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
    }

    public sealed record Page(Uri Url, HttpStatusCode Status, string Html, Uri? Location)
    {
        public string Text => WebUtility.HtmlDecode(TagRegex().Replace(Html, " "));
    }

    /// <summary>Credentials to type into the IdP's login form if it appears.</summary>
    public (string User, string Password)? Login { get; set; }

    /// <summary>Navigation stops (without following) at a redirect whose target matches.</summary>
    public Func<Uri, bool>? StopAt { get; set; }

    public int CookieBytesFor(Uri url) => CookieHeader(url)?.Length ?? 0;

    public Task<Page> GetAsync(string url) => NavigateAsync(new HttpRequestMessage(HttpMethod.Get, url));

    public Task<Page> PostAsync(string url, IEnumerable<KeyValuePair<string, string>> form) =>
        NavigateAsync(new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) });

    private async Task<Page> NavigateAsync(HttpRequestMessage request)
    {
        for (int hops = 0; hops < 25; hops++)
        {
            var page = await SendAsync(request);

            if ((int)page.Status is >= 300 and < 400 && page.Location is { } next)
            {
                if (StopAt?.Invoke(next) == true) return page;
                request = new HttpRequestMessage(HttpMethod.Get, next);
                continue;
            }

            if (page.Status == HttpStatusCode.OK)
            {
                // Auto-submitting form_post / FormPost pages (ASP.NET Core OIDC handler and RSK).
                if (page.Html.Contains("document.forms[0].submit()", StringComparison.Ordinal)
                    && Html.Forms(page.Html).FirstOrDefault() is { } auto)
                {
                    var target = new Uri(page.Url, auto.Action);
                    if (StopAt?.Invoke(target) == true) return page;
                    request = new HttpRequestMessage(HttpMethod.Post, target) { Content = new FormUrlEncodedContent(auto.Fields) };
                    continue;
                }

                // RSK quickstart login form.
                if (page.Url.AbsolutePath.Equals("/Account/Login", StringComparison.OrdinalIgnoreCase)
                    && Login is { } login
                    && Html.Forms(page.Html).FirstOrDefault(f => f.Fields.Any(x => x.Key == "Username")) is { } form)
                {
                    var fields = form.Fields.Where(f => f.Key is not ("Username" or "Password" or "button" or "RememberLogin")).ToList();
                    fields.Add(new("Username", login.User));
                    fields.Add(new("Password", login.Password));
                    fields.Add(new("button", "login"));
                    request = new HttpRequestMessage(HttpMethod.Post, new Uri(page.Url, form.Action)) { Content = new FormUrlEncodedContent(fields) };
                    continue;
                }
            }

            return page;
        }
        throw new InvalidOperationException("Too many redirects.");
    }

    public async Task<Page> SendAsync(HttpRequestMessage request)
    {
        if (CookieHeader(request.RequestUri!) is { } cookies) request.Headers.TryAddWithoutValidation("Cookie", cookies);
        using var response = await _http.SendAsync(request);
        StoreCookies(request.RequestUri!, response);
        var html = await response.Content.ReadAsStringAsync();
        Uri? location = response.Headers.Location is { } l ? new Uri(request.RequestUri!, l) : null;
        return new Page(request.RequestUri!, response.StatusCode, html, location);
    }

    private string? CookieHeader(Uri url)
    {
        var matching = _cookies
            .Where(c => c.Key.Host == url.Host && url.AbsolutePath.StartsWith(c.Key.Path, StringComparison.Ordinal))
            .Select(c => $"{c.Key.Name}={c.Value}")
            .ToList();
        return matching.Count == 0 ? null : string.Join("; ", matching);
    }

    private void StoreCookies(Uri url, HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var headers)) return;
        foreach (var header in headers)
        {
            var parts = header.Split(';').Select(p => p.Trim()).ToArray();
            int eq = parts[0].IndexOf('=');
            if (eq <= 0) continue;
            var name = parts[0][..eq];
            var value = parts[0][(eq + 1)..];
            var path = "/";
            bool expired = false;
            foreach (var attr in parts.Skip(1))
            {
                var kv = attr.Split('=', 2);
                var key = kv[0].Trim().ToLowerInvariant();
                var val = kv.Length > 1 ? kv[1].Trim() : "";
                if (key == "path" && val.Length > 0) path = val;
                if (key == "max-age" && int.TryParse(val, out var age) && age <= 0) expired = true;
                if (key == "expires" && DateTimeOffset.TryParse(val, out var when) && when < DateTimeOffset.UtcNow) expired = true;
            }
            var id = (url.Host, name, path);
            if (expired || value.Length == 0) _cookies.Remove(id);
            else _cookies[id] = value;
        }
    }

    public void Dispose() => _http.Dispose();

    [GeneratedRegex("<[^>]+>")]
    private static partial Regex TagRegex();
}

/// <summary>Regex-level HTML form reading; enough for the handful of pages these apps render.</summary>
public static partial class Html
{
    public sealed record Form(string Action, List<KeyValuePair<string, string>> Fields);

    public static IEnumerable<Form> Forms(string html)
    {
        foreach (Match m in FormRegex().Matches(html))
        {
            var action = WebUtility.HtmlDecode(Attr(m.Groups[1].Value, "action") ?? "");
            var fields = new List<KeyValuePair<string, string>>();
            foreach (Match input in InputRegex().Matches(m.Groups[2].Value))
            {
                var attrs = input.Groups[1].Value;
                var type = Attr(attrs, "type")?.ToLowerInvariant();
                if (type is "submit" or "checkbox" or "button") continue;
                if (Attr(attrs, "name") is { } name)
                {
                    fields.Add(new(name, WebUtility.HtmlDecode(Attr(attrs, "value") ?? "")));
                }
            }
            yield return new Form(action, fields);
        }
    }

    /// <summary>The first element attribute value matching a CSS-class anchor, e.g. a.PostLogoutRedirectUri.</summary>
    public static string? AnchorHref(string html, string cssClass) =>
        Regex.Match(html, $"<a[^>]*class=\"{Regex.Escape(cssClass)}\"[^>]*href=\"([^\"]+)\"") is { Success: true } m
            ? WebUtility.HtmlDecode(m.Groups[1].Value) : null;

    public static string? IframeSrc(string html) =>
        Regex.Match(html, "<iframe[^>]*src=\"([^\"]+)\"") is { Success: true } m ? WebUtility.HtmlDecode(m.Groups[1].Value) : null;

    private static string? Attr(string attrs, string name)
    {
        var m = Regex.Match(attrs, $"\\b{name}\\s*=\\s*(\"([^\"]*)\"|'([^']*)')", RegexOptions.IgnoreCase);
        return m.Success ? (m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value) : null;
    }

    [GeneratedRegex("<form\\b([^>]*)>(.*?)</form>", RegexOptions.Singleline | RegexOptions.IgnoreCase)]
    private static partial Regex FormRegex();

    [GeneratedRegex("<input\\b([^>]*)>", RegexOptions.IgnoreCase)]
    private static partial Regex InputRegex();
}
