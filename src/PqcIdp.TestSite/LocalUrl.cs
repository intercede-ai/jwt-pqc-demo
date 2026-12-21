namespace PqcIdp.TestSite;

/// <summary>
/// Decides whether a return address stays on this site, so a sign-in link cannot be used to
/// send someone to another site afterwards (security review R3). The rules are those of
/// ASP.NET Core's <c>Url.IsLocalUrl</c> for a rooted path; that helper is not available to
/// minimal API endpoints.
/// </summary>
public static class LocalUrl
{
    public static bool IsLocal(string? url)
    {
        if (string.IsNullOrEmpty(url) || url[0] != '/') return false;

        // To a browser, "//host" and "/\host" are addresses on another host.
        if (url.Length > 1 && (url[1] == '/' || url[1] == '\\')) return false;

        // Browsers remove tabs and line breaks from a URL before reading it, so "/<tab>/host"
        // is "//host" to them. No control character belongs in a path.
        foreach (char c in url)
        {
            if (char.IsControl(c)) return false;
        }

        return true;
    }
}
