namespace PqcIdp.Shared;

/// <summary>
/// One route per signing algorithm: a TestSite client (web-{suffix}) and the API it calls
/// (api-{suffix}), both pinned to that algorithm. Shared by the Host, TestSite and TestApi.
/// </summary>
public sealed record PocRoute(string Suffix, string Algorithm, string Label)
{
    public string ClientId => $"web-{Suffix}";
    public string Api => $"api-{Suffix}";
    public string Scheme => $"oidc-{Suffix}";
    public string CallbackPath => $"/signin-{Suffix}";
    public string SignedOutCallbackPath => $"/signout-callback-{Suffix}";
    public string RemoteSignOutPath => $"/signout-{Suffix}";
    public bool IsMlDsa => Algorithm.StartsWith("ML-DSA-", StringComparison.Ordinal);
}

public static class PocRoutes
{
    // JOSE algorithm names (RFC 7518, RFC 9964); same values as Microsoft.IdentityModel's SecurityAlgorithms.
    public const string RS256 = "RS256";

    // Phase 2: classical baseline only. Phase 3 adds ML-DSA-65 and ML-DSA-87.
    public static readonly IReadOnlyList<PocRoute> All =
    [
        new("rs256", RS256, "RS256 (classical)"),
    ];

    public static PocRoute? Find(string suffix) => All.FirstOrDefault(r => r.Suffix == suffix);
}
