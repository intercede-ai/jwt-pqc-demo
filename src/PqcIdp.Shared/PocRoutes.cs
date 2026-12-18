using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;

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

    /// <summary>The FIPS 204 parameter set for an ML-DSA route; null for RS256.</summary>
    public MLDsaAlgorithm? MlDsaParameterSet => Algorithm switch
    {
        PocRoutes.MlDsa65 => MLDsaAlgorithm.MLDsa65,
        PocRoutes.MlDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => null,
    };
}

/// <summary>The routes this deployment runs.</summary>
public sealed class PocRoutes
{
    // JOSE algorithm names (RFC 7518, RFC 9964); same values as Microsoft.IdentityModel's SecurityAlgorithms.
    public const string RS256 = "RS256";
    public const string RS384 = "RS384";
    public const string MlDsa65 = "ML-DSA-65";
    public const string MlDsa87 = "ML-DSA-87";

    /// <summary>
    /// Configuration switch: set Pqc:EnableMlDsa=false to run RS256 only, for example on a
    /// platform without ML-DSA (brief, Phase 5 test 8). Defaults to true.
    /// </summary>
    public const string EnableMlDsaKey = "Pqc:EnableMlDsa";

    private static readonly PocRoute[] Defined =
    [
        new("rs256", RS256, "RS256, RSA-2048 (classical)"),
        new("rs3072", RS384, "RSA-3072, RS384 (classical)"),
        new("mldsa65", MlDsa65, "ML-DSA-65 (post-quantum)"),
        new("mldsa87", MlDsa87, "ML-DSA-87 (post-quantum, CNSA 2.0)"),
    ];

    public IReadOnlyList<PocRoute> All { get; }
    public bool MlDsaEnabled { get; }

    public PocRoutes(IConfiguration config)
    {
        MlDsaEnabled = config.GetValue(EnableMlDsaKey, true);
        All = MlDsaEnabled ? Defined : Defined.Where(r => !r.IsMlDsa).ToArray();
    }

    public PocRoute? Find(string suffix) => All.FirstOrDefault(r => r.Suffix == suffix);
    public PocRoute? ForScheme(string? scheme) => All.FirstOrDefault(r => r.Scheme == scheme);

    /// <summary>Every route that could be enabled; the KeyTool creates keys for all of them.</summary>
    public static IReadOnlyList<PocRoute> AllDefined => Defined;
}
