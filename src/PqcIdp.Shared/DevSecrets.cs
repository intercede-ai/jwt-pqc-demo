namespace PqcIdp.Shared;

/// <summary>
/// The two .NET user-secrets stores the KeyTool writes, and the names of their values.
/// The values themselves never go into the repository (brief, section 6).
/// </summary>
public static class DevSecrets
{
    /// <summary>
    /// The IdP's store: the signing keys, and the client secrets it registers. Only the Host
    /// reads it, and only the IdP container mounts it (security review R1).
    /// </summary>
    public const string IdpStoreId = "pqcidp-dev";

    /// <summary>
    /// The TestSite's store: its client secrets and nothing else. A relying party must never
    /// hold its identity provider's signing keys (security review R1).
    /// </summary>
    public const string SiteStoreId = "pqcidp-site";

    /// <summary>True for a value that belongs in the TestSite's store.</summary>
    public static bool IsSiteValue(string name) => name.StartsWith("Clients:", StringComparison.Ordinal);

    /// <summary>Base64 PKCS#12 (no password) holding the RS256 signing certificate and its private key.</summary>
    public const string RsaSigningPfx = "SigningKeys:Rsa:Pfx";

    /// <summary>Base64 PKCS#12 (no password) holding the RSA-3072 certificate for the RS384 route (brief addendum).</summary>
    public const string Rsa3072SigningPfx = "SigningKeys:Rsa3072:Pfx";

    /// <summary>The signing certificate of an RSA route: RS256 (RSA-2048) or RS384 (RSA-3072).</summary>
    public static string RsaSigningPfxFor(string algorithm) => algorithm switch
    {
        PocRoutes.RS256 => RsaSigningPfx,
        PocRoutes.RS384 => Rsa3072SigningPfx,
        _ => throw new ArgumentException($"{algorithm} is not an RSA route.", nameof(algorithm)),
    };

    /// <summary>
    /// Base64 DER of the previous (rotated-out) RSA certificate, public part only, still published
    /// for validation. For example "SigningKeys:Rsa3072:Previous:Cert".
    /// </summary>
    public static string RsaPreviousCert(string algorithm) =>
        RsaSigningPfxFor(algorithm).Replace(":Pfx", ":Previous:Cert", StringComparison.Ordinal);

    /// <summary>Base64 32-byte ML-DSA private seed (FIPS 204 ξ) for an algorithm such as ML-DSA-65.</summary>
    public static string MlDsaSeed(string algorithm) => $"SigningKeys:{algorithm}:Seed";

    /// <summary>Key ID published in the JWKS for that algorithm's signing key.</summary>
    public static string MlDsaKeyId(string algorithm) => $"SigningKeys:{algorithm}:KeyId";

    /// <summary>Base64 raw public key of the previous (rotated-out) key, still published for validation.</summary>
    public static string MlDsaPreviousPub(string algorithm) => $"SigningKeys:{algorithm}:Previous:Pub";

    /// <summary>Key ID of the previous key.</summary>
    public static string MlDsaPreviousKeyId(string algorithm) => $"SigningKeys:{algorithm}:Previous:KeyId";

    /// <summary>Client secret of an OIDC client, e.g. web-rs256.</summary>
    public static string ClientSecret(string clientId) => $"Clients:{clientId}:Secret";
}
