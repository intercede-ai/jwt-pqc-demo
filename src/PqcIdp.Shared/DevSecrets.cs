namespace PqcIdp.Shared;

/// <summary>
/// Names of the values the KeyTool writes to the shared .NET user-secrets store ("pqcidp-dev").
/// The values themselves never go into the repository (brief, section 6).
/// </summary>
public static class DevSecrets
{
    public const string UserSecretsId = "pqcidp-dev";

    /// <summary>Base64 PKCS#12 (no password) holding the RS256 signing certificate and its private key.</summary>
    public const string RsaSigningPfx = "SigningKeys:Rsa:Pfx";

    /// <summary>Base64 32-byte ML-DSA private seed (FIPS 204 ξ) for an algorithm such as ML-DSA-65.</summary>
    public static string MlDsaSeed(string algorithm) => $"SigningKeys:{algorithm}:Seed";

    /// <summary>Key ID published in the JWKS for that algorithm's signing key.</summary>
    public static string MlDsaKeyId(string algorithm) => $"SigningKeys:{algorithm}:KeyId";

    /// <summary>Client secret of an OIDC client, e.g. web-rs256.</summary>
    public static string ClientSecret(string clientId) => $"Clients:{clientId}:Secret";
}
