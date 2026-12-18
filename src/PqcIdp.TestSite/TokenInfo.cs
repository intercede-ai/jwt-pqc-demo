using Microsoft.IdentityModel.JsonWebTokens;

namespace PqcIdp.TestSite;

/// <summary>
/// What the pages show about a token: decoded header and claims, and sizes.
/// The complete token is never shown or logged (brief, Phase 4).
/// </summary>
public sealed record TokenInfo(
    string Name,
    string? Algorithm,
    string? KeyId,
    string? Type,
    int TokenLength,
    int SignatureLength,
    IReadOnlyList<KeyValuePair<string, string>> Claims)
{
    public static TokenInfo? From(string name, string? encoded)
    {
        if (string.IsNullOrEmpty(encoded)) return null;
        var jwt = new JsonWebToken(encoded);
        return new TokenInfo(
            name,
            jwt.Alg,
            jwt.Kid,
            jwt.Typ,
            encoded.Length,
            jwt.EncodedSignature.Length,
            jwt.Claims.Select(c => new KeyValuePair<string, string>(c.Type, c.Value)).ToList());
    }
}
