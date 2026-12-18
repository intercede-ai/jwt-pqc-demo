using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests.Infrastructure;

/// <summary>
/// Mints tokens with the stack's own test signing keys (the KeyTool's throwaway store), so
/// tests can produce tokens that are correctly signed but wrong in exactly one way: issuer,
/// audience, lifetime or algorithm. Signing uses Microsoft.IdentityModel, not hand-made
/// cryptography (brief, section 6).
/// </summary>
public sealed class TestKeys(Stack stack)
{
    public async Task<SigningCredentials> CredentialsAsync(string algorithm)
    {
        var secrets = stack.ReadSecrets();
        if (algorithm is PocRoutes.RS256 or PocRoutes.RS384)
        {
            var name = algorithm == PocRoutes.RS256 ? DevSecrets.RsaSigningPfx : DevSecrets.Rsa3072SigningPfx;
            var cert = X509CertificateLoader.LoadPkcs12(
                Convert.FromBase64String(secrets[name]!.GetValue<string>()), null, X509KeyStorageFlags.EphemeralKeySet);
            // Use the key id the IdP actually publishes for this RSA key.
            using var http = new HttpClient();
            var jwks = await http.GetFromJsonAsync<JsonElement>($"{stack.Idp}/.well-known/openid-configuration/jwks");
            var kid = jwks.GetProperty("keys").EnumerateArray()
                .First(k => k.GetProperty("kty").GetString() == "RSA" && k.GetProperty("alg").GetString() == algorithm).GetProperty("kid").GetString();
            return new SigningCredentials(new X509SecurityKey(cert, kid), algorithm);
        }

        var route = PocRoutes.AllDefined.First(r => r.Algorithm == algorithm);
        var seed = Convert.FromBase64String(secrets[DevSecrets.MlDsaSeed(algorithm)]!.GetValue<string>());
        var key = new MlDsaSecurityKey(MLDsa.ImportMLDsaPrivateSeed(route.MlDsaParameterSet!, seed))
        {
            KeyId = secrets[DevSecrets.MlDsaKeyId(algorithm)]!.GetValue<string>(),
        };
        CryptographicOperations.ZeroMemory(seed);
        return new SigningCredentials(key, algorithm);
    }

    /// <summary>An access token like the IdP's for <paramref name="audience"/>, signed with <paramref name="algorithm"/>.</summary>
    public async Task<string> MintAccessTokenAsync(
        string algorithm, string audience, string? issuer = null, DateTime? expires = null, DateTime? notBefore = null)
    {
        var now = DateTime.UtcNow;
        var nbf = notBefore ?? now.AddSeconds(-5);
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer ?? stack.Idp,
            Audience = audience,
            NotBefore = nbf,
            IssuedAt = nbf,
            Expires = expires ?? now.AddMinutes(10),
            TokenType = "at+jwt",
            Subject = new ClaimsIdentity([new Claim("sub", "818727"), new Claim("client_id", "minted-by-test"), new Claim("scope", audience)]),
            SigningCredentials = await CredentialsAsync(algorithm),
        });
    }
}
