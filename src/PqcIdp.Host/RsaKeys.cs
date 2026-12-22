using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace PqcIdp.Host;

/// <summary>
/// RSA signing keys under a base64url key id, the certificate's SHA-1 thumbprint. Entra asks for a
/// base64-encoded kid; RSK's own id, hex thumbprint plus algorithm, is not valid base64. Each of our
/// certificates signs with one algorithm, so the algorithm suffix is not needed.
/// </summary>
public static class RsaKeys
{
    public static X509SecurityKey Key(X509Certificate2 certificate) =>
        new(certificate, Base64UrlEncoder.Encode(certificate.GetCertHash()));

    public static SigningCredentials Credential(X509Certificate2 certificate, string algorithm) => new(Key(certificate), algorithm);
}
