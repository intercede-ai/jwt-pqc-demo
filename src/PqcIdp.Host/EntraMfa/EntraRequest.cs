using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace PqcIdp.Host.EntraMfa;

/// <summary>An Entra external MFA request whose id_token_hint has been validated.</summary>
/// <param name="Subject">sub of the hint. Entra requires the same value back.</param>
/// <param name="Acr">The one acr value to return.</param>
/// <param name="RequestId">Identifies this exact request, so a completed check cannot serve another.</param>
public sealed record EntraRequest(string Subject, string TenantId, string ObjectId, string DisplayName, string Acr, string RequestId);

/// <summary>Validates what Entra sends to the authorize endpoint. RSK itself ignores id_token_hint and claims there.</summary>
public sealed class EntraRequestReader(
    EntraMfaOptions options, IConfigurationManager<OpenIdConnectConfiguration> entraMetadata, TimeProvider clock, ILogger<EntraRequestReader> logger)
{
    /// <summary>The method this provider performs, in Entra's terms: a one-time password, a possession factor.</summary>
    public const string Amr = "otp";
    private static readonly string[] AcrWithPossession =
        ["possessionorinherence", "knowledgeorpossession", "knowledgeorpossessionorinherence", "possession"];

    // Entra issues the hint already expired and abandons the attempt after about five minutes, so
    // its age is checked against iat instead of exp. Every other check stays on.
    private static readonly TimeSpan MaximumAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>The validated request, or null and the reason in <c>Error</c>.</summary>
    public async Task<(EntraRequest Request, string Error)> ReadAsync(NameValueCollection parameters)
    {
        var hint = parameters["id_token_hint"];
        if (string.IsNullOrEmpty(hint)) return Refuse("no id_token_hint");

        var result = await ValidateAsync(hint);
        if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // Entra may have rolled its keys: fetch them again once (rate limited by the manager).
            entraMetadata.RequestRefresh();
            result = await ValidateAsync(hint);
        }
        if (!result.IsValid) return Refuse($"id_token_hint: {result.Exception?.GetType().Name}");

        var token = (JsonWebToken)result.SecurityToken;
        var age = clock.GetUtcNow() - new DateTimeOffset(token.IssuedAt, TimeSpan.Zero);
        if (token.IssuedAt == DateTime.MinValue || age > MaximumAge || age < -ClockSkew) return Refuse("id_token_hint is too old");

        var oid = Claim(token, "oid");
        if (string.IsNullOrEmpty(token.Subject) || oid is null) return Refuse("id_token_hint has no sub or oid");

        if (ChooseAcr(parameters["claims"]) is not { } acr) return Refuse("the requested acr and amr values do not allow a one-time password");

        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{hint}\n{parameters["nonce"]}\n{parameters["state"]}")));
        return (new EntraRequest(token.Subject, Claim(token, "tid")!, oid,
            Claim(token, "preferred_username") ?? Claim(token, "name") ?? "your account", acr, id), null);
    }

    private async Task<TokenValidationResult> ValidateAsync(string hint)
    {
        var entra = await entraMetadata.GetConfigurationAsync(CancellationToken.None);
        return await new JsonWebTokenHandler { MapInboundClaims = false }.ValidateTokenAsync(hint, new TokenValidationParameters
        {
            IssuerSigningKeys = entra.SigningKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidAudience = options.AppId,
            // The issuer names the tenant. It must be an allowed one, and agree with the tid claim.
            IssuerValidator = (issuer, token, _) =>
            {
                var tid = Claim((JsonWebToken)token, "tid");
                if (tid is not null && options.Tenants.Contains(tid, StringComparer.OrdinalIgnoreCase)
                    && string.Equals(issuer, entra.Issuer.Replace("{tenantid}", tid, StringComparison.OrdinalIgnoreCase), StringComparison.Ordinal))
                {
                    return issuer;
                }
                throw new SecurityTokenInvalidIssuerException("The tenant is not allowed.");
            },
            ValidateLifetime = false, // see MaximumAge
        });
    }

    /// <summary>
    /// The first requested acr value that a possession factor satisfies; null when there is none, or
    /// when the request lists methods without ours.
    /// </summary>
    private static string ChooseAcr(string claims)
    {
        if (string.IsNullOrEmpty(claims)) return null;
        try
        {
            using var json = JsonDocument.Parse(claims);
            var idToken = json.RootElement.GetProperty("id_token");
            if (Values(idToken, "amr") is { Count: > 0 } methods && !methods.Contains(Amr)) return null;
            return Values(idToken, "acr").FirstOrDefault(AcrWithPossession.Contains);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return null;
        }
    }

    private static List<string> Values(JsonElement idToken, string name) =>
        idToken.TryGetProperty(name, out var claim) && claim.TryGetProperty("values", out var values)
            ? values.EnumerateArray().Select(v => v.GetString()).ToList() : [];

    private static string Claim(JsonWebToken token, string name) =>
        token.TryGetPayloadValue<string>(name, out var value) && value.Length > 0 ? value : null;

    private (EntraRequest, string) Refuse(string reason)
    {
        logger.LogWarning("Entra external MFA request refused: {Reason}", reason);
        return (null, reason);
    }
}
