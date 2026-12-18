using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;

namespace PqcIdp.TestSite.Sessions;

/// <summary>What the last back-channel logout looked like. Never holds the token itself.</summary>
public sealed record BackChannelLogoutRecord(
    DateTimeOffset ReceivedAt, bool Valid, string? Algorithm, string? KeyId, string? Audience,
    string? Sid, int SessionsEnded, string? Error);

/// <summary>
/// OpenID Connect Back-Channel Logout 1.0 receiver. RSK signs logout tokens with its default
/// signing key, RS256 here, even for clients that use ML-DSA (PR #195), so RS256 is the one
/// algorithm accepted. Ends the matching server-side sessions by sid.
/// </summary>
public sealed class BackChannelLogout(
    PocRoutes routes,
    IOptionsMonitor<OpenIdConnectOptions> oidcOptions,
    IServiceProvider services,
    ILogger<BackChannelLogout> logger)
{
    private const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";
    public static BackChannelLogoutRecord? Last { get; private set; }

    public async Task<IResult> HandleAsync(HttpContext http)
    {
        var form = await http.Request.ReadFormAsync();
        var logoutToken = form["logout_token"].ToString();
        if (string.IsNullOrEmpty(logoutToken)) return Record(false, error: "no logout_token");

        // The IdP's published keys, from any route's scheme: they share one IdP.
        var config = await oidcOptions.Get(routes.All[0].Scheme).ConfigurationManager!.GetConfigurationAsync(http.RequestAborted);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(logoutToken, new TokenValidationParameters
        {
            ValidIssuer = config.Issuer,
            ValidAudiences = routes.All.Select(r => r.ClientId),
            ValidAlgorithms = [PocRoutes.RS256],
            IssuerSigningKeys = config.SigningKeys,
        });

        var jwt = result.SecurityToken as JsonWebToken;
        if (!result.IsValid || jwt is null)
        {
            return Record(false, jwt, error: result.Exception?.Message ?? "invalid logout token");
        }

        // Back-Channel Logout 1.0, section 2.6: the events claim must hold the logout event,
        // and a logout token must not carry a nonce.
        bool hasEvent = jwt.TryGetPayloadValue<JsonElement>("events", out var events)
            && events.ValueKind == JsonValueKind.Object && events.TryGetProperty(LogoutEvent, out _);
        if (!hasEvent || jwt.TryGetPayloadValue<string>("nonce", out _))
        {
            return Record(false, jwt, error: "not a logout token (events/nonce)");
        }

        var sid = jwt.TryGetPayloadValue<string>("sid", out var s) ? s : null;
        if (sid is null) return Record(false, jwt, error: "no sid");

        var store = services.GetService<MemoryTicketStore>();
        if (store is null)
        {
            // Tokens-in-cookie mode: there is no server-side state to end.
            return Record(true, jwt, sid, error: "server-side sessions are off; cookie sessions cannot be ended from the back channel");
        }

        int ended = store.RemoveBySid(sid);
        return Record(true, jwt, sid, ended);
    }

    private IResult Record(bool valid, JsonWebToken? jwt = null, string? sid = null, int ended = 0, string? error = null)
    {
        Last = new BackChannelLogoutRecord(DateTimeOffset.UtcNow, valid, jwt?.Alg, jwt?.Kid,
            jwt?.Audiences.FirstOrDefault(), sid, ended, error);
        logger.LogInformation("Back-channel logout: valid={Valid} alg={Alg} kid={Kid} aud={Aud} sessions ended={Ended} {Error}",
            valid, Last.Algorithm, Last.KeyId, Last.Audience, ended, error);
        return valid ? Results.Ok() : Results.BadRequest();
    }
}
