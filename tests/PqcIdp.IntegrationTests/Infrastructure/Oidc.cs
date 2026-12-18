using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests.Infrastructure;

public sealed record Tokens(string IdToken, string AccessToken, string? RefreshToken)
{
    public JsonWebToken Id => new(IdToken);
    public JsonWebToken Access => new(AccessToken);
}

/// <summary>
/// Gets tokens from the IdP exactly as the TestSite's client would (code flow, PKCE, client
/// secret), but keeps them, so tests can replay, tamper with and refresh them. The browser
/// signs in at the IdP; the redirect back to the TestSite is intercepted to take the code.
/// </summary>
public static class Oidc
{
    public static async Task<Tokens> SignInAsync(Stack stack, PocRoute route, Browser browser, string user = "alice")
    {
        var secret = stack.ReadSecrets()[DevSecrets.ClientSecret(route.ClientId)]!.GetValue<string>();
        var redirectUri = stack.Site + route.CallbackPath;
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var state = Base64Url(RandomNumberGenerator.GetBytes(16));

        var query = new Dictionary<string, string>
        {
            ["client_id"] = route.ClientId,
            ["redirect_uri"] = redirectUri,
            ["response_type"] = "code",
            ["response_mode"] = "query",
            ["scope"] = $"openid profile email offline_access {route.Api}",
            ["state"] = state,
            ["nonce"] = Base64Url(RandomNumberGenerator.GetBytes(16)),
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
        };
        var authorize = $"{stack.Idp}/connect/authorize?{string.Join('&', query.Select(kv => $"{kv.Key}={Uri.EscapeDataString(kv.Value)}"))}";

        browser.Login = (user, user);
        browser.StopAt = u => u.GetLeftPart(UriPartial.Path) == redirectUri;
        Browser.Page page;
        try { page = await browser.GetAsync(authorize); }
        finally { browser.StopAt = null; }

        var callback = page.Location ?? throw new InvalidOperationException($"No redirect back to the client; ended at {page.Url} ({page.Status}).");
        var parameters = System.Web.HttpUtility.ParseQueryString(callback.Query);
        if (parameters["state"] != state) throw new InvalidOperationException("State mismatch.");
        var code = parameters["code"] ?? throw new InvalidOperationException($"No code: {callback.Query}");

        return await TokenRequestAsync(stack, route.ClientId, secret, new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        });
    }

    public static Task<Tokens> RefreshAsync(Stack stack, PocRoute route, string refreshToken) =>
        TokenRequestAsync(stack, route.ClientId,
            stack.ReadSecrets()[DevSecrets.ClientSecret(route.ClientId)]!.GetValue<string>(),
            new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken });

    private static async Task<Tokens> TokenRequestAsync(Stack stack, string clientId, string secret, Dictionary<string, string> form)
    {
        form["client_id"] = clientId;
        form["client_secret"] = secret;
        using var http = new HttpClient();
        using var response = await http.PostAsync($"{stack.Idp}/connect/token", new FormUrlEncodedContent(form));
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"Token request failed: {json}");
        return new Tokens(
            json.TryGetProperty("id_token", out var id) ? id.GetString()! : "",
            json.GetProperty("access_token").GetString()!,
            json.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null);
    }

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>Calls a TestApi (or anything with a bearer token) and reports the outcome.</summary>
public static class Api
{
    public sealed record Outcome(HttpStatusCode Status, JsonElement? Body, string? WwwAuthenticate);

    public static async Task<Outcome> CallAsync(string baseUrl, string api, string token, string path = "whoami")
    {
        using var http = new HttpClient();
        var url = string.IsNullOrEmpty(api) ? $"{baseUrl}/{path}" : $"{baseUrl}/{api}/{path}";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http.SendAsync(request);
        JsonElement? body = null;
        if (response.IsSuccessStatusCode) body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return new Outcome(response.StatusCode, body, response.Headers.WwwAuthenticate.ToString());
    }
}
