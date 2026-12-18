using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Shared;

namespace PqcIdp.TestSite.Measurements;

/// <summary>Sizes and timings for one route, as shown on the Compare page. Never holds tokens.</summary>
public sealed record RouteMeasurement(
    string Suffix,
    string Algorithm,
    DateTimeOffset MeasuredAt,
    string? KeyId,
    int IdTokenLength,
    int IdTokenSignatureLength,
    int AccessTokenLength,
    int AccessTokenSignatureLength,
    int PublicKeyBytes,
    CookieSize CookieIfTokensInCookie,
    int CookieActualBytes,
    double? ApiValidationMedianMs,
    double? ApiRoundTripMedianMs,
    int ApiCalls,
    double? LocalValidationMedianMicroseconds,
    int LocalValidations,
    string? Error);

public sealed record CookieSize(int Bytes, int Chunks);

/// <summary>
/// Measures the signed-in route: token and signature sizes, cookie size with and without
/// server-side sessions, the API's own validation time and a local signature validation
/// benchmark. Results are kept per browser (a random id in a cookie), in memory.
/// </summary>
public sealed class Measurer(
    IHttpClientFactory httpClientFactory,
    IOptionsMonitor<CookieAuthenticationOptions> cookieOptions,
    IOptionsMonitor<OpenIdConnectOptions> oidcOptions,
    IMemoryCache cache)
{
    public const string AuthCookieName = "pqcidp.testsite";
    private const string BrowserCookie = "pqcidp.compare";
    private const int ApiCalls = 10;
    private const int LocalValidations = 200;

    // ChunkingCookieManager.DefaultChunkSize: the most characters one Set-Cookie carries.
    private const int CookieChunkSize = 4050;

    /// <summary>The cookie the browser would carry if the ticket, tokens included, lived in it.</summary>
    public CookieSize CookieIfTokensInCookie(AuthenticateResult auth)
    {
        if (auth.Principal is null || auth.Properties is null) return new CookieSize(0, 0);
        var format = cookieOptions.Get(CookieAuthenticationDefaults.AuthenticationScheme).TicketDataFormat;
        var value = format.Protect(new AuthenticationTicket(auth.Principal, auth.Properties, CookieAuthenticationDefaults.AuthenticationScheme));
        int bytes = AuthCookieName.Length + 1 + value.Length;
        int chunks = bytes <= CookieChunkSize ? 0 : (int)Math.Ceiling(value.Length / (double)(CookieChunkSize - AuthCookieName.Length - 4));
        return new CookieSize(bytes, chunks);
    }

    public static int ActualAuthCookieBytes(HttpRequest request) =>
        request.Cookies.Where(c => c.Key.StartsWith(AuthCookieName, StringComparison.Ordinal))
            .Sum(c => c.Key.Length + 1 + c.Value.Length);

    public IReadOnlyDictionary<string, RouteMeasurement> ForBrowser(HttpContext http) =>
        BrowserId(http, create: false) is { } id && cache.Get<Dictionary<string, RouteMeasurement>>(id) is { } all
            ? all
            : new Dictionary<string, RouteMeasurement>();

    public async Task<RouteMeasurement> MeasureAsync(HttpContext http, PocRoute route)
    {
        var auth = await http.AuthenticateAsync();
        var idToken = auth.Properties?.GetTokenValue("id_token");
        var accessToken = auth.Properties?.GetTokenValue("access_token");
        if (idToken is null || accessToken is null)
        {
            throw new InvalidOperationException("The session holds no tokens to measure.");
        }

        var id = new JsonWebToken(idToken);
        var access = new JsonWebToken(accessToken);
        string? error = null;

        // The API's own validation time, as it reports it. The first call is a warm-up, so the
        // API's one-off discovery and JWKS fetch is not counted.
        var apiValidation = new List<double>();
        var apiRoundTrip = new List<double>();
        var client = httpClientFactory.CreateClient("api");
        for (int i = 0; i <= ApiCalls; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"/{route.Api}/whoami");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            var start = Stopwatch.GetTimestamp();
            using var response = await client.SendAsync(request);
            var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            if (!response.IsSuccessStatusCode)
            {
                error = $"The API refused the token: {(int)response.StatusCode}.";
                break;
            }
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (i == 0) continue;
            apiRoundTrip.Add(elapsed);
            apiValidation.Add(body.GetProperty("validationMs").GetDouble());
        }

        // Local benchmark: validate the access token's signature, issuer, audience, lifetime and
        // algorithm against the IdP's published keys, as an API would.
        double? localMedian = null;
        int publicKeyBytes = 0;
        var oidc = oidcOptions.Get(route.Scheme);
        var config = await oidc.ConfigurationManager!.GetConfigurationAsync(http.RequestAborted);
        // Size of the public key as published (the raw JWKS entry; SigningKeys holds converted keys).
        var jwk = config.JsonWebKeySet?.Keys.FirstOrDefault(k => k.Kid == access.Kid);
        publicKeyBytes = jwk switch
        {
            { Pub: { } pub } => Base64UrlEncoder.DecodeBytes(pub).Length,
            { N: { } n } => Base64UrlEncoder.DecodeBytes(n).Length,
            _ => 0,
        };

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = config.Issuer,
            ValidAudience = route.Api,
            ValidAlgorithms = [route.Algorithm],
            IssuerSigningKeys = config.SigningKeys,
        };
        var handler = new JsonWebTokenHandler();
        var first = await handler.ValidateTokenAsync(accessToken, parameters);
        if (!first.IsValid)
        {
            error ??= $"Local validation failed: {first.Exception?.Message}";
        }
        else
        {
            var samples = new double[LocalValidations];
            for (int i = 0; i < LocalValidations; i++)
            {
                var start = Stopwatch.GetTimestamp();
                var result = await handler.ValidateTokenAsync(accessToken, parameters);
                samples[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
                if (!result.IsValid) { error ??= "Local validation failed during the benchmark."; break; }
            }
            localMedian = Median(samples);
        }

        var measurement = new RouteMeasurement(
            route.Suffix, route.Algorithm, DateTimeOffset.UtcNow, access.Kid,
            idToken.Length, id.EncodedSignature.Length,
            accessToken.Length, access.EncodedSignature.Length,
            publicKeyBytes,
            CookieIfTokensInCookie(auth),
            ActualAuthCookieBytes(http.Request),
            apiValidation.Count > 0 ? Median(apiValidation) : null,
            apiRoundTrip.Count > 0 ? Median(apiRoundTrip) : null,
            apiValidation.Count,
            localMedian,
            localMedian is null ? 0 : LocalValidations,
            error);

        var browser = BrowserId(http, create: true)!;
        var all = cache.Get<Dictionary<string, RouteMeasurement>>(browser) ?? [];
        all[route.Suffix] = measurement;
        cache.Set(browser, all, TimeSpan.FromHours(8));
        return measurement;
    }

    private static string? BrowserId(HttpContext http, bool create)
    {
        if (http.Request.Cookies.TryGetValue(BrowserCookie, out var id) && Guid.TryParseExact(id, "N", out _))
        {
            return "compare:" + id;
        }
        if (!create) return null;
        id = Guid.NewGuid().ToString("N");
        http.Response.Cookies.Append(BrowserCookie, id, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            MaxAge = TimeSpan.FromHours(8),
        });
        return "compare:" + id;
    }

    private static double Median(IEnumerable<double> values)
    {
        var sorted = values.Order().ToArray();
        int mid = sorted.Length / 2;
        return sorted.Length % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    }
}

/// <summary>TestSite settings the pages show.</summary>
public sealed record SiteSettings(bool ServerSideSessions);
