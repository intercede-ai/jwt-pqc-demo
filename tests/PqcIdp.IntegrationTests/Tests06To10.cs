using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using PqcIdp.IntegrationTests.Infrastructure;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests;

/// <summary>Brief, Phase 5 test 6: key rotation. Own stack, because it restarts the IdP and the API.</summary>
[Collection(nameof(RotationStack))]
public sealed class Test06KeyRotation(RotationStack rotation, ITestOutputHelper output)
{
    // ML-DSA-65 (seed keys, key id -N) and RSA-3072 / RS384 (certificates, key id thumbprint + alg).
    // Each case rotates only its own route's key, so the two cases share the stack safely.
    [Theory]
    [InlineData("mldsa65")]
    [InlineData("rs3072")]
    public async Task T06_rotated_key_keeps_old_tokens_valid_until_the_old_key_is_withdrawn(string suffix)
    {
        var stack = rotation.Stack;
        var route = Routes.BySuffix(suffix);
        var steps = new List<object>();

        // Token T1 from the first key.
        using var b1 = new Browser();
        var t1 = await Oidc.SignInAsync(stack, route, b1);
        Assert.Equal(route.Algorithm, t1.Access.Alg);
        Assert.Contains(t1.Access.Kid, await JwksKidsAsync(stack));
        Assert.Equal(HttpStatusCode.OK, (await Api.CallAsync(stack.Api, route.Api, t1.AccessToken)).Status);
        steps.Add(new { route = route.Algorithm, step = "issued T1", kid = t1.Access.Kid });

        // Rotate: sign with a new key, keep publishing the old public key.
        await stack.KeyToolAsync("rotate", route.Algorithm);
        await stack.RestartAsync("idp");
        var kids = await JwksKidsAsync(stack);
        Assert.Contains(t1.Access.Kid, kids);
        steps.Add(new { route = route.Algorithm, step = "rotated", jwks = kids });

        using var b2 = new Browser();
        var t2 = await Oidc.SignInAsync(stack, route, b2);
        Assert.Equal(route.Algorithm, t2.Access.Alg);
        Assert.NotEqual(t1.Access.Kid, t2.Access.Kid);
        Assert.Contains(t2.Access.Kid, kids);
        if (route.IsMlDsa) Assert.Equal(t1.Access.Kid[..^1] + "2", t2.Access.Kid);
        // The first T2 call meets a kid the API has not seen. ASP.NET Core's JwtBearer rejects
        // that request and only then asks for a JWKS refresh (at most once per RefreshInterval,
        // 1 s on this stack, 5 min by default), so a later request succeeds (decisions D25).
        var t2First = await Api.CallAsync(stack.Api, route.Api, t2.AccessToken);
        await Task.Delay(TimeSpan.FromSeconds(2));
        var t2Status = (await Api.CallAsync(stack.Api, route.Api, t2.AccessToken)).Status;
        var t1Status = (await Api.CallAsync(stack.Api, route.Api, t1.AccessToken)).Status;
        Assert.Equal(HttpStatusCode.OK, t2Status);
        Assert.Equal(HttpStatusCode.OK, t1Status);
        steps.Add(new { route = route.Algorithm, step = "after rotation", t2FirstCall = (int)t2First.Status, t2FirstError = t2First.WwwAuthenticate, t2AfterRefresh = (int)t2Status, t1 = (int)t1Status });

        // Withdraw the old public key.
        await stack.KeyToolAsync("withdraw", route.Algorithm);
        await stack.RestartAsync("idp");
        kids = await JwksKidsAsync(stack);
        Assert.DoesNotContain(t1.Access.Kid, kids);
        Assert.Contains(t2.Access.Kid, kids);

        // The API still holds the JWKS it fetched before the withdrawal, so T1 is still accepted
        // until the API's cache refreshes (IdentityModel's AutomaticRefreshInterval: 12 h by default).
        var staleT1 = (await Api.CallAsync(stack.Api, route.Api, t1.AccessToken)).Status;
        steps.Add(new { route = route.Algorithm, step = "withdrawn, API cache not yet refreshed", jwks = kids, t1 = (int)staleT1 });

        // Refresh the cache (restart the API), then T1 is rejected and T2 still accepted.
        await stack.RestartAsync("api");
        var t1After = await Api.CallAsync(stack.Api, route.Api, t1.AccessToken);
        var t2After = await Api.CallAsync(stack.Api, route.Api, t2.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, t1After.Status);
        Assert.Equal(HttpStatusCode.OK, t2After.Status);
        steps.Add(new { route = route.Algorithm, step = "withdrawn, API cache refreshed", t1 = (int)t1After.Status, t1Error = t1After.WwwAuthenticate, t2 = (int)t2After.Status });

        Report.Write("T06", steps, output);
    }

    private static async Task<List<string>> JwksKidsAsync(Stack stack)
    {
        using var http = new HttpClient();
        var jwks = await http.GetFromJsonAsync<JsonElement>($"{stack.Idp}/.well-known/openid-configuration/jwks");
        return jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()!).ToList();
    }
}

/// <summary>Brief, Phase 5 tests 7, 9 and 10, against the main stack.</summary>
[Collection(nameof(MainStack))]
public sealed class Tests07And09And10(MainStack main, ITestOutputHelper output)
{
    private Stack Stack => main.Stack;

    // 7. An API on the framework's default IdentityModel (8.19.2) keeps working with RS256 while
    //    the JWKS also holds ML-DSA (AKP) keys.
    [Fact]
    public async Task T07_default_IdentityModel_client_still_accepts_RS256_with_AKP_keys_published()
    {
        const int port = 6009; // 6006 and 6007 are the tuned nginx
        (await Shell.RunAsync("dotnet", ["build", "tests/PqcIdp.LegacyApi", "-nologo", "-v", "q"])).EnsureSuccess("Building the legacy API");
        using var legacy = Shell.Start("dotnet", ["run", "--no-build", "--project", "tests/PqcIdp.LegacyApi", "--urls", $"http://localhost:{port}"],
            new Dictionary<string, string> { ["Idp__Authority"] = Stack.Idp, ["Audience"] = Routes.Rs256.Api, ["ASPNETCORE_ENVIRONMENT"] = "Development" });
        try
        {
            using var http = new HttpClient();
            JsonElement version = default;
            var deadline = DateTime.UtcNow.AddSeconds(60);
            while (true)
            {
                try { version = await http.GetFromJsonAsync<JsonElement>($"http://localhost:{port}/version"); break; }
                catch (HttpRequestException) when (DateTime.UtcNow < deadline) { await Task.Delay(500); }
            }
            var identityModel = version.GetProperty("identityModelInformational").GetString() ?? "";
            Assert.StartsWith("8.19.2", identityModel);

            var jwks = await http.GetFromJsonAsync<JsonElement>($"{Stack.Idp}/.well-known/openid-configuration/jwks");
            var ktys = jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kty").GetString()).ToList();
            Assert.Contains("AKP", ktys);

            using var browser = new Browser();
            var rs = await Oidc.SignInAsync(Stack, Routes.Rs256, browser);
            var rsOutcome = await Api.CallAsync($"http://localhost:{port}", "", rs.AccessToken, "whoami");
            Assert.Equal(HttpStatusCode.OK, rsOutcome.Status);

            // For the record: what the old client does with an ML-DSA token (expected: cannot read AKP keys).
            var ml = await new TestKeys(Stack).MintAccessTokenAsync(PocRoutes.MlDsa65, Routes.Rs256.Api);
            var mlOutcome = await Api.CallAsync($"http://localhost:{port}", "", ml, "whoami");
            Assert.Equal(HttpStatusCode.Unauthorized, mlOutcome.Status);

            Report.Write("T07", new
            {
                identityModel,
                jwtBearer = version.GetProperty("jwtBearer").GetString(),
                jwksKeyTypes = ktys,
                rs256 = (int)rsOutcome.Status,
                mlDsa65 = (int)mlOutcome.Status,
                mlDsa65Error = mlOutcome.WwwAuthenticate,
            }, output);
        }
        finally
        {
            legacy.Kill(entireProcessTree: true);
        }
    }

    // 9. Back-channel logout works with the RS256 default key, also for a client that uses ML-DSA.
    [Fact]
    public async Task T09_back_channel_logout_is_signed_with_the_RS256_default_key_and_ends_the_session()
    {
        var route = Routes.MlDsa65;
        using var browser = new Browser();
        await SiteFlows.SignInAsync(Stack, route, browser);

        // The TestSite's last back-channel record before this sign-out, if any (other tests sign
        // out too). Comparing against it keeps both timestamps on the container's clock.
        using var http = new HttpClient();
        var before = await LastBackChannelLogoutAsync(http);
        DateTimeOffset? beforeAt = before is { } b ? b.GetProperty("receivedAt").GetDateTimeOffset() : null;

        // Sign out at the IdP directly (not through the TestSite), as a user would from another app.
        var trace = new List<string>();
        var page = await browser.GetAsync($"{Stack.Idp}/Account/Logout");
        await SiteFlows.FinishIdpLogoutAsync(page, browser, trace.Add);

        // The IdP calls the TestSite's back-channel endpoint; wait for a new record to arrive.
        JsonElement record = default;
        bool arrived = false;
        for (int i = 0; i < 40 && !arrived; i++)
        {
            if (await LastBackChannelLogoutAsync(http) is { } latest)
            {
                record = latest;
                arrived = beforeAt is null || latest.GetProperty("receivedAt").GetDateTimeOffset() > beforeAt;
            }
            if (!arrived) await Task.Delay(250);
        }

        Assert.True(arrived, $"no back-channel logout reached the TestSite within 10 s; {string.Join("; ", trace)}");
        Assert.True(record.GetProperty("valid").GetBoolean(), record.ToString());
        Assert.Equal(PocRoutes.RS256, record.GetProperty("algorithm").GetString());
        Assert.Equal(route.ClientId, record.GetProperty("audience").GetString());
        Assert.True(record.GetProperty("sessionsEnded").GetInt32() >= 1);

        // The TestSite session is gone: a protected page goes back to the IdP, which asks for a login.
        browser.Login = null;
        var after = await browser.GetAsync($"{Stack.Site}/Session");
        Assert.Equal("/Account/Login", after.Url.AbsolutePath);

        Report.Write("T09", new
        {
            client = route.ClientId,
            clientAlgorithm = route.Algorithm,
            logoutTokenAlgorithm = record.GetProperty("algorithm").GetString(),
            logoutTokenKid = record.GetProperty("keyId").GetString(),
            sessionsEnded = record.GetProperty("sessionsEnded").GetInt32(),
        }, output);
    }

    private async Task<JsonElement?> LastBackChannelLogoutAsync(HttpClient http)
    {
        using var r = await http.GetAsync($"{Stack.Site}/diagnostics/backchannel-logout");
        return r.IsSuccessStatusCode ? await r.Content.ReadFromJsonAsync<JsonElement>() : null;
    }

    // 10. Realistic claim sets through a reverse proxy. Measured against nginx with its default
    //     limits (recorded) and against the intended setup: nginx with 16 KB header buffers and
    //     server-side sessions (asserted). Records the limits.
    [Fact]
    public async Task T10_realistic_claims_through_a_reverse_proxy()
    {
        var bearer = new List<object>();
        var intendedFailures = new List<string>();

        // Bearer tokens for "carol" (8 roles, 25 groups) through nginx and directly to Kestrel.
        foreach (var route in new[] { Routes.Rs256, Routes.Rs3072, Routes.MlDsa65, Routes.MlDsa87 })
        {
            using var browser = new Browser();
            var tokens = await Oidc.SignInAsync(Stack, route, browser, user: "carol");
            Assert.Contains("groups", tokens.Access.Claims.Select(c => c.Type));
            var direct = await Api.CallAsync(Stack.Api, route.Api, tokens.AccessToken);
            var proxied = await Api.CallAsync(Stack.ProxyApi, route.Api, tokens.AccessToken);
            var tuned = await Api.CallAsync(Stack.TunedProxyApi, route.Api, tokens.AccessToken);
            Assert.Equal(HttpStatusCode.OK, direct.Status);
            if (tuned.Status != HttpStatusCode.OK) intendedFailures.Add($"{route.Algorithm} bearer: {(int)tuned.Status}");
            bearer.Add(new
            {
                route = route.Algorithm,
                accessTokenChars = tokens.AccessToken.Length,
                authorizationHeaderBytes = "Authorization: Bearer ".Length + tokens.AccessToken.Length,
                idTokenChars = tokens.IdToken.Length,
                direct = (int)direct.Status,
                viaNginxDefault = (int)proxied.Status,
                viaNginx16k = (int)tuned.Status,
            });
        }

        // The cookies "carol" would carry with tokens kept in the cookie, from the Compare page.
        var cookieSizes = new Dictionary<string, int>();
        using (var browser = new Browser())
        {
            browser.Login = ("carol", "carol");
            foreach (var route in new[] { Routes.Rs256, Routes.Rs3072, Routes.MlDsa65, Routes.MlDsa87 })
            {
                await browser.GetAsync($"{Stack.Site}/signin/{route.Suffix}?returnUrl=/Compare");
            }
            var compare = await browser.GetAsync($"{Stack.Site}/Compare");
            var row = Regex.Match(compare.Text, "Sign-in cookie if tokens are kept in it(.*?)Sign-in cookie as sent", RegexOptions.Singleline).Groups[1].Value;
            var sizes = Regex.Matches(row, "([\\d,]+) bytes").Select(m => int.Parse(m.Groups[1].Value.Replace(",", ""))).ToList();
            Assert.Equal(4, sizes.Count);
            cookieSizes["RS256"] = sizes[0];
            cookieSizes["RSA-3072 RS384"] = sizes[1];
            cookieSizes["ML-DSA-65"] = sizes[2];
            cookieSizes["ML-DSA-87"] = sizes[3];
            cookieSizes["server-side session"] = browser.CookieBytesFor(new Uri(Stack.Site + "/"));
        }

        // Send Cookie headers of exactly those sizes (one header line, as browsers do), both ways.
        var cookies = new List<object>();
        foreach (var (name, size) in cookieSizes)
        {
            var proxied = await SendCookieAsync(Stack.ProxySite, size);
            var tuned = await SendCookieAsync(Stack.TunedProxySite, size);
            var direct = await SendCookieAsync(Stack.Site, size);
            cookies.Add(new { cookie = name, cookieHeaderBytes = size, viaNginxDefault = proxied, viaNginx16k = tuned, direct });
        }

        // The limits themselves, found by bisection on the Cookie header size.
        int nginxLimit = await LargestAcceptedAsync(Stack.ProxySite, 1_000, 40_000);
        int tunedLimit = await LargestAcceptedAsync(Stack.TunedProxySite, 1_000, 40_000);
        int kestrelLimit = await LargestAcceptedAsync(Stack.Site, 1_000, 70_000);

        // id_token_hint in a query string (GET end-session), as a client without form-post would send it.
        using var hintBrowser = new Browser();
        var ml87 = await Oidc.SignInAsync(Stack, Routes.MlDsa87, hintBrowser, user: "carol");
        var hintUrl = $"{Stack.Idp}/connect/endsession?id_token_hint={ml87.IdToken}";
        var hint = await hintBrowser.SendAsync(new HttpRequestMessage(HttpMethod.Get, hintUrl));

        Report.Write("T10", new
        {
            bearer,
            cookies,
            nginxDefaultLargestCookieHeaderBytes = nginxLimit,
            nginx16kLargestCookieHeaderBytes = tunedLimit,
            kestrelLargestCookieHeaderBytes = kestrelLimit,
            endSessionGet = new { requestLineBytes = "GET ".Length + new Uri(hintUrl).PathAndQuery.Length + " HTTP/1.1".Length, status = (int)hint.Status },
        }, output);

        // Intended setup: server-side sessions, bearer tokens in the Authorization header, and
        // nginx with 16 KB header buffers. Everything in that setup must pass.
        Assert.Empty(intendedFailures);
        Assert.Equal(200, await SendCookieAsync(Stack.TunedProxySite, cookieSizes["server-side session"]));
    }

    private static async Task<int> SendCookieAsync(string baseUrl, int headerValueBytes)
    {
        const string prefix = "pqcidp.filler=";
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, baseUrl + "/SignedOut");
        request.Headers.TryAddWithoutValidation("Cookie", prefix + new string('a', Math.Max(1, headerValueBytes - prefix.Length)));
        try
        {
            using var response = await http.SendAsync(request);
            return (int)response.StatusCode;
        }
        catch (HttpRequestException)
        {
            return -1; // connection closed by the server
        }
    }

    private static async Task<int> LargestAcceptedAsync(string baseUrl, int low, int high)
    {
        // Invariant: low is accepted, high is not.
        if (await SendCookieAsync(baseUrl, high) == 200) return high;
        while (high - low > 1)
        {
            int mid = (low + high) / 2;
            if (await SendCookieAsync(baseUrl, mid) == 200) low = mid; else high = mid;
        }
        return low;
    }
}

/// <summary>Brief, Phase 5 test 8: a platform without ML-DSA (aspnet:10.0, OpenSSL 3.0).</summary>
[Collection(nameof(NoMlDsaStack))]
public sealed class Test08NoMlDsaPlatform(NoMlDsaStack noml, ITestOutputHelper output)
{
    private Stack Stack => noml.Stack;

    [Fact]
    public async Task T08a_RS256_still_works_when_ML_DSA_is_off()
    {
        using var http = new HttpClient();
        var platform = await http.GetFromJsonAsync<JsonElement>($"{Stack.Idp}/platform");
        Assert.False(platform.GetProperty("platform").GetProperty("mlDsaSupported").GetBoolean());
        Assert.False(platform.GetProperty("mlDsaEnabled").GetBoolean());

        var jwks = await http.GetFromJsonAsync<JsonElement>($"{Stack.Idp}/.well-known/openid-configuration/jwks");
        var ktys = jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kty").GetString()).ToList();
        Assert.All(ktys, k => Assert.Equal("RSA", k));
        Assert.Equal(2, ktys.Count); // RS256 (2048) and RS384 (3072)

        using var browser = new Browser();
        var session = await SiteFlows.SignInAsync(Stack, Routes.Rs256, browser);
        Assert.Contains("RS256, as configured", session.Text);
        var api = await browser.GetAsync($"{Stack.Site}/Api");
        Assert.Contains("validated with RS256", api.Text);
        var home = await browser.GetAsync($"{Stack.Site}/");
        Assert.Contains("ML-DSA routes are turned off by configuration", home.Text);
        Assert.Contains("Not supported", home.Text);
        Assert.Equal("/SignedOut", (await SiteFlows.SignOutAsync(Stack, browser)).Url.AbsolutePath);

        Report.Write("T08a", new
        {
            os = platform.GetProperty("platform").GetProperty("operatingSystem").GetString(),
            openSsl = platform.GetProperty("platform").GetProperty("openSsl").GetString(),
            mlDsaSupported = false,
            jwksKeyTypes = ktys,
            rs256SignInApiSignOut = "pass",
        }, output);
    }

    [Theory]
    [InlineData("pqcidp-host")]
    [InlineData("pqcidp-testsite")]
    [InlineData("pqcidp-testapi")]
    public async Task T08b_starting_with_ML_DSA_configured_fails_with_a_clear_message(string image)
    {
        // Each image gets the store compose gives its service: the IdP its own, the TestSite its own, the API none.
        string[] secretsMount = image switch
        {
            "pqcidp-host" => ["-v", $"{Stack.IdpSecretsDir}:/home/app/.microsoft/usersecrets/{DevSecrets.IdpStoreId}:ro"],
            "pqcidp-testsite" => ["-v", $"{Stack.SiteSecretsDir}:/home/app/.microsoft/usersecrets/{DevSecrets.SiteStoreId}:ro"],
            _ => [],
        };
        var sw = Stopwatch.StartNew();
        var result = await Shell.RunAsync("docker",
        [
            "run", "--rm",
            "-e", "ASPNETCORE_ENVIRONMENT=Development",
            "-e", "Pqc__EnableMlDsa=true",
            "-e", $"Idp__Authority={Stack.Idp}",
            "-e", $"TestSite__BaseUrl={Stack.Site}",
            "-e", $"Api__BaseUrl={Stack.Api}",
            .. secretsMount,
            $"{image}:{NoMlDsaStack.Tag}",
        ], timeout: TimeSpan.FromSeconds(60));

        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("configured to use ML-DSA, but this platform does not support it", result.Output);
        Assert.Contains("OpenSSL: 3.0", result.Output);

        var message = Regex.Match(result.Output, "PlatformNotSupportedException: (.*?)(\\r?\\n|$)").Groups[1].Value;
        Report.Write("T08b", new { image, exitCode = result.ExitCode, secondsToFail = Math.Round(sw.Elapsed.TotalSeconds, 1), message }, output);
    }
}
