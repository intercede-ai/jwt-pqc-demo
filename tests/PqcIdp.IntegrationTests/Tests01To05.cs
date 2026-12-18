using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using PqcIdp.IntegrationTests.Infrastructure;

namespace PqcIdp.IntegrationTests;

/// <summary>Brief, Phase 5 tests 1 to 5, against the main stack.</summary>
[Collection(nameof(MainStack))]
public sealed class Tests01To05(MainStack main, ITestOutputHelper output)
{
    private Stack Stack => main.Stack;

    // 1. Sign-in and API call succeed for RS256, ML-DSA-65 and ML-DSA-87 (through the real
    //    TestSite, its OIDC handler and its API call), and sign-out ends the IdP session.
    [Theory]
    [MemberData(nameof(Routes.AllSuffixes), MemberType = typeof(Routes))]
    public async Task T01_sign_in_API_call_and_sign_out_succeed(string suffix)
    {
        var route = Routes.BySuffix(suffix);
        using var browser = new Browser();

        var session = await SiteFlows.SignInAsync(Stack, route, browser);
        // Both the ID token and the access token are reported as signed with the route's algorithm.
        Assert.Equal(2, Occurrences(session.Text, $"{route.Algorithm}, as configured"));

        var api = await browser.GetAsync($"{Stack.Site}/Api");
        Assert.Contains($"{route.Api} accepted the access token, validated with {route.Algorithm}", api.Text);

        var signedOut = await SiteFlows.SignOutAsync(Stack, browser);
        Assert.Equal("/SignedOut", signedOut.Url.AbsolutePath);
        Assert.False(await SiteFlows.IdpSessionAliveAsync(Stack, browser), "the IdP session should have ended");

        Report.Write("T01", new { route = route.Algorithm, signIn = "pass", api = "pass", signOut = "pass", idpSessionEnded = true }, output);
    }

    // 2. A changed payload and a changed signature are both rejected.
    [Theory]
    [MemberData(nameof(Routes.AllSuffixes), MemberType = typeof(Routes))]
    public async Task T02_changed_payload_and_changed_signature_are_rejected(string suffix)
    {
        var route = Routes.BySuffix(suffix);
        using var browser = new Browser();
        var tokens = await Oidc.SignInAsync(Stack, route, browser);

        var original = await Api.CallAsync(Stack.Api, route.Api, tokens.AccessToken);
        Assert.Equal(HttpStatusCode.OK, original.Status);

        var parts = tokens.AccessToken.Split('.');

        // Payload: change the subject, keep the header and signature.
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(parts[1])))!;
        payload["sub"] = "someone-else";
        var changedPayload = $"{parts[0]}.{Oidc.Base64Url(Encoding.UTF8.GetBytes(payload.ToJsonString()))}.{parts[2]}";
        var p = await Api.CallAsync(Stack.Api, route.Api, changedPayload);
        Assert.Equal(HttpStatusCode.Unauthorized, p.Status);

        // Signature: change one character in the middle (a whole 6-bit group, so it really changes).
        var sig = parts[2].ToCharArray();
        int i = sig.Length / 2;
        sig[i] = sig[i] == 'A' ? 'B' : 'A';
        var changedSignature = $"{parts[0]}.{parts[1]}.{new string(sig)}";
        var s = await Api.CallAsync(Stack.Api, route.Api, changedSignature);
        Assert.Equal(HttpStatusCode.Unauthorized, s.Status);

        Report.Write("T02", new { route = route.Algorithm, original = (int)original.Status, changedPayload = (int)p.Status, payloadError = p.WwwAuthenticate, changedSignature = (int)s.Status, signatureError = s.WwwAuthenticate }, output);
    }

    // 3. Wrong issuer, wrong audience and expired tokens are rejected. The tokens are minted
    //    with the IdP's own test signing key, so only the one property under test is wrong.
    [Theory]
    [MemberData(nameof(Routes.AllSuffixes), MemberType = typeof(Routes))]
    public async Task T03_wrong_issuer_wrong_audience_and_expired_are_rejected(string suffix)
    {
        var route = Routes.BySuffix(suffix);
        var keys = new TestKeys(Stack);
        var now = DateTime.UtcNow;

        var control = await Api.CallAsync(Stack.Api, route.Api, await keys.MintAccessTokenAsync(route.Algorithm, route.Api));
        Assert.Equal(HttpStatusCode.OK, control.Status);

        var issuer = await Api.CallAsync(Stack.Api, route.Api, await keys.MintAccessTokenAsync(route.Algorithm, route.Api, issuer: "http://localhost:6999"));
        var audience = await Api.CallAsync(Stack.Api, route.Api, await keys.MintAccessTokenAsync(route.Algorithm, "api-somewhere-else"));
        // Expired 10 minutes ago: beyond the default 5-minute clock skew.
        var expired = await Api.CallAsync(Stack.Api, route.Api,
            await keys.MintAccessTokenAsync(route.Algorithm, route.Api, expires: now.AddMinutes(-10), notBefore: now.AddMinutes(-20)));

        Assert.Equal(HttpStatusCode.Unauthorized, issuer.Status);
        Assert.Equal(HttpStatusCode.Unauthorized, audience.Status);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.Status);

        Report.Write("T03", new
        {
            route = route.Algorithm,
            control = (int)control.Status,
            wrongIssuer = new { status = (int)issuer.Status, issuer.WwwAuthenticate },
            wrongAudience = new { status = (int)audience.Status, audience.WwwAuthenticate },
            expired = new { status = (int)expired.Status, expired.WwwAuthenticate },
        }, output);
    }

    // 4. An RS256 token is rejected by the ML-DSA APIs, and an ML-DSA token by the RS256 API,
    //    even when the token is otherwise valid for that API (right issuer, audience, lifetime).
    [Fact]
    public async Task T04_tokens_signed_with_another_published_algorithm_are_rejected()
    {
        var keys = new TestKeys(Stack);
        var results = new List<object>();

        foreach (var api in new[] { Routes.Rs256, Routes.Rs3072, Routes.MlDsa65, Routes.MlDsa87 })
        {
            foreach (var signer in new[] { Routes.Rs256, Routes.Rs3072, Routes.MlDsa65, Routes.MlDsa87 })
            {
                // Minted for this API's audience: only the algorithm can be wrong.
                var outcome = await Api.CallAsync(Stack.Api, api.Api, await keys.MintAccessTokenAsync(signer.Algorithm, api.Api));
                var expected = signer == api ? HttpStatusCode.OK : HttpStatusCode.Unauthorized;
                Assert.True(expected == outcome.Status, $"{signer.Algorithm} token at {api.Api}: expected {expected}, got {outcome.Status}");
                results.Add(new { api = api.Api, signedWith = signer.Algorithm, status = (int)outcome.Status, outcome.WwwAuthenticate });
            }
        }

        // And with real IdP-issued tokens: RS256 to the ML-DSA APIs and ML-DSA-65 to the RS256 API.
        using var b1 = new Browser();
        var rs = await Oidc.SignInAsync(Stack, Routes.Rs256, b1);
        using var b2 = new Browser();
        var ml = await Oidc.SignInAsync(Stack, Routes.MlDsa65, b2);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Api.CallAsync(Stack.Api, Routes.MlDsa65.Api, rs.AccessToken)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Api.CallAsync(Stack.Api, Routes.MlDsa87.Api, rs.AccessToken)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Api.CallAsync(Stack.Api, Routes.Rs256.Api, ml.AccessToken)).Status);

        Report.Write("T04", results, output);
    }

    // 5. Refresh tokens return tokens signed with the correct algorithm.
    [Theory]
    [MemberData(nameof(Routes.AllSuffixes), MemberType = typeof(Routes))]
    public async Task T05_refresh_returns_tokens_with_the_route_algorithm(string suffix)
    {
        var route = Routes.BySuffix(suffix);
        using var browser = new Browser();
        var first = await Oidc.SignInAsync(Stack, route, browser);
        Assert.NotNull(first.RefreshToken);

        var refreshed = await Oidc.RefreshAsync(Stack, route, first.RefreshToken!);
        Assert.Equal(route.Algorithm, refreshed.Access.Alg);
        if (refreshed.IdToken.Length > 0) Assert.Equal(route.Algorithm, refreshed.Id.Alg);
        Assert.NotEqual(first.AccessToken, refreshed.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await Api.CallAsync(Stack.Api, route.Api, refreshed.AccessToken)).Status);

        Report.Write("T05", new
        {
            route = route.Algorithm,
            accessAlg = refreshed.Access.Alg,
            accessKid = refreshed.Access.Kid,
            idTokenReturned = refreshed.IdToken.Length > 0,
            idAlg = refreshed.IdToken.Length > 0 ? refreshed.Id.Alg : null,
            idHasAtHash = refreshed.IdToken.Length > 0 && refreshed.Id.TryGetPayloadValue<string>("at_hash", out _),
            newRefreshToken = refreshed.RefreshToken is not null && refreshed.RefreshToken != first.RefreshToken,
        }, output);
    }

    private static int Occurrences(string text, string value)
    {
        int count = 0, i = 0;
        while ((i = text.IndexOf(value, i, StringComparison.Ordinal)) >= 0) { count++; i += value.Length; }
        return count;
    }
}
