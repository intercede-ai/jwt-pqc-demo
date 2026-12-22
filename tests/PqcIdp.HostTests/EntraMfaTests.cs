using System.Net;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace PqcIdp.HostTests;

/// <summary>The Entra external MFA step against Microsoft's provider requirements (docs/entra-external-mfa.md).</summary>
public sealed class EntraMfaTests(HostApp app) : IClassFixture<HostApp>
{
    private static async Task<HttpResponseMessage> SendAsync(HttpClient browser, Dictionary<string, string> request) =>
        await browser.PostAsync("/connect/authorize", new FormUrlEncodedContent(request));

    /// <summary>Sends an Entra request and returns the address of the MFA page it leads to.</summary>
    private static async Task<string> ReachPageAsync(HttpClient browser, Dictionary<string, string> request)
    {
        using var response = await SendAsync(browser, request);
        var location = response.Headers.Location?.ToString() ?? $"no redirect ({(int)response.StatusCode})";
        Assert.Contains("/entra-mfa?", location);
        return location;
    }

    private static async Task<(HttpResponseMessage Response, string Html)> SubmitAsync(HttpClient browser, string page, string code, string button = "verify")
    {
        var html = await browser.GetStringAsync(page);
        var post = await browser.PostAsync("/entra-mfa", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["returnUrl"] = Html.Field(html, "returnUrl")!, ["code"] = code, ["button"] = button,
            ["__RequestVerificationToken"] = Html.Field(html, "__RequestVerificationToken")!,
        }));
        if (post.Headers.Location is { } next) post = await browser.GetAsync(next);
        return (post, await post.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task The_right_code_returns_the_token_Entra_requires()
    {
        using var browser = app.NewBrowser();
        var page = await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint()));
        Assert.DoesNotContain("id_token_hint", page); // personal data stays out of the URL
        Assert.Contains("testuser@contoso.example", await browser.GetStringAsync(page));

        var (_, html) = await SubmitAsync(browser, page, "123456");
        Assert.Contains($"action='{FakeEntra.Redirect}'", html);
        Assert.Equal("state-1", Html.Field(html, "state"));

        // Validate as Entra would: from the published metadata, RS256, with the key's x5c present.
        var discovery = JsonDocument.Parse(await browser.GetStringAsync("/.well-known/openid-configuration")).RootElement;
        var jwks = await browser.GetStringAsync("/.well-known/openid-configuration/jwks");
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(Html.Field(html, "id_token"), new TokenValidationParameters
        {
            ValidIssuer = discovery.GetProperty("issuer").GetString(), ValidAudience = "entra-external-mfa",
            IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(), ValidAlgorithms = ["RS256"],
        });
        Assert.True(result.IsValid, result.Exception?.Message);
        var token = (JsonWebToken)result.SecurityToken;
        Assert.Equal(FakeEntra.Subject, token.Subject);
        Assert.Equal("nonce-1", token.GetPayloadValue<string>("nonce"));
        Assert.Equal("possessionorinherence", token.GetPayloadValue<string>("acr"));
        var amr = token.GetPayloadValue<JsonElement>("amr");
        Assert.Equal(JsonValueKind.Array, amr.ValueKind);
        Assert.Equal("otp", Assert.Single(amr.EnumerateArray()).GetString());

        var key = JsonDocument.Parse(jwks).RootElement.GetProperty("keys").EnumerateArray().Single(k => k.GetProperty("kid").GetString() == token.Kid);
        Assert.Equal(1, key.GetProperty("x5c").GetArrayLength());
        Assert.Equal(20, Base64UrlEncoder.DecodeBytes(token.Kid).Length); // a base64 key id, as Entra asks
    }

    public static TheoryData<string> Methods => new(PqcIdp.Host.EntraMfa.MfaMethods.All.Keys);

    // Whatever method is configured, Entra gets that one method, and an acr value it asked for that
    // the method's kind of factor satisfies.
    [Theory, MemberData(nameof(Methods))]
    public async Task The_configured_method_is_the_one_reported(string method)
    {
        using var configured = new HostApp { Settings = { ["EntraMfa:Method"] = method } };
        using var browser = configured.NewBrowser();
        var kind = PqcIdp.Host.EntraMfa.MfaMethods.All[method].Kind;
        var other = kind == "possession" ? "inherence" : "possession";
        string Ask(params string[] acr) => JsonSerializer.Serialize(new { id_token = new { acr = new { values = acr }, amr = new { values = new[] { method } } } });

        var page = await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint(), claims: Ask(other, "knowledgeor" + kind)));
        Assert.Contains("Evaluation only.", await browser.GetStringAsync(page));
        var token = new JsonWebToken(Html.Field((await SubmitAsync(browser, page, "123456")).Html, "id_token"));
        Assert.Equal(method, Assert.Single(token.GetPayloadValue<JsonElement>("amr").EnumerateArray()).GetString());
        Assert.Equal("knowledgeor" + kind, token.GetPayloadValue<string>("acr"));

        // Entra wants the other kind of factor: refused, not answered with a mismatch.
        using var refused = await SendAsync(browser, FakeEntra.Request(FakeEntra.Hint(), nonce: "n2", claims: Ask(other)));
        Assert.DoesNotContain("/entra-mfa", refused.Headers.Location?.ToString() ?? "");
    }

    public static TheoryData<string> BadRequests => new("forged signature", "wrong audience", "other tenant", "issuer of another tenant",
        "too old", "from the future", "no hint", "not a token", "no sub", "no oid", "no claims", "otp not accepted", "acr we cannot meet", "malformed claims");

    [Theory, MemberData(nameof(BadRequests))]
    public async Task A_request_that_is_not_genuine_or_not_ours_is_refused(string what)
    {
        const string Other = "99999999-0000-0000-0000-000000000000";
        var good = FakeEntra.Hint();
        var request = what switch
        {
            "forged signature" => FakeEntra.Request(FakeEntra.Hint(key: FakeEntra.OtherKey)),
            "wrong audience" => FakeEntra.Request(FakeEntra.Hint(aud: "another-app")),
            "other tenant" => FakeEntra.Request(FakeEntra.Hint(tid: Other)),
            "issuer of another tenant" => FakeEntra.Request(FakeEntra.Hint(iss: FakeEntra.Issuer(Other))),
            "too old" => FakeEntra.Request(FakeEntra.Hint(age: TimeSpan.FromMinutes(11))),
            "from the future" => FakeEntra.Request(FakeEntra.Hint(age: TimeSpan.FromMinutes(-6))),
            "no hint" => FakeEntra.Request(null),
            "not a token" => FakeEntra.Request("not-a-token"),
            "no sub" => FakeEntra.Request(FakeEntra.Hint(sub: null)),
            "no oid" => FakeEntra.Request(FakeEntra.Hint(oid: null)),
            "no claims" => FakeEntra.Request(good, claims: ""),
            "otp not accepted" => FakeEntra.Request(good, claims: """{"id_token":{"acr":{"values":["possession"]},"amr":{"values":["fido"]}}}"""),
            "acr we cannot meet" => FakeEntra.Request(good, claims: """{"id_token":{"acr":{"values":["inherence"]},"amr":{"values":["otp"]}}}"""),
            _ => FakeEntra.Request(good, claims: "{not json"),
        };
        using var browser = app.NewBrowser();
        using var response = await SendAsync(browser, request);
        Assert.DoesNotContain("/entra-mfa", response.Headers.Location?.ToString() ?? "");
        Assert.DoesNotContain("id_token'", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_wrong_code_gives_no_token()
    {
        using var browser = app.NewBrowser();
        var (response, html) = await SubmitAsync(browser, await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint())), "000000");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("That code is not right", html);
        Assert.Null(Html.Field(html, "id_token"));
    }

    [Fact]
    public async Task Cancel_tells_Entra_access_denied()
    {
        using var browser = app.NewBrowser();
        var (_, html) = await SubmitAsync(browser, await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint())), "", "cancel");
        Assert.Equal("access_denied", Html.Field(html, "error"));
        Assert.Equal("state-1", Html.Field(html, "state"));
        Assert.Null(Html.Field(html, "id_token"));
    }

    [Fact]
    public async Task A_completed_check_never_serves_another_request_or_user()
    {
        using var browser = app.NewBrowser();
        var (_, html) = await SubmitAsync(browser, await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint())), "123456");
        Assert.NotNull(Html.Field(html, "id_token"));

        await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint(), nonce: "nonce-2"));
        await ReachPageAsync(browser, FakeEntra.Request(FakeEntra.Hint(sub: "someone-else", oid: "oid-2")));
    }

    [Fact]
    public async Task The_page_does_nothing_without_an_Entra_request()
    {
        using var browser = app.NewBrowser();
        foreach (var url in new[] { "/entra-mfa", "/entra-mfa?returnUrl=https%3A%2F%2Fevil.example", "/entra-mfa?returnUrl=%2Fconnect%2Fauthorize%2Fcallback%3FauthzId%3Dnone" })
            Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task Discovery_and_keys_carry_a_content_length()
    {
        using var browser = app.NewBrowser();
        foreach (var path in new[] { "/.well-known/openid-configuration", "/.well-known/openid-configuration/jwks" })
        {
            using var response = await browser.GetAsync(path);
            var declared = Assert.Single(response.Content.Headers.NonValidated["Content-Length"]);
            Assert.Equal((await response.Content.ReadAsByteArrayAsync()).Length.ToString(), declared);
        }
    }
}
