using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using PqcIdp.IntegrationTests.Infrastructure;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests;

/// <summary>
/// Regression tests for the defects found in SECURITY-REVIEW.md. Each test fails on the code
/// as it was when the defect was found.
/// </summary>
[Collection(nameof(MainStack))]
public sealed class SecurityReviewTests(MainStack main, ITestOutputHelper output)
{
    private Stack Stack => main.Stack;

    // R1. A relying party must never hold its identity provider's signing keys. The TestSite
    //     used to mount, and load, the one store that held them.
    [Fact]
    public async Task R1_the_TestSite_cannot_read_the_IdP_signing_keys()
    {
        // The two stores, as the KeyTool wrote them.
        var idpStore = Stack.ReadSecrets().Select(kv => kv.Key).ToList();
        var siteStore = Stack.ReadSiteSecrets().Select(kv => kv.Key).ToList();
        Assert.Contains(idpStore, name => name.StartsWith("SigningKeys:", StringComparison.Ordinal));
        Assert.Equal(PocRoutes.AllDefined.Select(r => DevSecrets.ClientSecret(r.ClientId)).Order(), siteStore.Order());

        // What each running container can actually see under the user-secrets folder.
        const string Folder = "/home/app/.microsoft/usersecrets";
        var idpSees = await ContainerLinesAsync("idp", $"ls {Folder}");
        var siteSees = await ContainerLinesAsync("site", $"ls {Folder}");
        var siteSigningKeys = await ContainerLinesAsync("site", $"cat {Folder}/*/secrets.json | grep -c SigningKeys; true");
        var apiSees = await ContainerLinesAsync("api", $"ls {Folder} 2>/dev/null; true");

        Assert.Equal([DevSecrets.IdpStoreId], idpSees);
        Assert.Equal([DevSecrets.SiteStoreId], siteSees);
        Assert.Equal(["0"], siteSigningKeys);
        Assert.Empty(apiSees);

        Report.Write("R1", new { idpContainerStores = idpSees, siteContainerStores = siteSees, siteStoreValues = siteStore.Count, signingKeysVisibleToSite = 0, apiContainerStores = apiSees }, output);
    }

    // R2. The IdP took its issuer from each request's Host header and answered to any host name.
    [Fact]
    public async Task R2_the_issuer_is_fixed_and_unknown_host_names_are_refused()
    {
        using var http = new HttpClient();
        const string Discovery = "/.well-known/openid-configuration";

        var normal = await http.GetFromJsonAsync<JsonElement>(Stack.Idp + Discovery);
        Assert.Equal(Stack.Idp, normal.GetProperty("issuer").GetString());

        // A host name that passes the filter, on a port the IdP is not published at: the issuer
        // must not follow it. (Before the fix it became http://localhost:9.)
        using (var request = new HttpRequestMessage(HttpMethod.Get, Stack.Idp + Discovery))
        {
            request.Headers.Host = "localhost:9";
            using var response = await http.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var doc = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(Stack.Idp, doc.GetProperty("issuer").GetString());
        }

        // Another host name: refused by all three apps, and not echoed back.
        var refused = new List<object>();
        foreach (var url in new[] { Stack.Idp + Discovery, Stack.Site + "/", Stack.Api + "/" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Host = "evil.example";
            using var response = await http.SendAsync(request);
            var body = await response.Content.ReadAsStringAsync();
            Assert.True(HttpStatusCode.BadRequest == response.StatusCode, $"{url} with Host: evil.example returned {(int)response.StatusCode}");
            Assert.DoesNotContain("evil.example", body);
            refused.Add(new { url, status = (int)response.StatusCode });
        }

        Report.Write("R2", new { issuer = normal.GetProperty("issuer").GetString(), forgedHost = "evil.example", refused }, output);
    }

    // R3. The TestSite's sign-in link took a return address that a browser reads as another
    //     site: "/<tab>/host" becomes "//host" once the browser removes the tab.
    [Theory]
    [InlineData("/%09/evil.example/")]      // tab: the case found in the review
    [InlineData("/%0A/evil.example/")]      // line feed
    [InlineData("/%0D/evil.example/")]      // carriage return
    [InlineData("//evil.example/")]
    [InlineData("/%5Cevil.example/")]       // backslash
    [InlineData("https://evil.example/")]
    public async Task R3_sign_in_does_not_return_to_another_site(string returnUrl)
    {
        using var browser = new Browser { Login = ("alice", "alice") };
        var page = await browser.GetAsync($"{Stack.Site}/signin/{Routes.Rs256.Suffix}?returnUrl={returnUrl}");

        // An address that is not local is replaced by the default page.
        Assert.Equal($"{Stack.Site}/Session", page.Url.ToString());
        Report.Write("R3", new { returnUrl, endedAt = page.Url.ToString() }, output);
    }

    [Fact]
    public async Task R3_sign_in_still_returns_to_a_local_page()
    {
        using var browser = new Browser { Login = ("alice", "alice") };
        var page = await browser.GetAsync($"{Stack.Site}/signin/{Routes.Rs256.Suffix}?returnUrl=/Compare");
        Assert.Equal($"{Stack.Site}/Compare", page.Url.ToString());
    }

    private async Task<List<string>> ContainerLinesAsync(string service, string command) =>
        (await Stack.ComposeAsync(["exec", "-T", service, "sh", "-c", command])).Output
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
