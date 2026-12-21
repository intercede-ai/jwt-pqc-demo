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

    private async Task<List<string>> ContainerLinesAsync(string service, string command) =>
        (await Stack.ComposeAsync(["exec", "-T", service, "sh", "-c", command])).Output
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
