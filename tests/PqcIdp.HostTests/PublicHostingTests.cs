using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using PqcIdp.Shared;
using PqcIdp.TestSite.Measurements;

namespace PqcIdp.HostTests;

/// <summary>What must hold before the apps face the internet (security review R5 to R7; decisions D34).</summary>
public sealed class PublicHostingTests
{
    private static async Task<HttpResponseMessage> LoginAsync(HttpClient browser, string password)
    {
        var html = await browser.GetStringAsync("/Account/Login");
        return await browser.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = "alice", ["Password"] = password, ["button"] = "login",
            ["__RequestVerificationToken"] = Html.Field(html, "__RequestVerificationToken")!,
        }));
    }

    [Theory]
    [InlineData("")]
    [InlineData("alice")]
    [InlineData("@Microsoft.KeyVault(SecretUri=https://unresolved)")]
    public void The_IdP_will_not_start_with_a_weak_or_missing_test_password(string password)
    {
        using var app = new HostApp { Settings = { ["TestUsers:Password"] = password } };
        Assert.Contains("TestUsers:Password must be set", Assert.ThrowsAny<Exception>(() => app.NewBrowser()).ToString());
    }

    [Fact]
    public void An_unknown_MFA_method_stops_the_IdP_and_lists_the_valid_ones()
    {
        using var app = new HostApp { Settings = { ["EntraMfa:Method"] = "pwd" } };
        Assert.Contains("Entra accepts one of: otp, fido", Assert.ThrowsAny<Exception>(() => app.NewBrowser()).ToString());
    }

    [Fact]
    public async Task The_login_page_says_it_is_for_evaluation_only()
    {
        using var app = new HostApp();
        Assert.Contains("Evaluation only.", await app.NewBrowser().GetStringAsync("/Account/Login"));
    }

    [Fact]
    public void An_unresolved_key_vault_reference_stops_the_IdP_with_a_clear_message()
    {
        using var app = new HostApp { Settings = { [Hosting.StoreSetting] = "@Microsoft.KeyVault(SecretUri=https://x)" } };
        Assert.Contains("Key Vault reference did not resolve", Assert.ThrowsAny<Exception>(() => app.NewBrowser()).ToString());
    }

    [Fact]
    public async Task Only_the_configured_password_works_and_guessing_is_limited()
    {
        using var app = new HostApp();
        using var browser = app.NewBrowser();
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(browser, "alice")).StatusCode); // the form again
        Assert.Equal(HttpStatusCode.Redirect, (await LoginAsync(browser, HostApp.Password)).StatusCode);
        HttpStatusCode last = default;
        for (int i = 0; i < 9; i++) last = (await LoginAsync(app.NewBrowser(), "guess")).StatusCode;
        Assert.Equal(HttpStatusCode.TooManyRequests, last);
    }

    [Fact]
    public async Task The_IdP_hides_versions_and_refuses_other_hosts()
    {
        using var app = new HostApp();
        using var browser = app.NewBrowser();
        var platform = await browser.GetStringAsync("/platform");
        Assert.Contains("\"mlDsaSupported\":true", platform);
        Assert.DoesNotContain("10.0", platform);
        using var forged = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration") { Headers = { Host = "evil.example" } };
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.SendAsync(forged)).StatusCode);
    }

    [Fact]
    public async Task Entra_requests_are_refused_when_the_feature_is_off()
    {
        using var app = new HostApp { Settings = { ["EntraMfa:AllowedTenants"] = "" } };
        using var browser = app.NewBrowser();
        using var response = await browser.PostAsync("/connect/authorize", new FormUrlEncodedContent(FakeEntra.Request(FakeEntra.Hint())));
        Assert.Contains("/home/error", response.Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync("/entra-mfa")).StatusCode);
    }

    private sealed class SiteApp : WebApplicationFactory<SiteSettings>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("Idp:Authority", "https://idp.example");
            builder.UseSetting("Api:BaseUrl", "https://api.example");
            builder.UseSetting(Hosting.StoreSetting,
                "{" + string.Join(",", PocRoutes.AllDefined.Select(r => $"\"{DevSecrets.ClientSecret(r.ClientId)}\":\"x\"")) + "}");
        }
    }

    [Fact]
    public async Task The_TestSite_sends_security_headers_and_hides_diagnostics()
    {
        using var app = new SiteApp();
        using var browser = app.CreateClient(new() { BaseAddress = new("https://localhost"), AllowAutoRedirect = false });
        using var page = await browser.GetAsync("/SignedOut");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var csp = page.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Contains("form-action 'self' https://idp.example", csp);
        Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("nosniff", page.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/diagnostics/backchannel-logout")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Error")).StatusCode);
    }
}
