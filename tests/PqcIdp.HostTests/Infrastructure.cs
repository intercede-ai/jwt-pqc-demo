using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using PqcIdp.Host.EntraMfa;
using PqcIdp.Shared;

namespace PqcIdp.HostTests;

/// <summary>A pretend Entra: signs hints with its own throwaway key and says what a real request looks like.</summary>
public static class FakeEntra
{
    public const string AppId = "11112222-bbbb-3333-cccc-4444dddd5555";
    public const string Tenant = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
    public const string Subject = "mBfcvuhSHkDWVgV72x2ruIYdSsPSvcj2R0qfc6mGEAA";
    public const string Redirect = "https://login.microsoftonline.com/common/federation/externalauthprovider";
    public static readonly RsaSecurityKey Key = new(RSA.Create(2048)) { KeyId = "entra-key" };
    public static readonly RsaSecurityKey OtherKey = new(RSA.Create(2048)) { KeyId = "entra-key" };
    public static string Issuer(string tenant) => $"https://login.microsoftonline.com/{tenant}/v2.0";

    public static readonly string Claims = JsonSerializer.Serialize(new { id_token = new {
        acr = new { essential = true, values = new[] { "possessionorinherence" } },
        amr = new { essential = true, values = new[] { "face", "fido", "fpt", "hwk", "iris", "otp", "pop", "retina", "sc", "sms", "swk", "tel", "vbm" } } } });

    public static OpenIdConnectConfiguration Metadata()
    {
        var c = new OpenIdConnectConfiguration { Issuer = "https://login.microsoftonline.com/{tenantid}/v2.0" };
        c.SigningKeys.Add(Key);
        return c;
    }

    /// <summary>A hint as Entra issues it: already expired when it arrives.</summary>
    public static string Hint(SecurityKey? key = null, string? aud = null, string tid = Tenant, string? iss = null,
        string? sub = Subject, string? oid = "oid-1", TimeSpan? age = null, string alg = "RS256")
    {
        var issued = DateTime.UtcNow - (age ?? TimeSpan.FromSeconds(5));
        var claims = new Dictionary<string, object> { ["tid"] = tid, ["preferred_username"] = "testuser@contoso.example" };
        if (sub is not null) claims["sub"] = sub;
        if (oid is not null) claims["oid"] = oid;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = iss ?? Issuer(tid), Audience = aud ?? AppId, IssuedAt = issued, NotBefore = issued, Expires = issued.AddSeconds(1),
            Claims = claims, SigningCredentials = new(key ?? Key, alg),
        });
    }

    public static Dictionary<string, string> Request(string? hint, string nonce = "nonce-1", string? claims = null) => new()
    {
        ["scope"] = "openid", ["response_type"] = "id_token", ["response_mode"] = "form_post", ["client_id"] = "entra-external-mfa",
        ["redirect_uri"] = Redirect, ["nonce"] = nonce, ["state"] = "state-1", ["id_token_hint"] = hint ?? "",
        ["claims"] = claims ?? Claims, ["client-request-id"] = Guid.NewGuid().ToString(),
    };
}

/// <summary>The real Host, in-process, in Production mode as it runs in Azure.</summary>
public class HostApp : WebApplicationFactory<EntraMfaOptions>
{
    public const string Address = "https://localhost";
    public const string Password = "a-long-test-password";
    private static readonly string Store = MakeStore();
    public Dictionary<string, string> Settings { get; } = new()
    {
        ["Idp:Authority"] = Address, ["TestSite:BaseUrl"] = "https://site.example", [Hosting.StoreSetting] = Store,
        ["TestUsers:Password"] = Password, ["EntraMfa:AppId"] = FakeEntra.AppId, ["EntraMfa:AllowedTenants"] = FakeEntra.Tenant,
    };

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Production");
        foreach (var (k, v) in Settings) builder.UseSetting(k, v);
        builder.ConfigureTestServices(s => s.AddSingleton<IConfigurationManager<OpenIdConnectConfiguration>>(
            new StaticConfigurationManager<OpenIdConnectConfiguration>(FakeEntra.Metadata())));
    }

    public HttpClient NewBrowser() => CreateClient(new() { BaseAddress = new(Address), AllowAutoRedirect = false, HandleCookies = true });

    /// <summary>Throwaway keys and secrets with the names the KeyTool uses.</summary>
    private static string MakeStore()
    {
        var store = new Dictionary<string, string>();
        foreach (var (alg, bits) in new[] { (PocRoutes.RS256, 2048), (PocRoutes.RS384, 3072) })
        {
            using var rsa = RSA.Create(bits);
            using var cert = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            store[DevSecrets.RsaSigningPfxFor(alg)] = Convert.ToBase64String(cert.Export(X509ContentType.Pkcs12));
        }
        foreach (var r in PocRoutes.AllDefined)
        {
            store[DevSecrets.ClientSecret(r.ClientId)] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            if (!r.IsMlDsa) continue;
            store[DevSecrets.MlDsaSeed(r.Algorithm)] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            store[DevSecrets.MlDsaKeyId(r.Algorithm)] = r.Suffix + "-test";
        }
        return JsonSerializer.Serialize(store);
    }
}

public static partial class Html
{
    [GeneratedRegex("<input[^>]*>")] private static partial Regex Inputs();
    public static string? Field(string html, string name)
    {
        var input = Inputs().Matches(html).Select(m => m.Value).FirstOrDefault(i => Regex.IsMatch(i, $"name=['\"]{name}['\"]"));
        return input is null ? null : WebUtility.HtmlDecode(Regex.Match(input, "value=['\"]([^'\"]*)['\"]").Groups[1].Value);
    }
}
