// Creates the POC's test keys and secrets and stores them in the shared .NET user-secrets
// store. It never prints key material or secrets, and never writes inside the repository.
//
//   dotnet run --project src/PqcIdp.KeyTool -- init [--force]
//     rsa      RS256 signing certificate (self-signed, RSA-2048, 1 year)
//     secrets  client secrets for the TestSite's OIDC clients
//
// Existing values are kept unless --force is given.
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration.UserSecrets;
using PqcIdp.Shared;

string[] clientIds = ["web-rs256"];

var command = args.FirstOrDefault() ?? "help";
bool force = args.Contains("--force");
var path = PathHelper.GetSecretsPathFromSecretsId(DevSecrets.UserSecretsId);

switch (command)
{
    case "init":
        var secrets = Load(path);
        int changed = 0;

        if (Set(secrets, DevSecrets.RsaSigningPfx, force, CreateRsaSigningPfx, out var rsaNote)) changed++;
        Console.WriteLine($"rsa      {rsaNote}");

        foreach (var id in clientIds)
        {
            if (Set(secrets, DevSecrets.ClientSecret(id), force, NewClientSecret, out var note)) changed++;
            Console.WriteLine($"secret   {id}: {note}");
        }

        if (changed > 0) Save(path, secrets);
        Console.WriteLine($"store    {path} ({changed} value(s) written)");
        return 0;

    case "list":
        // Names only, never values.
        foreach (var kv in Flatten(Load(path))) Console.WriteLine(kv);
        return 0;

    default:
        Console.WriteLine("usage: KeyTool init [--force] | list");
        return command == "help" ? 0 : 1;
}

static string CreateRsaSigningPfx(out string note)
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest(
        "CN=PqcIdp POC RS256 token signing", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
    var now = DateTimeOffset.UtcNow;
    using var cert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(1));
    note = $"created RSA-2048 certificate, thumbprint {cert.Thumbprint}, expires {cert.NotAfter:yyyy-MM-dd}";
    return Convert.ToBase64String(cert.Export(X509ContentType.Pkcs12));
}

static string NewClientSecret(out string note)
{
    note = "created (32 random bytes)";
    return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
}

static bool Set(JsonObject root, string key, bool force, Creator create, out string note)
{
    if (!force && Get(root, key) is not null)
    {
        note = "kept existing value";
        return false;
    }
    root[key] = create(out note);
    return true;
}

static string? Get(JsonObject root, string key) => root[key]?.GetValue<string>();

static JsonObject Load(string path) =>
    File.Exists(path) ? (JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? []) : [];

static void Save(string path, JsonObject root)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
}

static IEnumerable<string> Flatten(JsonObject root) => root.Select(kv => kv.Key).Order();

delegate string Creator(out string note);
