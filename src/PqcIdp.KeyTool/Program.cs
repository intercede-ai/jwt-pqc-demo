// Creates the POC's test keys and secrets and stores them in the shared .NET user-secrets
// store. It never prints key material or secrets, and never writes inside the repository.
//
//   dotnet run --project src/PqcIdp.KeyTool -- init [--force]
//     rsa      RS256 signing certificate (self-signed, RSA-2048, 1 year)
//     ML-DSA   ML-DSA-65 and ML-DSA-87 signing keys, stored as 32-byte seeds (brief, Phase 3)
//     secrets  a client secret for each TestSite client
//   dotnet run --project src/PqcIdp.KeyTool -- list      (names only)
//
// Existing values are kept unless --force is given.
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration.UserSecrets;
using PqcIdp.Shared;

var command = args.FirstOrDefault() ?? "help";
bool force = args.Contains("--force");
var path = PathHelper.GetSecretsPathFromSecretsId(DevSecrets.UserSecretsId);

switch (command)
{
    case "init":
        if (!MLDsa.IsSupported)
        {
            Console.Error.WriteLine("ML-DSA is not supported on this platform, so ML-DSA keys cannot be created here. " +
                "Run the KeyTool on Windows 11 24H2+ / Windows Server 2025, or Linux with OpenSSL 3.5+.");
            return 2;
        }

        var secrets = Load(path);
        int changed = 0;

        if (Set(secrets, DevSecrets.RsaSigningPfx, force, CreateRsaSigningPfx, out var rsaNote)) changed++;
        Console.WriteLine($"RS256     {rsaNote}");

        foreach (var route in PocRoutes.AllDefined.Where(r => r.IsMlDsa))
        {
            var parameterSet = route.MlDsaParameterSet!;
            var keyId = $"{route.Suffix}-poc-1";
            if (Set(secrets, DevSecrets.MlDsaSeed(route.Algorithm), force, (out string note) => CreateMlDsaSeed(parameterSet, out note), out var mlNote))
            {
                secrets[DevSecrets.MlDsaKeyId(route.Algorithm)] = keyId;
                changed++;
            }
            Console.WriteLine($"{route.Algorithm} {mlNote}{(mlNote.StartsWith("created") ? $", key id {keyId}" : "")}");
        }

        foreach (var route in PocRoutes.AllDefined)
        {
            if (Set(secrets, DevSecrets.ClientSecret(route.ClientId), force, NewClientSecret, out var note)) changed++;
            Console.WriteLine($"secret    {route.ClientId}: {note}");
        }

        if (changed > 0) Save(path, secrets);
        Console.WriteLine($"store     {path} ({changed} value(s) written)");
        return 0;

    case "list":
        foreach (var name in Load(path).Select(kv => kv.Key).Order()) Console.WriteLine(name);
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

// The 32-byte seed is the smallest complete form of an ML-DSA private key, and the seed APIs
// are not experimental in .NET 10, unlike PKCS#8 and certificates (SYSLIB5006).
static string CreateMlDsaSeed(MLDsaAlgorithm parameterSet, out string note)
{
    using var key = MLDsa.GenerateKey(parameterSet);
    byte[] seed = key.ExportMLDsaPrivateSeed();
    try
    {
        note = $"created {parameterSet.Name} key ({seed.Length}-byte seed; public key {parameterSet.PublicKeySizeInBytes} bytes)";
        return Convert.ToBase64String(seed);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(seed);
    }
}

static string NewClientSecret(out string note)
{
    note = "created (32 random bytes)";
    return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
}

static bool Set(JsonObject root, string key, bool force, Creator create, out string note)
{
    if (!force && root[key]?.GetValue<string>() is not null)
    {
        note = "kept existing value";
        return false;
    }
    root[key] = create(out note);
    return true;
}

static JsonObject Load(string path) =>
    File.Exists(path) ? (JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? []) : [];

static void Save(string path, JsonObject root)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
}

delegate string Creator(out string note);
