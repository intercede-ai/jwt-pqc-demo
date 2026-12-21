// Creates the POC's test keys and secrets and stores them in two .NET user-secrets stores:
//   the IdP's store ("pqcidp-dev"):       signing keys, and the client secrets it registers
//   the TestSite's store ("pqcidp-site"): its client secrets only, copied from the IdP's store
// The TestSite never gets a signing key (security review R1). The tool never prints key
// material or secrets, and never writes inside the repository.
//
//   dotnet run --project src/PqcIdp.KeyTool -- init [--force]
//     rsa      RS256 signing certificate (self-signed, RSA-2048, 1 year)
//     rsa3072  RS384 signing certificate (self-signed, RSA-3072, 1 year; brief addendum)
//     ML-DSA   ML-DSA-65 and ML-DSA-87 signing keys, stored as 32-byte seeds (brief, Phase 3)
//     secrets  a client secret for each TestSite client
//   dotnet run --project src/PqcIdp.KeyTool -- list      (names only)
//   dotnet run --project src/PqcIdp.KeyTool -- rotate ML-DSA-65
//     new signing key (key id -N+1); the old key's PUBLIC key is kept as Previous:Pub so the
//     IdP keeps publishing it for tokens already issued. The old seed is deleted.
//   dotnet run --project src/PqcIdp.KeyTool -- rotate RS384     (or RS256)
//     new RSA certificate of the same size; the old certificate's PUBLIC part is kept as
//     Previous:Cert (key id: thumbprint + algorithm, as RSK publishes it). The old PFX is deleted.
//   dotnet run --project src/PqcIdp.KeyTool -- withdraw ML-DSA-65  (or RS384, ...)
//     stop publishing the previous public key (brief, Phase 5 test 6)
//
// Existing values are kept unless --force is given. --store <folder> writes <folder>/idp/secrets.json
// and <folder>/site/secrets.json instead of the user-secrets stores (the integration tests use
// a temporary folder).
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration.UserSecrets;
using PqcIdp.Shared;

var command = args.FirstOrDefault() ?? "help";
bool force = args.Contains("--force");
var storeIndex = Array.IndexOf(args, "--store");
var storeFolder = storeIndex >= 0 && storeIndex + 1 < args.Length ? Path.GetFullPath(args[storeIndex + 1]) : null;
// The IdP's store. Everything except "init" and "list" works on this one only.
var path = storeFolder is null
    ? PathHelper.GetSecretsPathFromSecretsId(DevSecrets.IdpStoreId)
    : Path.Combine(storeFolder, "idp", "secrets.json");
// The TestSite's store.
var sitePath = storeFolder is null
    ? PathHelper.GetSecretsPathFromSecretsId(DevSecrets.SiteStoreId)
    : Path.Combine(storeFolder, "site", "secrets.json");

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

        if (Set(secrets, DevSecrets.RsaSigningPfx, force, (out string n2) => CreateRsaSigningPfx(2048, "RS256", out n2), out var rsaNote)) changed++;
        Console.WriteLine($"RS256     {rsaNote}");

        if (Set(secrets, DevSecrets.Rsa3072SigningPfx, force, (out string n3) => CreateRsaSigningPfx(3072, "RS384", out n3), out var rsa3072Note)) changed++;
        Console.WriteLine($"RS384     {rsa3072Note}");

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
        Console.WriteLine($"store     {path} (IdP: {changed} value(s) written)");

        // The TestSite's store is rebuilt from the IdP's: the client secrets and nothing else,
        // so a signing key can never end up in it (security review R1).
        var site = new JsonObject();
        foreach (var (name, value) in secrets.Where(kv => DevSecrets.IsSiteValue(kv.Key)))
        {
            site[name] = value!.GetValue<string>();
        }
        bool siteChanged = !JsonNode.DeepEquals(site, Load(sitePath));
        if (siteChanged) Save(sitePath, site);
        Console.WriteLine($"store     {sitePath} (TestSite: {site.Count} client secret(s), {(siteChanged ? "written" : "unchanged")})");
        return 0;

    case "rotate":
    case "withdraw":
    {
        var algorithm = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal) && a != args.ElementAtOrDefault(storeIndex + 1));
        var route = PocRoutes.AllDefined.FirstOrDefault(r => r.Algorithm == algorithm);
        if (route is null || algorithm is null)
        {
            Console.Error.WriteLine("usage: KeyTool rotate|withdraw RS256|RS384|ML-DSA-65|ML-DSA-87 [--store <folder>]");
            return 1;
        }

        var store = Load(path);
        if (!route.IsMlDsa) return RotateOrWithdrawRsa(command, algorithm, path, store);

        if (command == "withdraw")
        {
            bool removed = store.Remove(DevSecrets.MlDsaPreviousPub(algorithm));
            store.Remove(DevSecrets.MlDsaPreviousKeyId(algorithm));
            Save(path, store);
            Console.WriteLine(removed ? $"{algorithm}: previous public key withdrawn" : $"{algorithm}: no previous key to withdraw");
            return 0;
        }

        var oldSeed = store[DevSecrets.MlDsaSeed(algorithm)]?.GetValue<string>();
        var oldKeyId = store[DevSecrets.MlDsaKeyId(algorithm)]?.GetValue<string>();
        if (oldSeed is null || oldKeyId is null)
        {
            Console.Error.WriteLine($"No {algorithm} key to rotate. Run init first.");
            return 1;
        }

        // Keep only the old PUBLIC key, for validation; the old private seed is replaced.
        byte[] seedBytes = Convert.FromBase64String(oldSeed);
        try
        {
            using var oldKey = MLDsa.ImportMLDsaPrivateSeed(route.MlDsaParameterSet!, seedBytes);
            store[DevSecrets.MlDsaPreviousPub(algorithm)] = Convert.ToBase64String(oldKey.ExportMLDsaPublicKey());
            store[DevSecrets.MlDsaPreviousKeyId(algorithm)] = oldKeyId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedBytes);
        }

        int dash = oldKeyId.LastIndexOf('-');
        string newKeyId = dash > 0 && int.TryParse(oldKeyId.AsSpan(dash + 1), out int n)
            ? string.Concat(oldKeyId.AsSpan(0, dash), "-", (n + 1).ToString())
            : oldKeyId + "-2";
        store[DevSecrets.MlDsaSeed(algorithm)] = CreateMlDsaSeed(route.MlDsaParameterSet!, out var rotated);
        store[DevSecrets.MlDsaKeyId(algorithm)] = newKeyId;
        Save(path, store);
        Console.WriteLine($"{algorithm}: {rotated}, key id {newKeyId}; {oldKeyId} is now a published validation key only");
        return 0;
    }

    case "list":
        Console.WriteLine($"IdP store ({path}):");
        foreach (var name in Load(path).Select(kv => kv.Key).Order()) Console.WriteLine("  " + name);
        Console.WriteLine($"TestSite store ({sitePath}):");
        foreach (var name in Load(sitePath).Select(kv => kv.Key).Order()) Console.WriteLine("  " + name);
        return 0;

    default:
        Console.WriteLine("usage: KeyTool init [--force] | list | rotate <alg> | withdraw <alg>   [--store <folder>]");
        return command == "help" ? 0 : 1;
}

// RSA rotation for the RS256 and RS384 routes. Same shape as ML-DSA: the old private key is
// replaced, and only the old certificate's public part stays, for the IdP to publish.
static int RotateOrWithdrawRsa(string command, string algorithm, string path, JsonObject store)
{
    var previousName = DevSecrets.RsaPreviousCert(algorithm);
    if (command == "withdraw")
    {
        bool removed = store.Remove(previousName);
        Save(path, store);
        Console.WriteLine(removed ? $"{algorithm}: previous certificate withdrawn" : $"{algorithm}: no previous certificate to withdraw");
        return 0;
    }

    var pfxName = DevSecrets.RsaSigningPfxFor(algorithm);
    var oldPfx = store[pfxName]?.GetValue<string>();
    if (oldPfx is null)
    {
        Console.Error.WriteLine($"No {algorithm} certificate to rotate. Run init first.");
        return 1;
    }

    int bits;
    using (var oldCert = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(oldPfx), password: null, X509KeyStorageFlags.EphemeralKeySet))
    {
        using var oldRsa = oldCert.GetRSAPublicKey()!;
        bits = oldRsa.KeySize;
        // X509ContentType.Cert exports the certificate only, never the private key.
        store[previousName] = Convert.ToBase64String(oldCert.Export(X509ContentType.Cert));
        Console.WriteLine($"{algorithm}: certificate {oldCert.Thumbprint} is now a published validation key only");
    }

    store[pfxName] = CreateRsaSigningPfx(bits, algorithm, out var note);
    Save(path, store);
    Console.WriteLine($"{algorithm}: {note}");
    return 0;
}

static string CreateRsaSigningPfx(int bits, string algorithm, out string note)
{
    using var rsa = RSA.Create(bits);
    var request = new CertificateRequest(
        $"CN=PqcIdp POC {algorithm} token signing (RSA-{bits})", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
    var now = DateTimeOffset.UtcNow;
    using var cert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(1));
    note = $"created RSA-{bits} certificate, thumbprint {cert.Thumbprint}, expires {cert.NotAfter:yyyy-MM-dd}";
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
