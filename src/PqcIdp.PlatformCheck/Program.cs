// Phase 0: report the platform facts that decide whether ML-DSA can be used here.
// Exit code 0 = ML-DSA supported, 2 = not supported (RS256-only platform).
using System.Runtime.InteropServices;
using System.Security.Cryptography;

Console.WriteLine($"OS:            {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
Console.WriteLine($"Runtime:       {RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"RID:           {RuntimeInformation.RuntimeIdentifier}");

if (OperatingSystem.IsLinux())
{
    // Native OpenSSL version as loaded by .NET; null on non-OpenSSL platforms.
    var v = SafeEvpPKeyHandle.OpenSslVersion;
    Console.WriteLine($"OpenSSL:       {(v >> 28) & 0xF}.{(v >> 20) & 0xFF}.{(v >> 4) & 0xFFFF} (0x{v:X})");
}

bool supported = MLDsa.IsSupported;
Console.WriteLine($"MLDsa.IsSupported: {supported}");

if (supported)
{
    // Round-trip each required parameter set, using seeds (no experimental PKCS#8/cert APIs).
    foreach (var alg in new[] { MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87 })
    {
        using var key = MLDsa.GenerateKey(alg);
        byte[] data = "phase-0 check"u8.ToArray();
        byte[] sig = key.SignData(data);
        using var pub = MLDsa.ImportMLDsaPublicKey(alg, key.ExportMLDsaPublicKey());
        bool ok = pub.VerifyData(data, sig);
        data[0] ^= 1;
        bool tamperRejected = !pub.VerifyData(data, sig);
        Console.WriteLine($"  {alg.Name}: pub={alg.PublicKeySizeInBytes} B, sig={sig.Length} B, verify={ok}, tamper rejected={tamperRejected}");
        if (!ok || !tamperRejected) return 1;
    }
}
return supported ? 0 : 2;
