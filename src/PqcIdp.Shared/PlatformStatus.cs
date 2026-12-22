using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace PqcIdp.Shared;

/// <summary>What this platform can do, as shown on status pages and logged at startup.</summary>
public sealed record PlatformStatus(
    string OperatingSystem,
    string Runtime,
    string? OpenSsl,
    bool MlDsaSupported)
{
    public static PlatformStatus Current { get; } = Read();

    /// <summary>
    /// What an anonymous visitor may see: everything in Development, and elsewhere only whether
    /// ML-DSA works, without version numbers (security review R6).
    /// </summary>
    public PlatformStatus ForPublic(IHostEnvironment environment) =>
        environment.IsDevelopment() ? this : new("not shown", "not shown", "not shown", MlDsaSupported);

    private static PlatformStatus Read()
    {
        string? openSsl = null;
        if (System.OperatingSystem.IsLinux())
        {
            long v = SafeEvpPKeyHandle.OpenSslVersion;
            openSsl = $"{(v >> 28) & 0xF}.{(v >> 20) & 0xFF}.{(v >> 4) & 0xFFFF}";
        }

        return new PlatformStatus(
            RuntimeInformation.OSDescription,
            RuntimeInformation.FrameworkDescription,
            openSsl,
            MLDsa.IsSupported);
    }

    /// <summary>
    /// Every executable calls this at startup (brief, section 4): it logs the platform and,
    /// when ML-DSA is configured but the platform cannot do it, stops with a clear message.
    /// </summary>
    public static void CheckAtStartup(ILogger logger, string app, bool mlDsaConfigured)
    {
        var s = Current;
        logger.LogInformation(
            "{App} platform: {OS}; {Runtime}; OpenSSL {OpenSsl}; MLDsa.IsSupported={MlDsa}; ML-DSA configured={Configured}",
            app, s.OperatingSystem, s.Runtime, s.OpenSsl ?? "n/a", s.MlDsaSupported, mlDsaConfigured);

        if (mlDsaConfigured && !s.MlDsaSupported)
        {
            throw new PlatformNotSupportedException(
                $"{app} is configured to use ML-DSA, but this platform does not support it " +
                $"(MLDsa.IsSupported is false; OS: {s.OperatingSystem}; OpenSSL: {s.OpenSsl ?? "n/a"}). " +
                "ML-DSA needs Linux with OpenSSL 3.5 or later (for example the mcr.microsoft.com/dotnet/*:10.0-resolute images), " +
                "or Windows 11 24H2 / Windows Server 2025 or later with the November 2025 updates. " +
                "Remove the ML-DSA configuration to run RS256 only.");
        }
    }
}
