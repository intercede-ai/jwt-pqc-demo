using System.Threading.RateLimiting;
using Open.IdentityServer.Test;

namespace PqcIdp.Host;

/// <summary>What the IdP needs before it can face the internet (security review R5; decisions D34).</summary>
public static class PublicHosting
{
    public const string PasswordSetting = "TestUsers:Password";
    private const int MinimumPasswordLength = 12;

    /// <summary>
    /// The test users. On a developer's machine their password is their user name, as in RSK's
    /// quickstart. Anywhere else one strong password must be configured, or the IdP will not start.
    /// </summary>
    public static List<TestUser> TestUsers(IConfiguration config, IHostEnvironment environment)
    {
        var users = Config.Users;
        if (environment.IsDevelopment()) return users;

        var password = config[PasswordSetting];
        if (string.IsNullOrWhiteSpace(password) || password.Length < MinimumPasswordLength
            || password.StartsWith("@Microsoft.KeyVault", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"{PasswordSetting} must be set to at least {MinimumPasswordLength} characters outside Development: " +
                "the test users' built-in passwords are public knowledge.");
        }
        foreach (var user in users) user.Password = password;
        return users;
    }

    /// <summary>Ten attempts a minute from one address at the login and MFA pages. Off in Development, where the tests sign in constantly.</summary>
    public static void AddLoginRateLimit(this IServiceCollection services) => services.AddRateLimiter(o =>
    {
        o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
            HttpMethods.IsPost(context.Request.Method) && (context.Request.Path.StartsWithSegments("/Account/Login") || context.Request.Path.StartsWithSegments("/entra-mfa"))
                ? RateLimitPartition.GetFixedWindowLimiter(
                    context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) })
                : RateLimitPartition.GetNoLimiter(""));
    });
}
