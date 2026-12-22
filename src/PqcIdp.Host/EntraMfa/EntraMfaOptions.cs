namespace PqcIdp.Host.EntraMfa;

/// <summary>
/// Settings for acting as a Microsoft Entra external MFA provider (docs/entra-external-mfa.md).
/// The feature is off unless both AppId and AllowedTenants are set.
/// </summary>
public sealed class EntraMfaOptions
{
    public const string Section = "EntraMfa";

    /// <summary>The client id we give Entra: the "Client ID" field of the external MFA method.</summary>
    public string ClientId { get; set; } = "entra-external-mfa";

    /// <summary>Application id of our app registration in Entra: the audience of every id_token_hint.</summary>
    public string AppId { get; set; } = "";

    /// <summary>Tenant ids allowed to use this provider, separated by commas.</summary>
    public string AllowedTenants { get; set; } = "";

    /// <summary>
    /// TEST ONLY. The fixed "one-time" code the page accepts. It proves nothing about the user, so
    /// allow a test tenant only, never one that protects anything real (decisions D35).
    /// </summary>
    public string TestCode { get; set; } = "123456";

    public string MetadataAddress { get; set; } = "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration";
    public string RedirectUri { get; set; } = "https://login.microsoftonline.com/common/federation/externalauthprovider";

    public IReadOnlyList<string> Tenants =>
        AllowedTenants.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public bool Enabled => AppId.Length > 0 && Tenants.Count > 0;
}
