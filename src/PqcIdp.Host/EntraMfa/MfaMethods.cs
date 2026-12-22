namespace PqcIdp.Host.EntraMfa;

/// <summary>
/// The MFA methods Entra understands, from Microsoft's external MFA provider reference. Entra
/// reads two claims: amr, the one method used, and acr, the kind of factor it asked for. It
/// checks that the method is of a different kind from the first factor. It cannot check that the
/// method was really used.
/// </summary>
public static class MfaMethods
{
    private const string Possession = "possession";
    private const string Inherence = "inherence";

    /// <summary>amr value: (kind of factor, description for the page).</summary>
    public static readonly IReadOnlyDictionary<string, (string Kind, string Description)> All = new Dictionary<string, (string, string)>
    {
        ["otp"] = (Possession, "one-time password"),
        ["fido"] = (Possession, "FIDO2 key or passkey"),
        ["hwk"] = (Possession, "hardware-secured key"),
        ["swk"] = (Possession, "software-secured key"),
        ["pop"] = (Possession, "proof of possession"),
        ["sc"] = (Possession, "smart card"),
        ["sms"] = (Possession, "text message"),
        ["tel"] = (Possession, "telephone call"),
        ["face"] = (Inherence, "facial recognition"),
        ["fpt"] = (Inherence, "fingerprint"),
        ["iris"] = (Inherence, "iris scan"),
        ["retina"] = (Inherence, "retina scan"),
        ["vbm"] = (Inherence, "voiceprint"),
    };

    /// <summary>True when an acr value, such as "possessionorinherence", accepts this method's kind of factor.</summary>
    public static bool Satisfies(string method, string acr) =>
        acr is not null && acr.Split("or").Contains(All[method].Kind);
}
