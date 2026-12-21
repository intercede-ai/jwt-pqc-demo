using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace PqcIdp.Rfc9964Tests;

/// <summary>
/// Known-answer tests against RFC 9964, Appendix A.1 (Vectors/NOTICE.md). They check the two
/// libraries the POC relies on for ML-DSA, on whatever platform they run on:
/// .NET's <see cref="MLDsa"/> and Microsoft.IdentityModel. The POC does no cryptography itself
/// (brief, section 6), so its conformance with the RFC is the conformance of these libraries.
/// The numbers K1 to K8 are those of SECURITY-REVIEW.md, section 3.2.
/// </summary>
public sealed class Rfc9964VectorTests(ITestOutputHelper output)
{
    private const string NoMlDsa =
        "ML-DSA is not supported on this platform (MLDsa.IsSupported is false). " +
        "Run on Windows 11 24H2+ / Windows Server 2025, or on Linux with OpenSSL 3.5+ (eng/test-rfc9964.ps1).";

    public static TheoryData<string> ParameterSets => new("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");

    // K1. RFC 9964 section 4: the private key is the 32-byte seed. Section 5: pub is the FIPS 204
    //     public key, with the sizes of the RFC's table.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K1_the_published_seed_derives_the_published_public_key(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);

        Assert.Equal(32, v.Seed.Length);
        Assert.Equal(v.Seed, Base64UrlEncoder.DecodeBytes(v.JwkPriv));

        using var key = MLDsa.ImportMLDsaPrivateSeed(v.Algorithm, v.Seed);
        var derived = key.ExportMLDsaPublicKey();
        Assert.Equal(v.Algorithm.PublicKeySizeInBytes, derived.Length);
        Assert.Equal(v.PublicKey, derived);
        Assert.Equal(v.PublicKey, v.RawPublicKey);
        Assert.Equal(v.Algorithm.SignatureSizeInBytes, v.Signature.Length);
    }

    // K2. RFC 9964 section 6: the JWK thumbprint (RFC 7638) is taken over alg, kty, pub, in that order.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K2_the_thumbprint_over_alg_kty_pub_is_the_published_key_id(string name)
    {
        var v = Vector.Load(name);

        var canonical = $"{{\"alg\":\"{v.Name}\",\"kty\":\"AKP\",\"pub\":\"{v.Pub}\"}}";
        Assert.Equal(v.Kid, Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));

        // Microsoft.IdentityModel computes the same value for an AKP key.
        Assert.Equal(v.Kid, Base64UrlEncoder.Encode(new JsonWebKey(v.PublicJwkJson).ComputeJwkThumbprint()));
    }

    // K3. RFC 9964 section 5: signatures are pure ML-DSA (FIPS 204, Algorithm 2) and ctx MUST be
    //     empty. Section 7.2: HashML-DSA is not used.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K3_the_published_signature_verifies_only_as_pure_ML_DSA_with_an_empty_context(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);

        // The example is consistent with itself: the JWS is the raw input and signature, encoded.
        Assert.Equal(v.RawToBeSigned, v.SigningInput);
        Assert.Equal(v.RawSignature, v.Signature);

        using var key = MLDsa.ImportMLDsaPublicKey(v.Algorithm, v.PublicKey);
        Assert.True(key.VerifyData(v.SigningInput, v.Signature), "pure ML-DSA, empty context");
        Assert.False(key.VerifyData(v.SigningInput, v.Signature, context: NonEmptyContext), "a non-empty context must not verify");

        // VerifyPreHash is experimental in .NET 10 (SYSLIB5006). The POC never calls it; this one
        // call is here only to show that the RFC's signature is NOT a HashML-DSA signature. The
        // suppression covers this statement and nothing else (brief, section 6; decisions D33).
#pragma warning disable SYSLIB5006
        bool verifiesAsHashMlDsa = key.VerifyPreHash(SHA512.HashData(v.SigningInput), v.Signature, Sha512Oid);
#pragma warning restore SYSLIB5006
        Assert.False(verifiesAsHashMlDsa, "HashML-DSA must not verify");
    }

    // K4. Microsoft.IdentityModel reads the published JWK from a key set, as the JWT bearer
    //     handler does, and verifies the published JWS with it.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K4_IdentityModel_verifies_the_published_JWS_with_the_published_JWK(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);

        var key = Assert.Single(v.KeySet().GetSigningKeys());
        Assert.IsType<MlDsaSecurityKey>(key);

        var verifier = key.CryptoProviderFactory.CreateForVerifying(key, v.Name);
        try
        {
            Assert.True(verifier.Verify(v.SigningInput, v.Signature));

            var changed = (byte[])v.Signature.Clone();
            changed[10] ^= 1;
            Assert.False(verifier.Verify(v.SigningInput, changed), "one changed signature bit must not verify");
        }
        finally
        {
            key.CryptoProviderFactory.ReleaseSignatureProvider(verifier);
        }
    }

    // K5. What Microsoft.IdentityModel SIGNS, through the call RSK makes
    //     (JwtSecurityTokenHandler.WriteToken), is pure ML-DSA with an empty context.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K5_IdentityModel_signs_pure_ML_DSA_with_an_empty_context(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);
        var signingKey = v.SigningKey();

        var first = Token.Parse(Mint(signingKey, v.Name));
        var second = Token.Parse(Mint(signingKey, v.Name));

        using var raw = MLDsa.ImportMLDsaPublicKey(v.Algorithm, v.PublicKey);
        Assert.True(raw.VerifyData(first.SigningInput, first.Signature), "pure ML-DSA, empty context");
        Assert.False(raw.VerifyData(first.SigningInput, first.Signature, context: NonEmptyContext), "a non-empty context must not verify");

        var header = JsonDocument.Parse(Base64UrlEncoder.Decode(first.Header)).RootElement;
        Assert.Equal(v.Name, header.GetProperty("alg").GetString());
        Assert.Equal(v.Kid, header.GetProperty("kid").GetString());

        // Recorded, not asserted: RFC 9964 allows both. RFC 9881, which it cites, prefers randomized signing.
        Assert.Equal(first.Header + "." + first.Payload, second.Header + "." + second.Payload);
        output.WriteLine($"{v.Name}: two signatures over the same input are " +
            (first.SignatureText == second.SignatureText ? "identical (deterministic signing)" : "different (randomized signing)"));
    }

    // K6. RFC 9964 section 7.3 (key validation) and 7.4 (mismatched parameters), as
    //     Microsoft.IdentityModel's validation handles them. Section 3: alg is REQUIRED on an AKP key.
    [Theory, MemberData(nameof(ParameterSets))]
    public async Task K6_mismatched_and_malformed_keys_and_headers_are_rejected(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);
        var other = v.Algorithm == MLDsaAlgorithm.MLDsa87 ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa87;
        var handler = new JsonWebTokenHandler();
        var goodKeys = v.KeySet().GetSigningKeys();
        var token = Mint(v.SigningKey(), v.Name);

        // a. The control: a valid token validates.
        var valid = await handler.ValidateTokenAsync(token, Parameters(goodKeys));
        Assert.True(valid.IsValid, valid.Exception?.Message);

        // b. The same key signs a token whose header names another parameter set.
        var parsed = Token.Parse(token);
        var forgedHeader = Base64UrlEncoder.Encode($"{{\"alg\":\"{other.Name}\",\"kid\":\"{v.Kid}\",\"typ\":\"JWT\"}}");
        using var priv = MLDsa.ImportMLDsaPrivateSeed(v.Algorithm, v.Seed);
        var forged = $"{forgedHeader}.{parsed.Payload}." +
            Base64UrlEncoder.Encode(priv.SignData(Encoding.ASCII.GetBytes($"{forgedHeader}.{parsed.Payload}")));
        Assert.False((await handler.ValidateTokenAsync(forged, Parameters(goodKeys))).IsValid,
            $"a header naming {other.Name} on a token signed with the {v.Name} key must be rejected");

        // c, d. A published key whose alg disagrees with its pub is unusable, for either token.
        var mismatched = KeySet(other.Name, v.Kid, v.Pub).GetSigningKeys();
        Assert.False((await handler.ValidateTokenAsync(token, Parameters(mismatched))).IsValid);
        Assert.False((await handler.ValidateTokenAsync(forged, Parameters(mismatched))).IsValid);

        // e. An AKP key with no alg is not used.
        var noAlg = KeySet(null, v.Kid, v.Pub).GetSigningKeys();
        Assert.False((await handler.ValidateTokenAsync(token, Parameters(noAlg))).IsValid);

        // f. A pub one byte short is not used, and nothing throws.
        var shortPub = Base64UrlEncoder.Encode(v.PublicKey.AsSpan(0, v.PublicKey.Length - 1).ToArray());
        var truncated = KeySet(v.Name, v.Kid, shortPub).GetSigningKeys();
        Assert.False((await handler.ValidateTokenAsync(token, Parameters(truncated))).IsValid);

        // g. ValidAlgorithms pins the parameter set, which is how the TestApi and TestSite use it.
        Assert.False((await handler.ValidateTokenAsync(token, Parameters(goodKeys, other.Name))).IsValid);
        Assert.True((await handler.ValidateTokenAsync(token, Parameters(goodKeys, v.Name))).IsValid);
    }

    // K7. An identity provider signs on many threads with one key.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K7_one_key_signs_correctly_on_many_threads(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var v = Vector.Load(name);
        var signingKey = v.SigningKey();
        int invalid = 0, threw = 0;

        Parallel.For(0, 800, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            try
            {
                var token = Token.Parse(Mint(signingKey, v.Name));
                using var raw = MLDsa.ImportMLDsaPublicKey(v.Algorithm, v.PublicKey);
                if (!raw.VerifyData(token.SigningInput, token.Signature)) Interlocked.Increment(ref invalid);
            }
            catch (Exception)
            {
                Interlocked.Increment(ref threw);
            }
        });

        Assert.Equal((0, 0), (invalid, threw));
    }

    // K8. RFC 9964 section 7.3: the seed length check, and the public key length.
    [Theory, MemberData(nameof(ParameterSets))]
    public void K8_a_wrong_length_seed_or_public_key_is_refused(string name)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoMlDsa);
        var algorithm = Vector.Load(name).Algorithm;

        Assert.ThrowsAny<Exception>(() => MLDsa.ImportMLDsaPrivateSeed(algorithm, new byte[31]).Dispose());
        Assert.ThrowsAny<Exception>(() => MLDsa.ImportMLDsaPublicKey(algorithm, new byte[algorithm.PublicKeySizeInBytes + 1]).Dispose());
    }

    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
    private static readonly byte[] NonEmptyContext = [1];
    private const string Issuer = "https://idp.example";
    private const string Audience = "api";

    /// <summary>Signs a small JWT the way RSK's DefaultTokenCreationService does.</summary>
    private static string Mint(SecurityKey key, string algorithm)
    {
        var now = DateTime.UtcNow;
        return new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(
            new JwtHeader(new SigningCredentials(key, algorithm)),
            new JwtPayload(Issuer, Audience, [new Claim("sub", "alice")], now.AddMinutes(-1), now.AddMinutes(5))));
    }

    private static TokenValidationParameters Parameters(IEnumerable<SecurityKey> keys, params string[] validAlgorithms) => new()
    {
        ValidIssuer = Issuer,
        ValidAudience = Audience,
        IssuerSigningKeys = keys,
        ValidAlgorithms = validAlgorithms.Length == 0 ? null : validAlgorithms,
    };

    internal static JsonWebKeySet KeySet(string? alg, string kid, string pub) =>
        new($"{{\"keys\":[{{\"kty\":\"AKP\",{(alg is null ? "" : $"\"alg\":\"{alg}\",")}\"kid\":\"{kid}\",\"pub\":\"{pub}\"}}]}}");

    private sealed record Token(string Header, string Payload, string SignatureText)
    {
        public byte[] SigningInput => Encoding.ASCII.GetBytes($"{Header}.{Payload}");
        public byte[] Signature => Base64UrlEncoder.DecodeBytes(SignatureText);

        public static Token Parse(string jws)
        {
            var parts = jws.Split('.');
            Assert.Equal(3, parts.Length);
            return new Token(parts[0], parts[1], parts[2]);
        }
    }
}

/// <summary>One JOSE example from RFC 9964, Appendix A.1, as stored under Vectors/.</summary>
internal sealed class Vector
{
    public required MLDsaAlgorithm Algorithm { get; init; }
    public string Name => Algorithm.Name;

    /// <summary>The 32-byte seed: the RFC's published all-zero test value.</summary>
    public required byte[] Seed { get; init; }
    public required string JwkPriv { get; init; }
    public required string Kid { get; init; }
    /// <summary>The public key, base64url, exactly as the RFC's JWK carries it.</summary>
    public required string Pub { get; init; }
    public required byte[] PublicKey { get; init; }
    public required byte[] RawPublicKey { get; init; }
    public required byte[] SigningInput { get; init; }
    public required byte[] Signature { get; init; }
    public required byte[] RawToBeSigned { get; init; }
    public required byte[] RawSignature { get; init; }

    /// <summary>The RFC's JWK without its private member, as an identity provider would publish it.</summary>
    public string PublicJwkJson => $"{{\"kty\":\"AKP\",\"alg\":\"{Name}\",\"kid\":\"{Kid}\",\"pub\":\"{Pub}\"}}";

    public JsonWebKeySet KeySet() => Rfc9964VectorTests.KeySet(Name, Kid, Pub);

    public MlDsaSecurityKey SigningKey() => new(MLDsa.ImportMLDsaPrivateSeed(Algorithm, Seed)) { KeyId = Kid };

    public static Vector Load(string name)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Vectors", name.ToLowerInvariant() + ".json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var root = doc.RootElement;
        var jwk = root.GetProperty("jwk");
        Assert.Equal("AKP", jwk.GetProperty("kty").GetString());
        Assert.Equal(name, jwk.GetProperty("alg").GetString());

        var jws = root.GetProperty("jws").GetString()!.Split('.');
        Assert.Equal(3, jws.Length);

        return new Vector
        {
            Algorithm = name switch
            {
                "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
                "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
                "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
                _ => throw new ArgumentOutOfRangeException(nameof(name), name, "Not an RFC 9964 parameter set."),
            },
            Seed = Convert.FromHexString(root.GetProperty("priv").GetString()!),
            JwkPriv = jwk.GetProperty("priv").GetString()!,
            Kid = jwk.GetProperty("kid").GetString()!,
            Pub = jwk.GetProperty("pub").GetString()!,
            PublicKey = Base64UrlEncoder.DecodeBytes(jwk.GetProperty("pub").GetString()!),
            RawPublicKey = Convert.FromHexString(root.GetProperty("raw_public_key").GetString()!),
            SigningInput = Encoding.ASCII.GetBytes($"{jws[0]}.{jws[1]}"),
            Signature = Base64UrlEncoder.DecodeBytes(jws[2]),
            RawToBeSigned = Convert.FromHexString(root.GetProperty("raw_to_be_signed").GetString()!),
            RawSignature = Convert.FromHexString(root.GetProperty("raw_signature").GetString()!),
        };
    }
}
