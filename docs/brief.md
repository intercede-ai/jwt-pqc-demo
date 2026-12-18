# Handoff: post-quantum identity provider proof of concept

Prepared 18 December 2026 for James Westgate. This is a brief for a Claude agent to implement. Read all of it before starting, then begin at Phase 0.

> Saved into the repository on 2026-12-18 from the copy James pasted into the build session, so later sessions can follow it. The text is unchanged apart from restoring the formatting of two code blocks. Progress against it is tracked in [decisions.md](decisions.md) and [results.md](results.md).

## 1. Goal

Build a working identity provider (IdP) that signs OpenID Connect and OAuth tokens with ML-DSA (RFC 9964), plus a test website and API that prove ordinary .NET web applications can consume those tokens.

The base is unmodified upstream Open.IdentityServer from Rock Solid Knowledge (RSK), the open source fork of IdentityServer4. It is not Duende IdentityServer, and it is not our in-house fork. The work informs the next release of MyID authentication, where we control the platform.

Two later stages build on the same solution:

- Our FIDO fork, with ML-DSA passkey support, as a sign-in method in the IdP.
- Microsoft Entra external authentication method (EAM). This will use classical RS256 signatures, not ML-DSA, because that is what Microsoft supports today.

### In scope for the first delivery (Phases 0 to 5)

- Build RSK from source and consume it from our own solution.
- IdP host with RSA and ML-DSA signing keys side by side.
- Test website and protected API.
- Automated tests and a short results report.

### Out of scope for the first delivery

- Production hardening, HSM integration and changes to MyID itself.
- SAML, encrypted tokens, DPoP and composite or hybrid signatures.
- Post-quantum TLS. It matters, but it is a separate workstream.

## 2. Decisions already made

1. Target .NET 10.
2. Use RSK's 4.0 branch with pull request #195, which adds ML-DSA signing. Do not write a separate implementation.
3. Authorization code flow with PKCE for every ML-DSA client. No implicit or hybrid flow with ML-DSA.
4. RS256 stays the default signing algorithm. ML-DSA is opt-in per client and per API.
5. Support ML-DSA-65 and ML-DSA-87. Use 65 as the working default; test 87 for customers who follow CNSA 2.0.
6. Load the RSA key from an X.509 certificate from day one. EAM requires the JWKS to include x5c, so this avoids rework later.

## 3. What is known, and what is not

### Tested on 18 December 2026

These results came from a small stand-in token issuer, not from the RSK code. The consumers were the standard ASP.NET Core AddJwtBearer and AddOpenIdConnect handlers on Linux, using ML-DSA-65.

- .NET 10.0.16 with its default packages rejects ML-DSA tokens. The handlers resolve to Microsoft.IdentityModel 8.19.2, which cannot read ML-DSA keys from a JWKS.
- Adding IdentityModel 8.25.0 makes both handlers accept them, with no other code change.
- The same build on OpenSSL 3.0 rejects them, because the platform has no ML-DSA.
- RS256 tokens kept working in every case, including when the ML-DSA key was published in the same JWKS.
- An ML-DSA ID token containing at_hash makes Microsoft's OpenIdConnectProtocolValidator throw. Without at_hash, sign-in works.
- Access token length went from 574 characters (RS256) to 4,649 (ML-DSA-65). With SaveTokens on, the sign-in cookie went from about 2.7 KB to 13.6 KB.

### Stated in the PR, not yet tested by us

- AddSigningCredential accepts an MlDsaSecurityKey, an ML-DSA certificate or an AKP JSON Web Key.
- Keys are published in the JWKS as kty AKP, with a pub member.
- The token endpoint leaves at_hash out of ML-DSA ID tokens, which avoids the Microsoft problem above.
- The first registered signing key is the default. Back-channel logout tokens always use the default key.
- AddSigningCredential refuses HSM and cloud KMS keys for ML-DSA. Those need a custom ISigningCredentialStore.

### Not tested by anyone here

- The RSK PR built and run end to end.
- ML-DSA-87 in the Microsoft handlers.
- Windows hosting, IIS and reverse proxy header limits.
- Entra's behaviour when a JWKS contains an AKP key.

## 4. Proposed solution

Use a new, private repository. Names are suggestions.

```
PqcIdp/
  external/Open.IdentityServer/   RSK source, pinned to an exact commit
  packages/local/                 locally built RSK packages
  src/
    PqcIdp.Host/                  the IdP: RSK, sign-in pages, signing keys
    PqcIdp.TestSite/              Razor Pages relying party with diagnostics
    PqcIdp.TestApi/               JWT bearer protected API
    PqcIdp.KeyTool/               console tool that creates test keys
  tests/
    PqcIdp.IntegrationTests/
  docs/
    decisions.md                  choices made and why
    results.md                    evidence from the test runs
  Directory.Packages.props        central package versions
  nuget.config                    nuget.org plus packages/local
  README.md
```

Keep the RSK source unmodified. Build it into local NuGet packages with a distinct prerelease version, such as 4.0.0-pqc.1, and have the Host reference those packages. That keeps our code separate and makes moving to the official 4.0 release a version change. If a change to RSK turns out to be unavoidable, stop and ask first, then keep it as a separate, documented patch.

Keep RSK's Apache 2.0 licence and notices.

### Platform

.NET uses the operating system's cryptography, so ML-DSA needs one of:

- Windows 11 24H2 or later, or Windows Server 2025, with the November 2025 updates or later.
- Linux with OpenSSL 3.5 or later. The mcr.microsoft.com/dotnet/aspnet:10.0-resolute image is documented as suitable. The default 10.0 image is not.

macOS and Windows Server 2022 do not support it. Every executable must check MLDsa.IsSupported at startup, log the result and fail with a clear message if ML-DSA is configured but unavailable.

### Package versions for the TestSite and TestApi

```xml
<PackageReference Include="Microsoft.IdentityModel.Protocols.OpenIdConnect" Version="8.25.0" />
<PackageReference Include="Microsoft.IdentityModel.JsonWebTokens" Version="8.25.0" />
```

Keep all Microsoft.IdentityModel packages on the same version. RSK's branch uses 8.23.0, so check that the Host also resolves to one consistent version.

## 5. Phases

Finish each phase, meet its acceptance criteria and commit before moving on.

### Phase 0: Check the environment

1. Confirm the .NET 10 SDK, Git and, if used, container tooling.
2. Run a minimal program that prints the OS version, runtime version and MLDsa.IsSupported.
3. Confirm access to nuget.org and GitHub, or the internal mirrors.

Acceptance: MLDsa.IsSupported is true on the machine or container that will run the Host, TestSite and TestApi. If not, switch to the container route and record it.

### Phase 1: Build RSK

1. Check the state of https://github.com/RockSolidKnowledge/Open.IdentityServer/pull/195. If it has merged, use release/4.0. If not, use the PR branch. Its head was ebb042a9 when last checked; use the current head if it has moved, and record the full commit hash.
2. Read the PR's comments and changes, and docs/topics/ml_dsa.rst on that branch.
3. Review the build scripts before running them. The PR is an external contribution that RSK had not approved when this was written.
4. Build, run RSK's own tests and create the local packages.

Acceptance: RSK's tests pass, and its ML-DSA tests actually run. They skip silently on unsupported platforms, so check the count. The packages restore from packages/local.

### Phase 2: Classical baseline

1. Create the Host with in-memory clients, resources and test users. Adapt the sign-in, consent and sign-out pages from RSK's quickstart samples.
2. Sign with RS256, using an RSA certificate.
3. Create the TestSite and TestApi, and get sign-in, an API call and sign-out working.

Acceptance: the whole flow works with RS256. Any later failure can then be traced to ML-DSA.

### Phase 3: Add ML-DSA signing

1. Write the KeyTool. It creates ML-DSA-65 and ML-DSA-87 keys and stores the 32-byte seeds in .NET user secrets. It must not print seeds or write them into the repository.
2. Register the RSA credential first, so it stays the default, followed by the ML-DSA keys:

```csharp
var key65 = new MlDsaSecurityKey(
    MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed65))
    { KeyId = "mldsa65-poc-1" };

builder.Services.AddIdentityServer()
    .AddSigningCredential(rsaCertificate)               // default: RS256
    .AddSigningCredential(key65, SecurityAlgorithms.MlDsa65)
    .AddSigningCredential(key87, SecurityAlgorithms.MlDsa87);
```

3. Configure three clients. ID tokens follow the client's AllowedIdentityTokenSigningAlgorithms:
   - web-rs256
   - web-mldsa65
   - web-mldsa87
4. Configure three API resources, each with its own scope. Access tokens follow the resource's AllowedAccessTokenSigningAlgorithms:
   - api-rs256
   - api-mldsa65
   - api-mldsa87

Do not request two of these APIs in one token. Resources that share a token must have an algorithm in common.

Acceptance: the JWKS contains one RSA key with x5c and two AKP keys with the correct alg and pub sizes (1,952 bytes for 65 and 2,592 for 87). Each client receives an ID token signed with the algorithm it was set up for.

### Phase 4: Test website and API

The TestSite is the demonstration piece, so a visitor should be able to see what happened without developer tools.

Pages:

- Home: three sign-in buttons, one per algorithm, and the platform's ML-DSA status.
- Session: the signed-in user, ID token algorithm, key ID, token and signature lengths, claims, and total cookie size.
- API: calls the matching API and shows the algorithm the API validated.
- Compare: RS256, ML-DSA-65 and ML-DSA-87 side by side, showing sizes and validation time.
- Sign out.

Implementation notes:

- Register one AddOpenIdConnect scheme per client, each with its own callback path, using code flow and PKCE.
- Store sessions on the server with an ITicketStore, so tokens do not go into cookies. Keep a setting that turns this off, to demonstrate the cookie size problem.
- On each API scheme, set ValidAlgorithms to the one expected algorithm, with the issuer and audience. This stops a token signed with a different published key being accepted.
- Show decoded headers and claims, never complete tokens. Do not log tokens.
- Build the pages to WCAG 2.2 AA: keyboard access, visible focus, sufficient contrast and status not shown by colour alone.

Acceptance: all three routes complete sign-in, API call and sign-out in a current browser.

### Phase 5: Prove it

Automate these tests:

1. Sign-in and API call succeed for RS256, ML-DSA-65 and ML-DSA-87.
2. A changed payload and a changed signature are both rejected.
3. Wrong issuer, wrong audience and expired tokens are rejected.
4. An RS256 token is rejected by the ML-DSA API, and an ML-DSA token by the RS256 API.
5. Refresh tokens return the correct algorithm.
6. Key rotation: add a new ML-DSA key and sign with it while still publishing the old public key. Existing tokens validate until they expire. After the old key is withdrawn and caches refresh, they do not.
7. A client on default IdentityModel 8.19.2 still works with RS256 while the JWKS contains AKP keys.
8. On a platform without ML-DSA, the failure is clear and RS256 still works.
9. Back-channel logout works with the RS256 default key.
10. Realistic claim sets pass through the intended IIS or reverse proxy setup. Record the header limits.

Write docs/results.md with the environment, exact commits and versions, pass or fail for each test, size and timing figures, known gaps, and a recommendation on whether to take this into MyID.

Acceptance: a clean clone can be built and tested by following the README, and results.md is complete. Stop here and review with James before Phase 6.

### Phase 6: FIDO with ML-DSA

Needs from James: the location of our FIDO fork, its current PQC status, and its licence position.

1. Add the fork as a pinned dependency, in the same way as RSK.
2. Add passkey registration and sign-in to the Host. The TestSite should not need to change.
3. Offer ML-DSA first, with ES256 as a fallback. The COSE identifiers from RFC 9964 are -48 (ML-DSA-44), -49 (ML-DSA-65) and -50 (ML-DSA-87), with key type AKP.
4. Store the credential's algorithm with its public key, and allow for much larger keys and signatures in the database.
5. Verify that the returned algorithm was one of those offered.
6. Test first with Chrome's virtual authenticator, which supports ML-DSA in recent versions. Support in real authenticators is still limited.
7. Start with attestation set to none. How ML-DSA fits WebAuthn attestation is still an IETF draft.
8. Set amr correctly in the resulting tokens. EAM depends on it.

The passkey algorithm and the token signing algorithm are independent. Report them separately, so nobody assumes that one being post-quantum means both are.

Acceptance: a user registers and signs in with an ML-DSA passkey and receives an ML-DSA token. ES256 passkeys still work.

### Phase 7: Entra external authentication method

Entra sends the user to our IdP for a second factor and expects a signed ID token back. Microsoft's documentation lists RS256 as the supported algorithm, so this route is classical for now. Keep the algorithm in configuration so it can change when Microsoft adds ML-DSA.

Requirements from Microsoft's provider documentation:

- A public HTTPS discovery URL, with an issuer that matches exactly. The discovery response needs a valid content-length header.
- JWKS keys must include x5c.
- The request is a POST to the authorize endpoint with scope openid, response_type id_token and response_mode form_post.
- Validate id_token_hint fully against Entra's keys, issuer and audience. Entra issues it already expired, so handle its lifetime deliberately and do not disable other checks.
- The returned ID token must include:
  - the sub from id_token_hint
  - the original nonce
  - one acr value from those requested
  - an amr array with exactly one method
- Return state if it was supplied.
- The second factor must be a different type from the first. For a passkey, fido counts as possession.
- Map users by oid and tid together.
- Entra abandons the attempt after about five minutes.
- External methods do not satisfy Conditional Access authentication strengths. Use the "Require multifactor authentication" grant.

Design points:

- Use a separate issuer, or a separate host instance, for EAM, with only RSA keys in its JWKS. We do not know how Entra handles AKP keys, and Microsoft says every key needs x5c.
- Enable implicit flow only for the Entra client. It uses RS256, so the ML-DSA hash problem does not apply.
- RSK will probably need custom handling for the Entra id_token_hint, the claims parameter, and the sub, acr and amr values. Read the RSK code and write a short design before changing anything.

Needs from James: a test Entra tenant, an administrator who can grant consent, and a public HTTPS address.

Acceptance: a test user completes Entra MFA through our IdP with a passkey, under a Conditional Access policy limited to a test group.

## 6. Security rules

- Use test identities and test keys only. No customer data and no production credentials.
- Never commit seeds, private keys, client secrets, certificates with private keys or tokens.
- Do not implement ML-DSA or any other cryptography by hand. Use the platform and the named libraries.
- Do not turn off issuer, audience, lifetime or signature validation to make a test pass.
- Keep the solution off the public internet until Phase 7, and review it before exposing it.
- Some .NET 10 APIs for ML-DSA certificates and PKCS#8 are experimental (SYSLIB5006). Prefer seeds. If a suppression is needed, limit it to the file and record why.

## 7. Main risks

1. PR #195 may change or may not merge. Pinning and local packages limit the effect. Ask RSK about the 4.0 release date.
2. The hash algorithm for at_hash with ML-DSA is an OpenID draft. Microsoft has an open request to support it, issue #3725. Code flow avoids the problem.
3. Larger tokens may exceed proxy, IIS or cookie limits. Phase 5 measures this.
4. Production would need HSM-backed keys. This needs a custom credential store and an HSM with ML-DSA support.
5. Customer applications that consume MyID tokens need the same package and platform support. ML-DSA must remain opt-in.

## 8. How to work

- Before writing code, confirm your understanding in a few lines and list any blockers.
- Make sensible decisions on small matters and record them in docs/decisions.md.
- Ask James before changing RSK source, adding a paid dependency, exposing anything publicly, or contacting or posting to any external project.
- Check facts in this brief that may have moved, especially the PR, package versions and Microsoft's EAM documentation.
- Report what was actually run. Mark anything untested as untested.

## 9. Questions for James

None of these block Phases 0 to 2.

1. Where should the private repository live?
2. Is the target Windows Server 2025, Linux containers or both?
3. Is ML-DSA-87 a firm requirement for any customer?
4. Who is our contact at RSK for the PR and the 4.0 date?
5. Where is the FIDO fork, and who owns it? (Phase 6)
6. Which Entra test tenant can we use? (Phase 7)

## 10. References

- RSK Open.IdentityServer: https://github.com/RockSolidKnowledge/Open.IdentityServer
- ML-DSA pull request: https://github.com/RockSolidKnowledge/Open.IdentityServer/pull/195
- RFC 9964, ML-DSA for JOSE and COSE: https://www.rfc-editor.org/rfc/rfc9964.html
- OpenID token hash draft: https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
- Microsoft at_hash issue: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/issues/3725
- Entra EAM provider reference: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-external-method-provider

## Addendum, 18 December 2026: RSA-3072

Added by James during Phase 5: **test an RSA-3072 JWT** as well.

How it is done (decision D29): RSK selects a signing key by algorithm name only (`DefaultKeyMaterialService`: the first credential whose algorithm a client or API allows), so a 3072-bit key cannot sit beside the 2048-bit RS256 key under the same name. James chose a fourth route:

- `web-rs3072` and `api-rs3072`, signed with a **3072-bit RSA key under RS384** (SHA-384), loaded from an X.509 certificate like the RS256 key, registered after it, so RS256 stays the default.
- Covered by the Compare page and by Phase 5 tests 1 to 5 and 10, like the other routes.
