# Security review

| | |
|---|---|
| Date | 21 December 2026 |
| Repository commit | `95d37f3` (`main`) |
| RSK source | Open.IdentityServer pull request #195, head `ebb042a9`, base `release/4.0` at `018d9892` |
| Standard | RFC 9964, "ML-DSA for JOSE and COSE" (May 2026), read from rfc-editor.org on the review date |
| Reviewer | Claude (AI), at James's request. One reviewer, one pass. This is not an independent security assessment or a penetration test |
| Updated | 21 December 2026, later the same day: R1, R2 and R3 fixed (commits `21cb2c0`, `4a20139`, `9254c25`). The findings below are kept as written, each with a status line |

## 1. Summary

**RFC 9964.** Everything the POC exercises conforms. The libraries that do the cryptography (.NET 10 `MLDsa` and Microsoft.IdentityModel 8.25.0) reproduce the RFC's own test vectors, sign pure ML-DSA with an empty context, and reject every mismatch tried. 69 of 69 checks passed on Windows and again on the Linux image the POC runs on. The running IdP publishes its ML-DSA keys in the form the RFC requires.

**Pull request #195.** It is small (about 150 lines of product code) and does no cryptography of its own: it registers keys, publishes them and chooses hash claims, and leaves signing to Microsoft.IdentityModel. No vulnerability was found in it. Six observations are listed in section 4; none blocks a proof of concept.

**This repository.** Nothing was urgent while the POC stays on `localhost`, as the brief requires. Three defects in our own code needed fixing before it runs anywhere else, and have been fixed. One design limit should be understood by anyone reading the results:

| # | Finding | Now (localhost) | If deployed as is | Status |
|---|---|---|---|---|
| R1 | The TestSite container can read the IdP's private signing keys | Medium | High | **Fixed** |
| R2 | The IdP takes its issuer and endpoint addresses from the request's `Host` header | Low | High | **Fixed**; endpoint addresses still need forwarded headers behind a proxy |
| R3 | Open redirect in the TestSite's sign-in link | Low | Medium | **Fixed** |
| R4 | ML-DSA protects only what refuses RS256; much of the system still trusts RSA | Design limit | Design limit | Open, by design |
| R5 | Development mode, plain HTTP, test users, plaintext key storage | Accepted for a POC | High | Open, by design |

**ML-KEM is not part of this POC.** The POC tests ML-DSA, which signs tokens. ML-KEM (FIPS 203) agrees encryption keys, for example in a TLS handshake, and nothing here uses it: every connection is plain HTTP on `localhost`, so there is no key exchange of any kind. See R4.

R1, R2 and R3 were each confirmed on the running stack. The remaining findings (R6 to R17) are low or informational.

**R1, R2 and R3 are defects in this repository, not in RSK or in PR #195** (section 5, "Whose defects these are"). There is nothing in them to report to RSK.

Nothing in this review has been reported to RSK or to the pull request's author (brief, section 8).

## 2. Scope and method

**Read in full:** RFC 9964 sections 1 to 8; the product-code diff of PR #195 and its documentation page; every file under `src/` except the vendored Bootstrap files and RSK's unmodified quickstart views; `compose.yaml`, `eng/`, `nuget.config`, `Directory.Packages.props`; the integration test infrastructure.

**Read in part:** RSK code that the PR's changes pass through (`DefaultTokenCreationService`, `DefaultKeyMaterialService`, `TokenValidator`, `PrivateKeyJwtSecretValidator`, `JwtRequestValidator`, `DiscoveryResponseGenerator`, `Crypto.cs`). RSK's quickstart controllers were skimmed for our changes only.

**Run:**

- A known-answer check program against RFC 9964 Appendix A.1 (section 3.2 below), on Windows 11 and in `mcr.microsoft.com/dotnet/sdk:10.0-resolute` (Ubuntu 26.04.1, OpenSSL 3.5.5).
- Read-only requests against the developer stack: JWKS, discovery, a request with a forged `Host` header, the anonymous endpoints, response headers and cookie flags.
- One sign-in in a browser as the test user `alice`, to confirm R3.
- `docker compose exec` and `docker inspect`, to see what each container can read and how it runs.
- `dotnet list package --vulnerable --include-transitive` and `--deprecated`.
- A pattern scan of all 12 commits for keys, seeds, secrets and tokens.

**Not done:** see section 7.

## 3. RFC 9964 conformance

### 3.1 Requirement by requirement

"KAT" refers to the check program in 3.2. "Live" means read from the running IdP on 21 December.

| RFC 9964 | Requirement | Where it is met | Evidence | Result |
|---|---|---|---|---|
| §3 | An AKP key MUST carry `alg` | RSK writes `alg` from the key's own parameter set (`DiscoveryResponseGenerator.cs:519`) | Live: both AKP keys carry `alg` | Met |
| §3 | An AKP key MUST carry `pub` | Same | Live: `pub` present on both | Met |
| §3 | `priv` MUST NOT be in a public key | RSK writes only `kty`, `use`, `kid`, `alg`, `pub` (plus `x5t`, `x5c` for certificates) | Live: members are exactly `kty,use,kid,alg,pub` | Met |
| §4 | The private key is the 32-byte seed | The KeyTool stores `ExportMLDsaPrivateSeed`; the Host restores with `ImportMLDsaPrivateSeed`. No private JWK is ever produced | KAT K1a, K8 (.NET refuses a 31-byte seed) | Met |
| §5 | `pub` is the FIPS 204 public key; 1,952 and 2,592 bytes | .NET `ExportMLDsaPublicKey` | KAT K1b (derived key equals the RFC's); live: 1,952 and 2,592 bytes | Met |
| §5 | Signatures per FIPS 204 Algorithm 2 (pure ML-DSA) | Microsoft.IdentityModel calls .NET `MLDsa.SignData` | KAT K5a: a JWT signed by IdentityModel verifies as pure ML-DSA | Met |
| §5 | `ctx` MUST be the empty string | Same | KAT K3b, K3c, K5a, K5b: verifies with an empty context, fails with any other | Met |
| §5 | Signature encoding, then base64url | Microsoft.IdentityModel | KAT K1d, K3a; token signature lengths 4,412 and 6,170 characters (results, Phase 5) | Met |
| §6 | Thumbprint over `alg`, `kty`, `pub` | Not used: the POC's key ids are names (`mldsa65-poc-1`). The RFC does not require a thumbprint as `kid` | KAT K2a, K2b: IdentityModel computes the RFC's thumbprints correctly | Not applicable; see R9 |
| §7.1 | Protect the seed like a private key | Plaintext .NET user secrets, test keys only | R5 | Accepted for a POC only |
| §7.2 | HashML-DSA is not to be used | .NET, via IdentityModel | KAT K3d: the RFC signature fails as a pre-hash signature | Met |
| §7.3 | Validate key lengths | .NET import APIs; RSK checks `pub` length for JWK keys (`CryptoHelper.cs`); IdentityModel drops a malformed AKP key | KAT K6f, K8 | Met |
| §7.4 | Handle mismatched parameters | RSK refuses a key whose parameter set differs from the algorithm (`Crypto.cs:55`); IdentityModel refuses on the validating side | KAT K6b, K6c, K6d, K6g; integration test 4 | Met, with one gap: P1 |
| §8.1.4 | Algorithm names `ML-DSA-44/65/87` | `SecurityAlgorithms` constants | Live discovery lists `ML-DSA-65`, `ML-DSA-87` | Met |

RFC 9964 §7 also points to RFC 9881 on randomized versus deterministic signing. Two signatures over the same input differed on both platforms (KAT K5c), so signing is the randomized ("hedged") form that RFC 9881 prefers.

### 3.2 The known-answer checks

**Now in the repository.** These checks are the test project `tests/PqcIdp.Rfc9964Tests`, with the RFC's examples under its `Vectors` folder (decisions D33). Run them with `dotnet test tests/PqcIdp.Rfc9964Tests` on the host and `./eng/test-rfc9964.ps1` in the Linux image. As tests they are 8 per parameter set, 24 in all, covering the same checks; 24 of 24 pass on both platforms. The rest of this section describes the first run, made during the review.

A scratch console program (not in the repository at the time) took the three JOSE examples from RFC 9964 Appendix A.1 and ran these checks for ML-DSA-44, -65 and -87 with .NET 10.0.16 and Microsoft.IdentityModel 8.25.0, the versions the POC uses:

| Check | What it shows |
|---|---|
| K1a–d | The RFC's all-zero seed is 32 bytes; .NET derives exactly the RFC's public key from it; sizes match the RFC's table |
| K2a–b | A hand-computed RFC 7638 thumbprint over `alg`, `kty`, `pub` equals the RFC's `kid`, and so does IdentityModel's `ComputeJwkThumbprint` |
| K3a–d | The RFC's signature verifies as pure ML-DSA with an empty context, and fails with a non-empty context and as HashML-DSA |
| K4a–c | IdentityModel loads the RFC's JWK from a key set and verifies the RFC's JWS; one flipped signature bit is rejected |
| K5a–d | A JWT signed through `JwtSecurityTokenHandler.WriteToken`, the call RSK uses, verifies with a raw .NET pure ML-DSA check with an empty context; signing is randomized |
| K6a–g | Rejected: a header naming another parameter set; a published key whose `alg` disagrees with its `pub`; an AKP key with no `alg` (ignored); a `pub` one byte short; a token outside `ValidAlgorithms` |
| K7 | 800 tokens signed on 16 threads with one shared key all verify |
| K8 | .NET refuses a 31-byte seed and an over-long public key |

| Platform | Result |
|---|---|
| Windows 11 (10.0.26200), .NET 10.0.16 | 69 passed, 0 failed |
| Ubuntu 26.04.1, OpenSSL 3.5.5, .NET 10.0.16 (`sdk:10.0-resolute`) | 69 passed, 0 failed |

The chain of evidence for the IdP's own tokens: IdentityModel's verifier accepts the RFC's vectors (K4), and that same verifier accepts the IdP's tokens in the TestApi (integration tests 1 to 6). The IdP's tokens were not separately checked with a raw .NET call.

**Recommendation:** keep this program as a permanent test, so a library upgrade that breaks conformance fails the build. **Done on 21 December 2026.**

### 3.3 The running IdP's key set

| Key | `alg` | Members published | Size | Private members |
|---|---|---|---|---|
| RSA | RS256 | `kty,use,kid,x5t,e,n,x5c,alg` | 2,048-bit modulus | none |
| RSA | RS384 | `kty,use,kid,x5t,e,n,x5c,alg` | 3,072-bit modulus | none |
| AKP | ML-DSA-65 | `kty,use,kid,alg,pub` | `pub` 1,952 bytes | none |
| AKP | ML-DSA-87 | `kty,use,kid,alg,pub` | `pub` 2,592 bytes | none |

Discovery advertises `ML-DSA-65` and `ML-DSA-87` for ID tokens and does not advertise ML-DSA for request objects, as the PR intends.

## 4. Pull request #195

### What it does

| File | Change |
|---|---|
| `CryptoHelper.cs` | Recognises ML-DSA algorithm names; maps a key to its parameter set; checks that key and algorithm agree; computes hash claims with SHAKE256 |
| `Crypto.cs` | `AddSigningCredential` refuses a key whose parameter set does not match the algorithm |
| `DiscoveryResponseGenerator.cs` | Publishes ML-DSA keys as `AKP` keys, from an `MlDsaSecurityKey`, a certificate or a JWK |
| `DefaultTokenService.cs` | Leaves `at_hash`, `c_hash` and `s_hash` out of ML-DSA ID tokens issued at the token endpoint |
| `IdentityServerOptions.cs` | Keeps ML-DSA out of the default request-object algorithms |
| Constants, `JsonWebKey` model | Algorithm names, OIDs, the `pub` member |

Signing itself is unchanged RSK code: `JwtSecurityTokenHandler.WriteToken`, which hands the work to Microsoft.IdentityModel and then to the operating system's library. That is the right design, and it is why section 3.2 tests those libraries.

RSK's own tests for the PR ran in our build: 80 ML-DSA tests passed, none skipped (results, Phase 1).

### Observations

None of these is a vulnerability in the POC as configured.

**P1. Keys registered for validation only are not checked at startup (low).** `AddSigningCredential` checks a signing key (`Crypto.cs:55`); `AddValidationKey` does not. Two consequences, both from reading the code, neither run:

- An AKP JWK with an ML-DSA `alg` and a missing or wrong-length `pub` makes every JWKS request throw (`DiscoveryResponseGenerator.cs:530`). No key is served, so relying parties cannot refresh any key, RSA included. The PR's documentation states this.
- An AKP JWK with no `alg`, or one that is not ML-DSA, falls through to the generic JWK branch (`DiscoveryResponseGenerator.cs:542`), which copies RSA and EC members only. It would be published as `kty: AKP` with no `pub`, against RFC 9964 §3. IdentityModel clients ignore such a key (KAT K6e).

The POC is not exposed: the Host builds its previous ML-DSA key as an `MlDsaSecurityKey`, whose import checks the length.

**P2. Hash claims follow a draft (informational).** For ML-DSA the PR computes `at_hash` and `c_hash` with SHAKE256 at 64 bytes, per the "OpenID Connect Token Hash Algorithm Implementer's Guide 1.0", draft 00. The draft exists and says that; the same construction, computed independently of the PR's code, reproduces the draft's worked example. The draft may change. The PR avoids most of the risk by omitting the claims at the token endpoint, where OpenID Connect makes them optional. So in this POC (code flow only) ML-DSA ID tokens carry no `at_hash`. That is acceptable: the tokens arrive together over the authenticated back channel. A client using the hybrid or implicit flow would receive the draft hash, and Microsoft.IdentityModel 8.25 cannot validate it; the PR documents a workaround. Not exercised here.

**P3. Verifying ML-DSA on incoming JWTs is out of the PR's scope (informational).** The PR says so. Request objects exclude ML-DSA by default. Client assertions (`private_key_jwt`) are different: `PrivateKeyJwtSecretValidator` sets no algorithm allow-list, for any algorithm, so an AKP client key would be verified by IdentityModel if someone registered one. That path is unreviewed and untested. The POC's clients use shared secrets only. Do not register AKP client keys without testing that path.

**P4. Back-channel logout tokens are always signed with the default key (informational).** Documented by the PR, measured by integration test 9. See R4.

**P5. The certificate path is not exercised by this POC (informational).** The PR publishes `pub` for an ML-DSA certificate from the certificate's encoded public key. The POC uses seeds, because .NET's ML-DSA certificate APIs are experimental. The PR's own tests cover the path.

**P6. Maintenance status (informational).** The PR is open, from an external contributor, against an unreleased branch. RSK has not reviewed or accepted it and gives no support for it. RSK builds against IdentityModel 8.23.0; the POC runs 8.25.0 (decisions D10), a pairing RSK does not test.

## 5. Findings in this repository

Severity is given for the POC as it runs today, bound to `localhost`. "If deployed" means run as is on a network.

### Whose defects these are

| # | Defect | Whose | Why |
|---|---|---|---|
| R1 | TestSite can read the IdP's signing keys | Ours | `compose.yaml` mounts one secrets file into both containers and the TestSite loads all of it. RSK plays no part |
| R2 | Issuer follows the `Host` header | Our configuration, on top of a documented RSK default | See below |
| R3 | Open redirect in the sign-in link | Ours | The weak check is in the TestSite's own code. RSK's login page uses ASP.NET Core's `Url.IsLocalUrl` and is not affected |

R2 is the only one that involves RSK's behaviour, and that behaviour is design, not a bug. RSK's options reference (`docs/reference/options.rst` in the pinned source) says of `IssuerUri`: "It is recommended to not set this property, which infers the issuer name from the host name that is used by the clients." That design relies on the deployer restricting which host names the server answers to. This repository left `AllowedHosts` at `*`, the ASP.NET template default, so the IdP answers to any name. The fix belongs in our Host project.

The only finding in this review that concerns RSK's code is P1 (section 4), which is in PR #195 and does not affect this POC.

### R1. The TestSite container can read the IdP's private signing keys (medium; high if deployed)

`compose.yaml` mounts one secrets file into both `idp` and `site` (lines 24–26, 60, 75), and the TestSite loads all of it into its configuration (`TestSite/Program.cs:12`). Inside the running `site` container, as user `app`, the file lists `SigningKeys:Rsa:Pfx`, `SigningKeys:Rsa3072:Pfx`, `SigningKeys:ML-DSA-65:Seed` and `SigningKeys:ML-DSA-87:Seed` next to the client secrets (names read, not values). The `api` container has no mount.

A relying party must never hold its identity provider's signing keys. Anyone who compromises the TestSite, the larger and more exposed application, could mint tokens for any user and any client.

**Fix:** have the KeyTool write two stores. Mount the signing keys into `idp` only; mount the client secrets into `idp` and `site`.

**Status: fixed on 21 December 2026** (decisions D30). The KeyTool writes an IdP store (`pqcidp-dev`: signing keys and client secrets) and a TestSite store (`pqcidp-site`: client secrets only, rebuilt from the IdP store on every `init`). `compose.yaml` mounts each into its own container only, and the TestSite loads only its own. The shared `UserSecretsId` build property, which made the TestSite and TestApi load the IdP's store when run locally, moved into the two projects that need one. Regression test: `SecurityReviewTests.R1_the_TestSite_cannot_read_the_IdP_signing_keys`.

### R2. The IdP takes its issuer from the request's `Host` header (low; high if deployed)

The Host sets no `IssuerUri` (`Host/Program.cs:33`) and `AllowedHosts` is `*`. A request with `Host: evil.example` returned a discovery document with `issuer`, `jwks_uri` and `authorization_endpoint` all at `http://evil.example`. RSK derives the issuer it writes into tokens the same way; that was not tested.

On `localhost` nothing can exploit this. Behind a proxy or load balancer it allows cache poisoning of discovery documents and confusion about which issuer signed a token.

**Fix:** set `options.IssuerUri` from `Idp:Authority`, and set `AllowedHosts` to the real host name in all three apps. Add forwarded-header handling when a proxy is introduced.

**Status: fixed on 21 December 2026** (decisions D31). The Host sets `IssuerUri` from `Idp:Authority`, and `AllowedHosts` is `localhost` in all three apps, so another host name gets 400. Still open for a deployment: RSK builds the endpoint addresses in the discovery document from the request's host and port, so forwarded-header handling is needed behind a proxy. Regression test: `SecurityReviewTests.R2_the_issuer_is_fixed_and_unknown_host_names_are_refused`.

### R3. Open redirect in the TestSite's sign-in link (low; medium if deployed)

`/signin/{suffix}` accepts a `returnUrl` that starts with `/` but not `//` or `/\` (`TestSite/Program.cs:145`). A tab character defeats the check: browsers remove tabs from URLs, so `/<tab>/host` becomes `//host`.

Confirmed in a browser: `http://localhost:5002/signin/rs256?returnUrl=/%09/localhost:5003/`, followed by a genuine sign-in as `alice`, ended at `http://localhost:5003/`, another origin. An attacker can send a victim a real sign-in link that lands on the attacker's site afterwards, which is useful for phishing. No token is exposed by the redirect.

**Fix:** also reject control characters, as ASP.NET Core's `Url.IsLocalUrl` does, or accept only a fixed list of page paths.

**Status: fixed on 21 December 2026** (decisions D32). `LocalUrl.IsLocal` applies the rules of `Url.IsLocalUrl`, including the refusal of control characters; an address that fails is replaced by `/Session`. Confirmed in a browser: the link above now ends at `http://localhost:5002/Session`. Regression tests: `SecurityReviewTests.R3_*`.

### R4. ML-DSA protects only what refuses RS256 (design limit)

The brief keeps RS256 as the default, so RSA keys stay trusted. An attacker who can forge RSA signatures, which is the threat ML-DSA exists to meet, is stopped only where a relying party accepts ML-DSA alone.

| Where | Protected? |
|---|---|
| TestApi, ML-DSA routes | Yes. `ValidAlgorithms` holds one algorithm (integration test 4; KAT K6g) |
| TestSite ID tokens, ML-DSA routes | Yes. `ValidAlgorithms` holds the route's algorithm |
| Back-channel logout for ML-DSA clients | No. Logout tokens are RS256 (P4). A forger could end sessions, not start them |
| The IdP's own validation of its tokens (`id_token_hint`, user-info, introspection) | No. `TokenValidator` accepts any published key and sets no algorithm list (`TokenValidator.cs:282`) |
| How relying parties obtain the keys | No. The key set is fetched over TLS, which authenticates the IdP with classical certificates. Here it is plain HTTP on `localhost` |
| Confidentiality of traffic (ML-KEM) | Not addressed. There is no TLS in the POC, so no key exchange, classical or post-quantum. ML-KEM is not used or tested anywhere. Both platforms can do it (.NET 10 `MLKem.IsSupported` is true on Windows 11 and in the `-resolute` image, and an ML-KEM-768 round trip works), but that is a platform fact, not a test of this system |
| Client authentication | Shared secret; not a signature. Unaffected |

So the POC demonstrates that ML-DSA tokens work and interoperate. It does not demonstrate post-quantum security end to end, and the results should not be read that way. The value today is readiness.

**Recommendations:** say this in `docs/results.md`. Keep every ML-DSA relying party pinned to its algorithm (they are). For any production design, plan how the RSA key is retired and how key distribution is authenticated.

### R5. Proof-of-concept configuration (accepted now; high if deployed)

All by design, all recorded in the decisions, and all unsafe outside `localhost`:

- `ASPNETCORE_ENVIRONMENT=Development` in every container (`compose.yaml:29`): developer exception pages.
- Plain HTTP everywhere; `Secure` cookies only work because browsers treat `localhost` as secure.
- Test users whose password is their user name (`alice`, `bob`, `carol`); no lockout or rate limit on the login page.
- Signing keys in plaintext: unprotected PKCS#12 and raw seeds in .NET user secrets (`KeyTool/Program.cs:186`). RFC 9964 §7.1 asks for the seed to be protected like any private key.
- In-memory clients, grants, sessions and data-protection keys.

**Update, 22 December 2026:** a public-hosting mode now covers the environment, TLS, test passwords, login rate limit and key storage (Key Vault), and also R6 and R7 (decisions D34). In-memory sessions and grants remain. The Entra step added the same day uses a fixed test code, so it must only ever serve a test tenant (D35). Neither has had an independent review.

The safe defaults are right where it matters: `RequireHttpsMetadata` is `true` unless the Development settings turn it off, and every port is bound to `127.0.0.1`.

### Lower-severity findings

| # | Finding | Detail | Fix |
|---|---|---|---|
| R6 | Anonymous information endpoints | The IdP's `/platform` and the API's `/` return OS, .NET and OpenSSL versions. The TestSite's `/diagnostics/backchannel-logout` returns the last logout's session id, key id, audience and error text | Development only, or require sign-in |
| R7 | TestSite sends no security headers | No `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` or `Referrer-Policy`; the IdP's pages have them. `UseExceptionHandler("/Error")` names a page that does not exist (404) | Add the headers; add the page |
| R8 | Session index grows without limit | `MemoryTicketStore._keysBySid` gains an entry per sign-in and loses one only on back-channel logout, not on expiry or sign-out (`MemoryTicketStore.cs:17,58`) | Remove index entries in `RemoveAsync` and on eviction |
| R9 | Key ids are reused | `KeyTool init --force` makes a new ML-DSA key under the same id, `mldsa65-poc-1` (`KeyTool/Program.cs:57`). Relying parties cache keys by id. How long they would keep the old key was not tested | Use the RFC 7638 thumbprint as the key id, as RFC 9964's examples do |
| R10 | Unused protocol surface is enabled | Discovery advertises implicit, password and device grants and plain PKCE; the device endpoint answers. No client can use them (clients are code flow, PKCE S256 only) | Disable unused endpoints in `options.Endpoints` |
| R11 | Long-lived bearer tokens | RSK defaults: refresh tokens reusable for 30 days, access tokens valid 1 hour, neither bound to the client's key | For production: one-time refresh tokens and sender-constrained tokens |
| R12 | Container and build hardening | Images referenced by mutable tag, not digest; no NuGet lock files; containers have a writable root filesystem and default capabilities. They do run as the non-root user `app` | Pin digests, add lock files, set `read_only` and `cap_drop` |
| R13 | Supply chain | The build compiles and runs code from an unmerged external pull request. Mitigations in place: pinned by commit hash, built in a container with the repository mounted read-only, the build scripts reviewed first (decisions D9), packages mapped to the local folder only. Gaps: the commit lives only on the contributor's pull-request ref and could disappear; built packages are not hashed | Mirror the commit to a repository Intercede controls; record package hashes |
| R14 | Logout receiver is minimal | Checks issuer, audience, signature, RS256 only, lifetime, the `events` claim, no `nonce`, and `sid`. Does not check `typ` or reject a replayed `jti`. A replay can only end the same session again | Acceptable for a POC |
| R15 | Known-vulnerable package in a test project | `tests/PqcIdp.LegacyApi` resolves `Microsoft.Bcl.Cryptography` 10.0.2 (GHSA-jhxf-6qff-p2jg). Deliberate: it stands in for an unpatched client (decisions D28). Every other project reports no vulnerable or deprecated package | Never deploy it |
| R16 | Secrets file permissions on Linux | The KeyTool writes `secrets.json` with default permissions (`KeyTool/Program.cs:229`). On Windows the folder is private to the user. On a Linux host the file would be world-readable. From reading the code; not run | Create the file with user-only permissions |
| R17 | Code quality | `Config.Users` adds `carol` to a shared static list on every call (`Host/Config.cs:63`); it is called once. MD5 builds deterministic group ids (`Host/Config.cs:61`); not a security use, but scanners will flag it. A signed-in `GET /Compare?measure=true` triggers 11 API calls and 201 validations | Tidy when convenient |

## 6. Checked and found sound

- **No secrets in the repository.** All 12 commits were scanned for key and certificate files, private keys, seeds, client secrets, tokens and long encoded blobs: none. `packages/` and `artifacts/` are untracked. Keys never enter an image: the Dockerfile copies `src/` and the RSK packages only.
- **Clients.** Authorization code flow with PKCE (S256, plain refused) for every client, exact redirect addresses, 32-byte random secrets stored hashed.
- **TestApi.** Issuer, audience, lifetime, one algorithm per scheme, token type `at+jwt`, and a scope policy. Integration tests 2, 3 and 4 show tampered, wrong-issuer, wrong-audience, expired and wrong-algorithm tokens rejected.
- **TestSite.** Issuer and algorithm pinned per scheme; sign-out is a POST with an antiforgery check; tokens are held server-side and never shown or logged; session cookies are `HttpOnly` and `Secure`.
- **Keys in the Host.** Loaded with `EphemeralKeySet`; seed bytes are zeroed after import; every app stops with a clear message if ML-DSA is configured but unsupported.
- **KeyTool.** Prints names, thumbprints and sizes, never values; rotation keeps only the public part of the old key.
- **Packages.** Central versions with transitive pinning; RSK packages can come only from the local folder, which blocks substitution by the public 3.1.6 package; the patched `Microsoft.Bcl.Cryptography` is pinned.
- **Containers.** Non-root; secrets mounted read-only; ports bound to `127.0.0.1`.
- **Concurrency.** One shared ML-DSA key signed 800 tokens on 16 threads without error (KAT K7).

## 7. Limits of this review

- One AI reviewer, one pass, no second opinion. A finding's absence is not proof of safety.
- No penetration test, fuzzing or load test. No side-channel or fault analysis of ML-DSA.
- RSK was reviewed only where the PR touches it. The rest of the unreleased `release/4.0` branch was not.
- Microsoft.IdentityModel, .NET and OpenSSL were tested as black boxes against the RFC's vectors. Their source was not read.
- ML-KEM, and post-quantum TLS generally, were not tested: the POC has no TLS (R4).
- Not exercised: ML-DSA certificates (P5), client assertions and request objects signed with ML-DSA (P3), the hybrid and implicit flows (P2), IIS, http.sys and Windows Server hosting.
- Findings marked "from reading the code" (P1, R9, R16) were not reproduced.
- The RFC 9964 checks cover the libraries, not the IdP's own tokens directly; the chain of evidence is in section 3.2.

## 8. Recommended actions

Done on 21 December 2026:

1. Split the secrets so only the IdP holds signing keys (R1).
2. Fix the issuer and restrict host names (R2).
3. Fix the sign-in redirect check (R3).

Before the POC runs anywhere but `localhost` (Phase 7 at the latest):

4. Replace the development configuration: TLS, production environment, real key storage, no test users (R5). Decide then whether the TLS must use post-quantum key exchange (ML-KEM); that would be new work and new tests.
5. Remove or protect the diagnostic endpoints (R6) and add security headers to the TestSite (R7).

Worth doing now, because they are cheap:

6. Add the RFC 9964 known-answer checks as a permanent test (section 3.2). **Done on 21 December 2026.**
7. State the limit in R4 in `docs/results.md`, next to the recommendation.
8. Use thumbprint key ids (R9) and prune the session index (R8).

For James to decide:

9. Whether to tell RSK about P1. The brief requires your say-so before any contact.
10. Whether to mirror the pinned RSK commit to an Intercede repository (R13).
