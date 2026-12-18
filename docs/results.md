# Results

Evidence from actual runs. Anything not run is marked untested.

## Phase 0: environment (2026-12-18)

### Tooling

| Item | Value |
|---|---|
| Development host | Windows 11 Pro, 10.0.26200, x64 |
| .NET SDKs on host | 8.0.428, 10.0.100-preview.6, 11.0.101 (no GA 10 SDK, see decisions D3) |
| .NET 10 runtime on host | 10.0.16 |
| Git | 2.47.1.windows.1 |
| Docker | 29.4.2, Linux engine |
| nuget.org | reachable (HTTP 200) |
| GitHub | public API and repos reachable anonymously; `gh` login broken (decisions D6) |

### Container images (digests resolved 2026-12-18)

| Tag | Digest |
|---|---|
| `mcr.microsoft.com/dotnet/sdk:10.0-resolute` | `sha256:a291396c6f8008e53f2feae3c2b1a5f6e7413207ca56b21e72536e41a6215ac1` |
| `mcr.microsoft.com/dotnet/runtime:10.0-resolute` | `sha256:60782e3937e2a7a7d4ea8e436adf0b3c4d005736e120702b20f7318b58337c4c` |
| `mcr.microsoft.com/dotnet/aspnet:10.0-resolute` | `sha256:624589046f9171f87f3976dedc1467a3d1ae34898cf3fbe7056e7164b86271eb` |
| `mcr.microsoft.com/dotnet/runtime:10.0` | `sha256:3060a8127b75c80630db14cd7387cab7edab7dd8f51468baf37e03f7aceda7f8` |
| `mcr.microsoft.com/dotnet/aspnet:10.0` | `sha256:48d998547a4ababd526e52f9d11420393ca8671648025978813ec7f46feae8b4` |

### Platform check (`src/PqcIdp.PlatformCheck`)

The check prints the platform facts. Where ML-DSA is supported, it generates, signs, verifies and tamper-tests both ML-DSA-65 and ML-DSA-87.

| Platform | OS | Runtime | OpenSSL | MLDsa.IsSupported | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|---|
| Windows host | Windows 10.0.26200 | .NET 10.0.16 | n/a (CNG) | **True** | pub 1952 B, sig 3309 B, verify and tamper: pass | pub 2592 B, sig 4627 B, verify and tamper: pass |
| `runtime:10.0-resolute` | Ubuntu 26.04.1 LTS | .NET 10.0.16 | 3.5.5 | **True** | pub 1952 B, sig 3309 B, verify and tamper: pass | pub 2592 B, sig 4627 B, verify and tamper: pass |
| `runtime:10.0` (default) | Ubuntu 24.04.5 LTS | .NET 10.0.16 | 3.0.13 | **False** | n/a | n/a |

Key and signature sizes match RFC 9964 (ML-DSA-65: public key 1,952 bytes, signature 3,309 bytes. ML-DSA-87: 2,592 and 4,627).

**Phase 0 acceptance: met.** `MLDsa.IsSupported` is true on the container platform that will run the Host, TestSite and TestApi (`-resolute`), and on the Windows development host.

## Phase 1: build RSK (2026-12-18)

### Source

| Item | Value |
|---|---|
| PR | RockSolidKnowledge/Open.IdentityServer#195, "feat: Support ML-DSA signing keys (#192)". Open, not merged, no formal review yet. The maintainer agreed the approach in comments and is aiming for 4.0 in January. |
| Pinned commit | `ebb042a90b70e81f0636cbffd5c0a6f905f080b8` (PR head, unchanged since the brief) |
| Base | `release/4.0` at `018d989256ef96aeefac47844b45b67bef2b3eed`. The PR is 4 commits on top of the current branch head. |
| Change | 21 files, +1,661/-14. About 150 lines of production code, the rest tests and docs (`docs/topics/ml_dsa.rst`). |
| Build review | Done before running. No build, CI or MSBuild file changed (decisions D9). |

Points from the PR, its comments and `ml_dsa.rst` that matter for later phases:

- At the authorize endpoint, ML-DSA ID tokens carry `at_hash`, `c_hash` and `s_hash` computed with SHAKE256 (OpenID draft 00). At the token endpoint they carry none, so .NET code-flow clients work without a custom validator. This matches the brief's decision on code flow with PKCE.
- `ml_dsa.rst` warns that any `OpenIdConnectProtocolValidator` replacement must keep `RequireStateValidation = false`, or every sign-in fails with `IDX21329`, code flow included.
- Back-channel logout tokens always use the first registered (default) key. The RSA key must be registered first.
- `AddSigningCredential` checks that an ML-DSA key's parameter set matches its algorithm at startup. HSM and KMS keys need a custom `ISigningCredentialStore`.
- Size guidance relevant to Phase 5 test 10: nginx has an 8 KB per-header default, Kestrel 32 KB for all headers. IIS has a 2,048-byte query string limit, which any ML-DSA `id_token_hint` exceeds, so send end-session as a form POST.

### Build and tests

Run by `eng/build-rsk.ps1` in `mcr.microsoft.com/dotnet/sdk:10.0-resolute` (`sha256:a291396c…`), .NET SDK 10.0.x, OpenSSL 3.5.5. Packages were stamped `4.0.0-pqc.1`.

| Suite | Passed | Skipped | Failed |
|---|---|---|---|
| Open.IdentityServer.Storage.UnitTests | 33 | 0 | 0 |
| Open.IdentityServer.UnitTests | 1,738 | 1 | 0 |
| Open.IdentityServer.IntegrationTests | 412 | 1 | 0 |
| **Total** | **2,183** | **2** | **0** |

Both skipped tests predate the PR and have nothing to do with ML-DSA: `Authorize_ResourceIndicators_InValid.Invalid_ResourceIndicators_UnauthorisedResource` and `ExtensionGrantClient.Dynamic_lifetime_should_succeed`.

**ML-DSA tests ran.** The PR's tests skip with `Assert.SkipUnless(MLDsa.IsSupported, …)`, which xUnit reports as skipped, not passed. Counted from the `.trx` results, 80 ML-DSA tests ran and passed, with none skipped:

| Class | Tests |
|---|---|
| CodeFlowMlDsaTests | 18 |
| JwkEndpointMlDsaTests | 18 |
| FrontChannelMlDsaTests | 14 |
| IdentityServerBuilderExtensionsCryptoMlDsaTests | 24 |
| CryptoHelperTests (SHAKE256 hash claims) | 3 |
| DefaultTokenServiceTests (hash claims at the token endpoint) | 2 |
| IdentityServerOptionsMlDsaTests | 1 |

The PR also changed other tests whose names don't mention ML-DSA, so 80 is a lower bound.

### Packages

| Package | Version | Size |
|---|---|---|
| Open.IdentityServer | 4.0.0-pqc.1 | 510 KB |
| Open.IdentityServer.Storage | 4.0.0-pqc.1 | 90 KB |

**Restore check:** a throwaway net10.0 project under the repository's `nuget.config` and `Directory.Packages.props` restored both packages from `packages/local`. At run time it reported RSK assembly 4.0.0.0 with `SupportedSigningAlgorithms` including `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. Every Microsoft.IdentityModel package and System.IdentityModel.Tokens.Jwt resolved to one version, **8.25.0**, even though RSK itself builds against 8.23.0. `Microsoft.Bcl.Cryptography` resolved to 10.0.16 after the CVE pin (decisions D11), and no vulnerable packages remain.

**Phase 1 acceptance: met.** RSK's tests pass, its ML-DSA tests actually run (80, none skipped), and the packages restore from `packages/local`.

Not run: RSK's EntityFramework and AspNetIdentity components (not needed, decisions D8), and RSK's tests on Windows (no .NET 10 SDK on the host, decisions D3).

## Phase 2: classical (RS256) baseline (2026-12-18)

### What ran

`docker compose up --build`: Host, TestSite and TestApi on `aspnet:10.0-resolute`, all three reporting `Ubuntu 26.04.1 LTS; .NET 10.0.16; OpenSSL 3.5.5; MLDsa.IsSupported=True; ML-DSA configured=False` at startup. Driven in the Claude desktop app's built-in browser (Chromium) as the seeded test user `alice`.

| Step | Result |
|---|---|
| Discovery `http://localhost:5001/.well-known/openid-configuration` | 200, issuer `http://localhost:5001` |
| JWKS | one RSA key, `kid` `728C3115…RS256` (certificate thumbprint + alg), with `x5t` and `x5c` (1 certificate) |
| API with no token | 401 |
| Sign in through `web-rs256` (code flow, PKCE, client secret) | pass, ends on the TestSite's Session page |
| ID token | `alg` RS256, `typ` JWT, 1,036 characters, signature 342 characters |
| Access token | `alg` RS256, `typ` at+jwt, `aud` api-rs256, 955 characters, signature 342 characters |
| Refresh token | issued (`offline_access`); not yet used (Phase 5, test 5) |
| API call to `api-rs256` | pass, 200. The API validated RS256 and accepts no other algorithm |
| API validation time | 120.5 ms on the first call, which includes fetching discovery and the JWKS; 0.76 ms warm |
| Sign out | pass. Returns to the TestSite's Signed out page. Visiting `/Session` afterwards goes to the IdP login form, so the IdP session ended too |
| Container logs | no JWTs or secrets logged. Only expected warnings and one antiforgery decrypt failure per app from cookies made before the containers were recreated (decisions D16) |

### Sizes with tokens in the cookie (`SaveTokens = true`)

| Item | RS256 |
|---|---|
| Authentication cookie | 4,375 bytes, split into 2 chunks |
| Whole `Cookie` header to the TestSite | 5,231 bytes |

These are larger than the brief's stand-in (574-character access token, about 2.7 KB cookie). That is because RSK's tokens carry more claims (`sid`, `auth_time`, `idp`, `amr`, `jti` and five scopes), and the cookie also holds the refresh token. They are the RS256 baseline that Phase 3's ML-DSA tokens will be compared against.

Observed: RS256 ID tokens from the token endpoint carry `at_hash` and `s_hash`. That is expected, because PR #195 leaves the hash claims out for ML-DSA only.

**Phase 2 acceptance: met.** The whole flow works with RS256: sign-in, API call and sign-out.

Not yet tested: the consent page (`RequireConsent` is off, decisions D14), using the refresh token, back-channel logout, and running the full flow outside containers. The Host alone was smoke-tested on Windows, where its discovery and JWKS endpoints worked.

Package consistency (`dotnet list package --include-transitive`): the Host, TestSite and TestApi all resolve every Microsoft.IdentityModel package, and System.IdentityModel.Tokens.Jwt, to **8.25.0**, and `Microsoft.Bcl.Cryptography` to 10.0.16. `dotnet list package --vulnerable` reports nothing for any project.

## Phase 3: ML-DSA signing (2026-12-18)

### JWKS

From `http://localhost:5001/.well-known/openid-configuration/jwks` (containers):

| kty | alg | kid | Public key | x5c | Members |
|---|---|---|---|---|---|
| RSA | RS256 | `728C3115…RS256` | 2048-bit modulus | 1 certificate | kty, use, kid, x5t, e, n, x5c, alg |
| AKP | ML-DSA-65 | `mldsa65-poc-1` | `pub` decodes to **1,952 bytes** | none | kty, use, kid, alg, pub |
| AKP | ML-DSA-87 | `mldsa87-poc-1` | `pub` decodes to **2,592 bytes** | none | kty, use, kid, alg, pub |

No private members (`priv`, `d`) are published. The JWKS is 7,771 bytes. Discovery lists `id_token_signing_alg_values_supported` as RS256, ML-DSA-65 and ML-DSA-87. `request_object_signing_alg_values_supported` stays RS, PS and ES only, as the PR intends.

### Sign-in, API call and sign-out per route

Containers (`aspnet:10.0-resolute`, OpenSSL 3.5.5), built-in browser, test user `alice`. For every route, sign-out was followed by a sign-in or protected page that showed the IdP's login form, which proves the IdP session had ended.

| Route | ID token alg / kid | Access token alg | API validated | Sign out |
|---|---|---|---|---|
| web-rs256 → api-rs256 | RS256 / `728C3115…RS256` | RS256 | RS256 | pass |
| web-mldsa65 → api-mldsa65 | ML-DSA-65 / `mldsa65-poc-1` | ML-DSA-65 | ML-DSA-65 | pass |
| web-mldsa87 → api-mldsa87 | ML-DSA-87 / `mldsa87-poc-1` | ML-DSA-87 | ML-DSA-87 | pass |

The same three routes also passed with all three apps running on the Windows 11 host (build 26200, CNG), during the sign-out investigation (decisions D18).

ML-DSA ID tokens from the token endpoint carry no `at_hash` or `s_hash`, while RS256 ID tokens carry both. This matches PR #195, and the standard `AddOpenIdConnect` handler on IdentityModel 8.25.0 accepted them with no custom validator. **ML-DSA-87 works in the Microsoft handlers.** That was untested before (brief, section 3).

### Sizes (tokens stored in the cookie, `SaveTokens = true`)

| | RS256 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| ID token | 1,036 chars | 4,932 chars | 6,690 chars |
| Access token | 955 chars | 4,948 chars | 6,706 chars |
| Signature (base64url) | 342 chars | 4,412 chars | 6,170 chars |
| Authentication cookie | 4,375 B (2 chunks) | 14,864 B (4 chunks) | 19,576 B (5 chunks) |
| Whole `Cookie` header | 5,617 B | 16,110 B | 20,824 B |
| API validation, warm | 0.76 ms | 0.85 ms | 0.43–0.69 ms |

Single measurements, so they show the order of magnitude only. The Compare page (Phase 4) will measure properly.

Cookies are scoped by host, not port, so the TestSite's 20 KB cookie is also sent to the IdP on port 5001. That header size counts against Kestrel's 32 KB total and would exceed nginx's default 8 KB per header line. Phase 4's server-side ticket store removes it. Phase 5, test 10, measures proxy limits.

### Bug found: form-post sign-out skipped the IdP

See decisions D18. Without the fix, ML-DSA sign-out looked successful but left the IdP session alive. Fixed and re-verified on every route.

**Phase 3 acceptance: met.** The JWKS has one RSA key with `x5c` and two AKP keys with the right `alg` and `pub` sizes. Each client receives an ID token signed with its configured algorithm, and its API accepts the matching access token.

Not yet tested: the `Pqc:EnableMlDsa=false` switch and the startup failure on a platform without ML-DSA (Phase 5, test 8), refresh tokens per algorithm (test 5), and an RS256 token presented to an ML-DSA API or the reverse (test 4).

## Phase 4: test website and API (2026-12-18)

All in the containers, Chromium (the Claude desktop app's built-in browser), test users `alice` and `bob`.

### Pages

| Page | Result |
|---|---|
| Home | Three sign-in buttons. Platform table for the TestSite, IdP and API: all `Ubuntu 26.04.1 LTS`, OpenSSL 3.5.5, .NET 10.0.16, ML-DSA supported |
| Session | User, route, ID and access token `alg`, `kid`, `typ`, token and signature lengths and claims (decoded only); where tokens are kept; cookie as sent; cookie if tokens were kept in it; whole `Cookie` header |
| API | Calls the route's API and shows the algorithm the API accepts and validated, the key id, sizes and the API's validation time |
| Compare | All three algorithms side by side (below) |
| Sign out | POST to the IdP's end-session endpoint with `id_token_hint`, back to Signed out, IdP session ended |

### Compare page

Container run, server-side sessions on. Single machine; timings are medians.

| | RS256 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Public key in JWKS | 256 B (modulus) | 1,952 B | 2,592 B |
| Signature | 342 chars | 4,412 (×12.9) | 6,170 (×18.0) |
| ID token | 1,036 chars | 4,932 (×4.8) | 6,690 (×6.5) |
| Access token | 955 chars | 4,948 (×5.2) | 6,706 (×7.0) |
| Cookie if tokens kept in it | 4,331 B, ~2 chunks | 14,784 B, ~4 chunks (×3.4) | 19,478 B, ~5 chunks (×4.5) |
| Cookie as sent (server-side sessions) | 320 B | 320 B | 320 B |
| API validation (API's own timing, median of 10) | 0.151 ms | 0.221 ms | 0.303 ms |
| API call round trip (median of 10) | 0.65 ms | 0.71 ms | 0.84 ms |
| Access token validation in the TestSite (median of 200) | 29 µs | 147 µs (×5.0) | 224 µs (×7.7) |

A first run a minute earlier gave 24, 176 and 248 µs for local validation, so individual figures moved by about 20% between runs. **Validating ML-DSA is 5 to 10 times slower than RS256, but still well under a millisecond.** RSA verification is unusually cheap, which `ml_dsa.rst` also notes. Per-request API overhead is dominated by everything else: the round trip rises only from 0.65 to 0.84 ms.

### Server-side sessions and the switch

| Mode | Route | Sign-in cookie as sent | Whole `Cookie` header |
|---|---|---|---|
| Server-side sessions (default) | ML-DSA-87 | 320 B | 1,650 B |
| Tokens in cookie (`TestSite:ServerSideSessions=false`) | ML-DSA-65 | 14,864 B, 4 chunks | 16,159 B |

In cookie mode, sign-in, the API call and sign-out still worked with ML-DSA-65. The real cookie (14,864 B) is within 0.6% of the Compare page's estimate (14,784 B).

### Acceptance

- RS256 (`bob`): sign-in, API call (validated RS256) and sign-out, after which the IdP asked for a login. Pass.
- ML-DSA-65 and ML-DSA-87 (`alice`): sign-in and API calls through the Compare page; ML-DSA-87 sign-out with server-side sessions and ML-DSA-65 sign-out in cookie mode, each followed by an IdP login prompt. Pass.
- The full three-route sign-in, API and sign-out run in Phase 3 also still applies; the routes themselves did not change.

**Phase 4 acceptance: met.** All three routes complete sign-in, an API call and sign-out in a current browser (Chromium).

Accessibility checks and gaps: see decisions D22. Not tested: other browsers (Firefox, Safari), a screen reader, and an automated axe scan.
