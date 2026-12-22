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

## Phase 5: automated proof (2026-12-18)

### How it was run

`dotnet test tests/PqcIdp.IntegrationTests` on the Windows 11 development host. The suite builds the images and starts three throwaway container stacks, each with its own test keys (decisions D24). Latest run: **35 tests, 35 passed**, about 10 minutes including image builds (run 5 below: the 26 Phase 5 tests plus 9 regression tests for the security review's fixes). The first run had 3 failures: two were real findings, now built into the tests (test 6: the first call after rotation; test 10: nginx limits), and one was a bug in the harness (test 7's URL). See "Run history" below.

| Component | Version |
|---|---|
| RSK Open.IdentityServer | PR #195 head `ebb042a90b70e81f0636cbffd5c0a6f905f080b8`, packed as `4.0.0-pqc.1` |
| .NET | runtime 10.0.16; container SDK 10.0.405 (`sdk:10.0-resolute`) |
| Microsoft.IdentityModel | 8.25.0 in the Host, TestSite and TestApi; 8.19.2 in the legacy API (test 7) |
| Main platform | `aspnet:10.0-resolute`: Ubuntu 26.04.1, OpenSSL 3.5.5 |
| Platform without ML-DSA | `aspnet:10.0`: Ubuntu 24.04.5, OpenSSL 3.0.13 |
| nginx | 1.30.9 (`nginx:stable-alpine`, `sha256:83cc137b…`) |
| Docker | 29.4.2 |

Routes: RS256 (RSA-2048), **RS384 (RSA-3072, added by the brief's addendum, decisions D29)**, ML-DSA-65 and ML-DSA-87.

### Results by test

| # | Brief test | Result | Evidence |
|---|---|---|---|
| 1 | Sign-in and API call for each algorithm | **Pass** (4 routes) | Through the real TestSite: sign-in, both tokens reported with the route's algorithm, API validated it, sign-out, and the IdP then asks for a login |
| 2 | Changed payload and changed signature rejected | **Pass** (4 routes) | Original token 200; changed `sub` 401 and changed signature 401, both "The signature is invalid" |
| 3 | Wrong issuer, wrong audience, expired rejected | **Pass** (4 routes) | Tokens minted with the IdP's own test key and wrong in one way only; control token 200, each faulty one 401 with the matching error |
| 4 | RS256 token rejected by ML-DSA APIs and the reverse | **Pass** | 4×4 matrix of correctly signed tokens with the right issuer and audience: only the API's own algorithm gets 200, the other 12 get 401. Also real IdP tokens: RS256 at both ML-DSA APIs and ML-DSA-65 at the RS256 API are rejected |
| 5 | Refresh tokens return the correct algorithm | **Pass** (4 routes) | Refreshed access and ID tokens carry the route's `alg`. ML-DSA ID tokens from refresh have no `at_hash`; RSA ones do. RSK reuses the refresh token (no rotation by default) |
| 6 | Key rotation | **Pass** (ML-DSA-65 and RSA-3072), with two operational findings | See below |
| 7 | Default IdentityModel 8.19.2 client with AKP keys in the JWKS | **Pass** | JwtBearer 10.0.16 resolved to IdentityModel `8.19.2+25d90ed3`. JWKS with 2 RSA and 2 AKP keys: RS256 token 200. An ML-DSA token gets 401 "signature key was not found", as expected; there is no crash and no effect on RS256 |
| 8 | Platform without ML-DSA | **Pass** | On OpenSSL 3.0.13 with `Pqc:EnableMlDsa=false`: JWKS has RSA keys only, RS256 sign-in, API call and sign-out pass, and the home page shows ML-DSA "Not supported". With ML-DSA enabled, the Host, TestSite and TestApi each stop within about 4 s with the clear message below |
| 9 | Back-channel logout with the RS256 default key | **Pass** | User signed in through the ML-DSA-65 client, then signed out at the IdP directly. The TestSite received a logout token signed **RS256** with the default key's `kid`, validated it as RS256-only, and ended 1 session; the next request was sent to the IdP login |
| 10 | Realistic claim sets through a reverse proxy; record header limits | **Pass** for the intended setup (16 KB nginx header buffers, server-side sessions). **nginx defaults reject ML-DSA-87 with these claims** | See below |

**Test 8: the startup message** (exit code 139; the same text from all three apps):

> Host is configured to use ML-DSA, but this platform does not support it (MLDsa.IsSupported is false; OS: Ubuntu 24.04.5 LTS; OpenSSL: 3.0.13). ML-DSA needs Linux with OpenSSL 3.5 or later (for example the mcr.microsoft.com/dotnet/*:10.0-resolute images), or Windows 11 24H2 / Windows Server 2025 or later with the November 2025 updates. Remove the ML-DSA configuration to run RS256 only.

### Test 6: key rotation, step by step

| Step | Result |
|---|---|
| T1 issued with `mldsa65-poc-1`; API accepts | 200 |
| `KeyTool rotate`, IdP restarted: JWKS publishes `mldsa65-poc-2` (signing) and `mldsa65-poc-1` (validation only) | as expected |
| T2 issued with `mldsa65-poc-2`, **first call** | **401** "The signature key was not found" |
| T2 again, after the API's JWKS refresh (RefreshInterval 1 s on this stack) | 200 |
| T1, old key still published | 200 |
| `KeyTool withdraw`, IdP restarted: `mldsa65-poc-1` gone from the JWKS | as expected |
| T1 while the API still holds its cached JWKS | **200**, still accepted |
| API cache refreshed (API restarted): T1 / T2 | **401** / 200 |

**RSA-3072 (RS384), added after the Phase 5 review.** The same steps with certificate keys (key id = thumbprint + `RS384`; KeyTool `rotate RS384`, decisions D25) gave **identical results**: T1 200; after rotation the JWKS published the new and the old RS384 certificates; T2's first call 401 "The signature key was not found", then 200 after the refresh; T1 200; after withdrawal T1 was still accepted (200) until the API's cache refreshed, then 401, with T2 200. So both findings below apply equally to RSA and ML-DSA.

Two operational findings, both standard JwtBearer behaviour and not specific to ML-DSA (decisions D25):

1. ASP.NET Core rejects the first request that carries an unknown `kid`, and then refreshes the JWKS at most once per `RefreshInterval` (5 minutes by default). **A new signing key must be published before it is used**, or APIs reject new tokens for up to 5 minutes.
2. A withdrawn key keeps validating until each API's cached JWKS refreshes (`AutomaticRefreshInterval`, 12 hours by default). **Withdrawal is not immediate.** Withdrawing a compromised key quickly needs a shorter interval or an API restart.

### Test 10: sizes and limits with a realistic claim set

User `carol`: 8 roles and 25 group ids (decisions D26). Byte counts are for the whole header line.

| | RS256 (RSA-2048) | RS384 (RSA-3072) | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Access token | 2,556 chars | 2,730 | 6,549 | 8,307 |
| `Authorization` header | 2,578 B | 2,752 B | 6,571 B | **8,329 B** |
| … direct to Kestrel | 200 | 200 | 200 | 200 |
| … through nginx, defaults | 200 | 200 | 200 | **400** |
| … through nginx, 16 KB buffers | 200 | 200 | 200 | 200 |
| `Cookie` header with tokens in the cookie | 6,528 B | 7,040 B | 16,982 B | 21,654 B |
| … through nginx, defaults | 200 | 200 | **400** | **400** |
| … through nginx, 16 KB buffers | 200 | 200 | **400** | **400** |
| … direct to Kestrel | 200 | 200 | 200 | 200 |
| `Cookie` header with server-side sessions | 1,285 B: 200 everywhere | | | |

| Limit (measured by bisection on one header line) | Largest accepted |
|---|---|
| nginx default (`large_client_header_buffers 4 8k`) | 8,182 B of header value (8 KB line) |
| nginx with `large_client_header_buffers 4 16k` | 16,374 B |
| Kestrel default (`MaxRequestHeadersTotalSize` 32 KB) | 32,736 B |
| `id_token_hint` in a GET query string (ML-DSA-87): request line 6,616 B | Kestrel accepted (303); its line limit is 8 KB |

Not tested: **IIS** and **http.sys**. There is no IIS on this machine, and the brief's Windows hosting question is open. Their documented defaults are tighter for some of these cases than nginx's. IIS request filtering limits query strings to 2,048 bytes, which an ML-DSA `id_token_hint` in a URL exceeds; the TestSite avoids that by using form posts (decisions D18). http.sys limits a single header field to 16 KB (`MaxFieldLength`) and a request's headers to 16 KB (`MaxRequestBytes`). Those figures are documented, not measured. Measure them before any IIS deployment.

### Run history

| Run | Result | What changed |
|---|---|---|
| 1 | 18 passed, 3 failed | Test 6: the first call with the new `kid` was rejected (a finding, now asserted as a step). Test 7: harness bug, a double slash in the legacy API's URL. Test 10: ML-DSA-87 exceeded nginx's default buffers (a finding). Test 10 now also asserts against a 16 KB nginx and records the defaults |
| 2 | **25 passed** | Also added the RSA-3072 / RS384 route (brief addendum) |
| 3 | 25 passed, 1 failed | Test 6 now also rotates the RSA-3072 key (KeyTool `rotate RS384`, decisions D25); both rotation cases passed. **Test 9 failed once**: "no back-channel logout reached the TestSite". It passed in runs 1, 2 and 4, in the clean-clone run, and 5 times on its own, so the failure is intermittent and its cause is **not known**: the stack was removed before its logs could be read. The Docker VM clock was measured about 0.2 s *ahead* of Windows, which would not cause this failure. The test was hardened without loosening any check: it now compares only container timestamps (the new logout record against the one before sign-out), and a failure message now says whether the IdP's sign-out iframe was seen and what it returned |
| 4 | **26 passed** | Same code as run 3, plus the test 9 hardening |
| 5 | **35 of 35 passed** (2026-12-21) | The security fixes R1, R2 and R3 (decisions D30 to D32) and their 9 regression tests in `SecurityReviewTests`. About 10 minutes including image builds |
| 6 | **35 of 35 passed** (2026-12-22) | Public hosting and the Entra step (decisions D34, D35), commit `b1ec328`, on branch `entra-eam`. Run in two halves at once: 29 and 6 tests. Also 28 of 28 in `tests/PqcIdp.HostTests` and 24 of 24 in `tests/PqcIdp.Rfc9964Tests` |
| 7 | **35 of 35 passed** (2026-12-22) | The configurable MFA method and the evaluation banner (decisions D36), in two halves at once. Also 43 of 43 in `tests/PqcIdp.HostTests` |

### Clean clone (acceptance)

A fresh clone of commit `64649ef` was built and tested by following only the README, in a new folder on the development host, on 2026-12-18. The steps were `git clone`, then `git submodule update --init` with long paths on, then `./eng/build-rsk.ps1`, `KeyTool init` and `dotnet test tests/PqcIdp.IntegrationTests`.

- The RSK submodule checked out the pinned commit `ebb042a9` from upstream.
- RSK rebuilt with the same test counts as Phase 1: 33, 1,738 (+1 skipped) and 412 (+1 skipped), all passing.
- The `4.0.0-pqc.1` packages were the same sizes as before (510,121 and 90,222 bytes).
- The integration suite passed **25 of 25** in 8 min 26 s.

**Phase 5 acceptance: met.** A clean clone builds and tests by following the README, and this report is complete. As the brief requires, work stops here for review with James before Phase 6.

## ML-DSA: what has been tested, and against what (2026-12-21)

**ML-DSA-65 and ML-DSA-87 token signing has been tested end to end, and against the standard's own test vectors, and it works.** ML-KEM has not been tested: nothing in the POC uses it (see "Not tested" below).

### Against the standard

The cryptography is done by .NET 10.0.16 (`System.Security.Cryptography.MLDsa`) and Microsoft.IdentityModel 8.25.0. Both were checked against published values, on Windows 11 and on the Linux image the POC runs on (Ubuntu 26.04.1, OpenSSL 3.5.5). The check list (K1 to K8) is in [SECURITY-REVIEW.md](../SECURITY-REVIEW.md), section 3.2.

| Reference | What it defines | What was checked | Result |
|---|---|---|---|
| RFC 9964, Appendix A.1, Figures 3, 4 and 5 | Known-answer examples for ML-DSA-44, ML-DSA-65 and ML-DSA-87: an all-zero 32-byte seed, the public key and key id it yields, and a signed JWS | 8 tests for each parameter set, 24 in all (`tests/PqcIdp.Rfc9964Tests`) | 24 of 24 on Windows; 24 of 24 on Linux |
| RFC 9964 §4 | The private key is the 32-byte seed | The public keys .NET derives from the RFC's seed equal the RFC's (1,312, 1,952 and 2,592 bytes); a 31-byte seed is refused | Met |
| RFC 9964 §5, with FIPS 204 Algorithm 2 | Pure ML-DSA signatures with an empty context string | The RFC's signatures verify as pure ML-DSA with an empty context, and fail with any other context or as HashML-DSA. Tokens signed through the same call RSK uses verify the same way | Met |
| RFC 9964 §6, with RFC 7638 | Key thumbprint over `alg`, `kty`, `pub` | Computed thumbprints equal the RFC's key ids: `T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o`, `Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM`, `tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU` | Met |
| RFC 9964 §7.3 and §7.4 | Key validation; mismatched parameters | Rejected: a public key one byte short, a key whose `alg` disagrees with its `pub`, a key with no `alg`, a token whose header names another parameter set | Met |
| RFC 9964 §3 | The published key format | The running IdP's key set: `kty: AKP`, `alg`, `pub` of 1,952 and 2,592 bytes, no private member | Met |
| RFC 9881 (cited by RFC 9964 §7) | Prefers randomized ("hedged") signing | Two signatures over the same input differ on both platforms | Randomized |
| OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, draft 00 | Hash claims for ML-DSA: SHAKE256, 64 bytes | The construction PR #195 uses, computed independently, gives the draft's example value `sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I` | Matches |

These checks are in the repository as `tests/PqcIdp.Rfc9964Tests`, with the RFC's three examples under its `Vectors` folder (decisions D33). They take a few seconds and need no Docker on Windows:

```powershell
dotnet test tests/PqcIdp.Rfc9964Tests
```

```powershell
./eng/test-rfc9964.ps1
```

The second command runs them in `sdk:10.0-resolute`, where ML-DSA comes from OpenSSL 3.5.5, as it does in the POC's containers. Run on 21 December 2026: 24 of 24 on Windows 11 and 24 of 24 in the Linux image. Changing one character of a published signature made the two signature tests fail, so the tests do detect a wrong answer. The checks were first run that day from a scratch program during the security review, as 23 individual checks per parameter set (69 of 69 on each platform); the test project covers the same checks.

### End to end

"End to end" means the whole path with real components in containers: a browser-style sign-in at the TestSite (authorization code flow with PKCE), the IdP signing the ID token and the access token with ML-DSA, the TestSite validating the ID token, the TestApi validating the access token, refresh, and sign-out with the ID token as hint.

Integration suite on the code with the security fixes (run 5 in the run history above): **35 of 35 passed**, about 10 minutes including image builds.

| What | Test | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Sign in, call the API, sign out | 1 | Pass | Pass |
| Changed payload or signature rejected | 2 | Pass | Pass |
| Wrong issuer, wrong audience, expired rejected | 3 | Pass | Pass |
| A token signed with another published algorithm rejected | 4 | Pass | Pass |
| Refresh keeps the algorithm | 5 | Pass | Pass |
| Key rotation and withdrawal | 6 | Pass | Not run (ML-DSA-65 and RSA-3072 only) |
| Back-channel logout for an ML-DSA client | 9 | Pass | Not run |
| Realistic claim set, direct and through nginx | 10 | Pass | Pass with 16 KB header buffers; nginx defaults reject it |

Also: RSK's own tests for PR #195 ran in our build of RSK, 80 ML-DSA tests passed and none skipped (Phase 1 above).

### Not tested

- **ML-KEM (FIPS 203).** ML-KEM agrees encryption keys, for example in a TLS handshake. The brief covers signing. Every connection in the POC is plain HTTP on `localhost`, so there is no key exchange of any kind to test. Both platforms can do ML-KEM (`MLKem.IsSupported` is true and an ML-KEM-768 round trip works on Windows 11 and in the `-resolute` image), which is a fact about the platform, not a test of this system. Post-quantum TLS would be new work, and fits Phase 7, when TLS arrives.
- ML-DSA-44: checked against the RFC's vectors, but the POC has no ML-DSA-44 route.
- ML-DSA certificates, client assertions and request objects signed with ML-DSA, and the hybrid and implicit flows.
- The gaps already listed under Phase 5: IIS, http.sys, Windows Server hosting, other browsers.

### References

- RFC 9964, ML-DSA for JOSE and COSE (test vectors in Appendix A.1): https://www.rfc-editor.org/rfc/rfc9964.html
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard: https://doi.org/10.6028/NIST.FIPS.204
- RFC 9881, ML-DSA in X.509 certificates (guidance on randomized signing): https://www.rfc-editor.org/rfc/rfc9881.html
- RFC 7638, JWK Thumbprint: https://www.rfc-editor.org/rfc/rfc7638.html
- OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, draft 00: https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
- RSK pull request #195: https://github.com/RockSolidKnowledge/Open.IdentityServer/pull/195

### Security review and fixes

[SECURITY-REVIEW.md](../SECURITY-REVIEW.md) records an audit of this repository and PR #195 against RFC 9964. It found three defects in our own code (none in RSK), each confirmed on the running stack and each now fixed with a regression test:

| # | Defect | Fix | Regression test |
|---|---|---|---|
| R1 | The TestSite container could read the IdP's signing keys | Two secrets stores; the TestSite's holds client secrets only (decisions D30) | `R1_the_TestSite_cannot_read_the_IdP_signing_keys` |
| R2 | The IdP took its issuer from the request's `Host` header | Fixed issuer; all three apps answer only to `localhost` (decisions D31) | `R2_the_issuer_is_fixed_and_unknown_host_names_are_refused` |
| R3 | Open redirect in the TestSite's sign-in link | `LocalUrl.IsLocal` follows `Url.IsLocalUrl` (decisions D32) | `R3_*` (7 cases) |

The review also sets out a limit on what these results mean: ML-DSA protects only the parts that refuse RSA. Logout tokens, the IdP's validation of its own tokens and the way keys are fetched still rest on classical cryptography (review, R4).

## Summary and recommendation (end of Phase 5)

**What the POC shows.** Unmodified RSK Open.IdentityServer from PR #195 signs OpenID Connect and OAuth tokens with ML-DSA-65 and ML-DSA-87 next to RSA. Standard ASP.NET Core relying parties and APIs, with only a package update (Microsoft.IdentityModel 8.25.0), consume them through the normal `AddOpenIdConnect` and `AddJwtBearer` handlers on Linux (OpenSSL 3.5) and on Windows 11. Every test in the brief passes. ML-DSA stays opt-in per client and per API, RS256 stays the default, and clients still on the default IdentityModel 8.19.2 keep working with RS256 while AKP keys are published.

**What it costs.**
- **Size.** It dominates. Signatures are 12.9× (ML-DSA-65) and 18× (ML-DSA-87) larger than RS256. Access tokens grow by about 4 KB (65) and 5.8 KB (87). RSA-3072 adds only about 0.2 KB.
- **Cookies.** Without server-side sessions they reach 15–22 KB, which no ordinary proxy accepts in one header.
- **Proxies.** An ML-DSA-87 bearer token with a modest enterprise claim set (8.3 KB) exceeds nginx's default 8 KB header line.
- **Speed.** Validation is 5–7× slower than RSA, at about 0.15–0.25 ms, which is negligible next to everything else in a request. RSA-3072 validates in about the same time as RSA-2048.

**Recommendation: take it into MyID, as an opt-in capability, with these conditions.**

1. **Wait for, or track, the merged RSK 4.0 release.** PR #195 is open and unreviewed. Build against it, pinned, as here, and move to the release when it ships (expected January). Nothing in this POC needed a change to RSK.
2. **Default to ML-DSA-65; offer ML-DSA-87 for CNSA 2.0 customers** with a sizing warning. ML-DSA-87 is the one that breaks default proxy limits.
3. **Relying parties need guidance, not code:**
   - Microsoft.IdentityModel 8.23 or later, 8.25.0 tested;
   - an ML-DSA-capable platform;
   - code flow, so no `at_hash` validation problem;
   - `ValidAlgorithms` pinned per API;
   - server-side sessions, or `SaveTokens` off;
   - `id_token_hint` sent by form post, plus the sign-out ordering fix from decisions D18.
4. **Infrastructure guidance.** Raise proxy header limits to 16 KB (nginx `large_client_header_buffers 4 16k`), and measure IIS and http.sys before supporting them.
5. **Key management needs work before production:**
   - a "publish next key, then switch" rotation;
   - an emergency withdrawal plan that allows for JWKS caches of up to 12 hours;
   - an `ISigningCredentialStore` for HSM-backed ML-DSA keys. `AddSigningCredential` refuses HSM keys for ML-DSA, and the HSM must support FIPS 204.
6. **Keep RS256 as the default and keep logout tokens RS256.** RSK signs back-channel logout tokens with the default key. Clients that accept only ML-DSA must still accept RS256 logout tokens.

**Known gaps:**
- IIS and http.sys limits were not measured.
- Windows Server 2025 hosting was not tested; only Windows 11 for development.
- Browsers other than Chromium, screen readers and automated accessibility scans were not tested.
- The implicit and hybrid flows with the draft SHAKE256 hash claims were out of scope.
- Production rotation tooling, HSM keys and Entra's handling of AKP keys belong to later phases.
