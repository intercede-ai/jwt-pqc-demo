# Decisions

Small choices made during the build, and why. The brief's own decisions (section 2) are not repeated here.

## D1. Repository location and layout (Phase 0, 2026-12-18)

The repository is the local `JWT PQC Demo` folder, with the `PqcIdp` layout from the brief at its root. It has no remote yet. Question 1 in the brief, where the private repository lives, is still open.

## D2. Hosting platform: Linux containers on the `-resolute` images (Phase 0, 2026-12-18)

James's direction is Linux containers, run locally first, with Azure possible later. The `mcr.microsoft.com/dotnet/*:10.0-resolute` images (Ubuntu 26.04, OpenSSL 3.5.5) support ML-DSA. The default `10.0` images (Ubuntu 24.04, OpenSSL 3.0.13) do not. See results.md, Phase 0.

The default image is kept on purpose as the "platform without ML-DSA" for Phase 5 test 8.

The development host (Windows 11, build 26200) also reports `MLDsa.IsSupported = true`, so the projects can run outside containers during development too.

## D3. SDK (Phase 0, 2026-12-18)

Container builds use `sdk:10.0-resolute`, which is .NET 10. The development host has no GA .NET 10 SDK, only SDK 11.0.101 and a 10.0 preview. SDK 11 builds `net10.0` and runs it on the installed 10.0.16 runtime, so for now there is no `global.json` pin. The containers are the reproducible build.

## D4. RSK source: PR #195 is still open (Phase 0, 2026-12-18)

Checked through the public GitHub API on 2026-12-18:

- State: open, not merged, not a draft. Last updated 2026-12-17.
- Head: `oleks9o6/Open.IdentityServer@feat/192-ml-dsa`, commit `ebb042a90b70e81f0636cbffd5c0a6f905f080b8`. This is unchanged from the brief.
- Base: `release/4.0` at `018d989256ef96aeefac47844b45b67bef2b3eed`.

Phase 1 pins to the PR head commit, as the brief says to do when the PR has not merged.

## D5. Extra project: `PqcIdp.PlatformCheck` (Phase 0, 2026-12-18)

The brief's tree has no Phase 0 program, so this console project was added. Its check will become a shared startup check that every executable runs, as section 4 requires.

## D6. GitHub access is anonymous and read-only (Phase 0, 2026-12-18)

The `gh` CLI login on the development host is broken. Phase 1 needs only public reads, which work without it. Nothing is posted to any external project (brief, section 8).

## D7. RSK pinned as a git submodule (Phase 1, 2026-12-18)

`external/Open.IdentityServer` is a submodule of the upstream `RockSolidKnowledge/Open.IdentityServer` repository, pinned to the PR #195 head, `ebb042a90b70e81f0636cbffd5c0a6f905f080b8`. That commit is reachable upstream through `refs/pull/195/head`, so the pin doesn't depend on the contributor's fork surviving. The source is unmodified.

## D8. RSK builds in the `sdk:10.0-resolute` container, Storage and core only (Phase 1, 2026-12-18)

`eng/build-rsk.ps1` runs `eng/build-rsk.sh` in `mcr.microsoft.com/dotnet/sdk:10.0-resolute`, for three reasons:

- RSK's `global.json` requires a .NET 10 SDK (`10.0.0`, `latestMinor`, no prerelease), which the host does not have (D3).
- OpenSSL 3.5 there means the ML-DSA tests run rather than skip.
- It is the Host's target platform.

The script works on a copy of the source, so the submodule never gets build output. It uses RSK's own Bullseye `quick` target to build and pack, then the same `dotnet test -c Release --no-build` command as RSK's `test` target, with a `.trx` logger added so skipped tests can be counted.

Only the `Storage` and `Open.IdentityServer` components are built, in RSK's own order. The Host uses in-memory stores, so the EntityFramework and AspNetIdentity packages are not needed. The PR does not touch them either.

The package version is set with `MinVerVersionOverride` (default `4.0.0-pqc.1`), because the copy has no git history for MinVer to read. SourceLink is turned off for the same reason.

## D9. Review of RSK's build before running it (Phase 1, 2026-12-18)

The brief asks for this because PR #195 is an unapproved external contribution. Findings:

- The PR changes no build script, CI workflow, `global.json`, `nuget.config` or MSBuild props or targets file. Its only project file change copies the new public-only test certificate (`identityserver_testing_mldsa65.cer`) to the test output.
- RSK's `build.sh`/`build.ps1` and the per-component Bullseye program (`src/build/Program.Partial.cs`) only run `dotnet build`, `dotnet test` and `dotnet pack`, and copy packages to `./nuget`. Code signing (`SignClient`) runs only on the `sign` target, and only with a `SignClientSecret` environment variable. Neither is used here.
- RSK's `nuget.config` restores from nuget.org and its local `./nuget` folder, with `Open.IdentityServer*` mapped to the local folder only.
- The production code change is about 150 lines in seven files: the algorithm list, key and algorithm validation at registration, JWKS publishing for the three ML-DSA key forms, SHAKE256 hash claims, and leaving hash claims out of ML-DSA ID tokens at the token endpoint. It was read in full. One fragile spot was noted and not changed: the AKP JWKS branch calls `akpKey.X5c.ToArray()` when `X5c` is null. This is safe only because IdentityModel's `JsonWebKey.X5c` is never null.

## D10. Package sources and versions (Phase 1, 2026-12-18)

- `nuget.config` restores from nuget.org plus `packages/local`. `Open.IdentityServer` and `Open.IdentityServer.*` are mapped to the local folder only. Open.IdentityServer 3.1.6 is public on nuget.org, so without the mapping a public package could be restored instead of ours.
- `Directory.Packages.props` turns on central package management with transitive pinning. Every Microsoft.IdentityModel package resolves to 8.25.0, which was still the latest on nuget.org on 2026-12-18, even though RSK itself builds against 8.23.0.
- Built packages are not committed (`packages/local/*.nupkg` is in `.gitignore`). A clean clone rebuilds them with `eng/build-rsk.ps1`.
- When the RSK pin changes, bump `RskVersion`. NuGet caches a package version forever, so rebuilding the same version would serve the stale copy.

## D11. Patched `Microsoft.Bcl.Cryptography` pinned (Phase 1, 2026-12-18)

Every restore of RSK and of our consumer project warned NU1903. Microsoft.IdentityModel.Tokens 8.25.0 depends on `Microsoft.Bcl.Cryptography` 10.0.2, which is affected by CVE-2026-128145 (GHSA-jhxf-6qff-p2jg, a .NET denial of service, high severity). The first patched 10.x version is 10.0.16. `Directory.Packages.props` pins 10.0.16, and transitive pinning applies it. After the pin, `dotnet list package --vulnerable --include-transitive` reports nothing.

The same advisory covers the .NET runtime up to 10.0.15. The containers and the host run 10.0.16, which is patched. RSK's own build still shows the warning. That is upstream's concern, and it is not raised with RSK (brief, section 8).

## D12. Local networking: one shared network namespace, plain HTTP on localhost (Phase 2, 2026-12-18)

In `compose.yaml`, the Host, TestSite and TestApi all join the network namespace of a small `net` container, which publishes ports 5001, 5002 and 5003 on 127.0.0.1 only. So `http://localhost:5001` is the same IdP to the browser and to the other apps, and one issuer URL serves the front channel and the back channel. Without this, the usual container setup gives the browser and the apps different hostnames for the IdP. That causes issuer mismatches and needs DNS or certificate workarounds.

Locally everything is plain HTTP:

- Browsers treat `localhost` as a secure context, so cookies marked `Secure` still work. The Host and TestSite force `Secure` on every cookie (`CookiePolicyOptions.Secure = Always`), so the `SameSite=None` cookies that RSK and the OIDC handler set are accepted over HTTP. All three apps are on `localhost`, so they are also the same site.
- `RequireHttpsMetadata` is false only in `appsettings.Development.json`. Every other environment requires HTTPS.
- In Azure, TLS would end at the ingress (for example Container Apps). The apps will need forwarded-headers handling then. It is not added yet, because nothing uses it.

The ports are bound to 127.0.0.1, which keeps the solution off the network as the brief requires until Phase 7.

## D13. Test keys and secrets: one user-secrets store, written by the KeyTool (Phase 2, 2026-12-18)

All projects share the user-secrets id `pqcidp-dev` (`src/Directory.Build.props`).

`dotnet run --project src/PqcIdp.KeyTool -- init` creates:

- a self-signed RSA-2048 certificate for RS256 signing, valid for 1 year, stored as a password-less base64 PKCS#12;
- a random 32-byte client secret per TestSite client.

It prints names, thumbprints and expiry dates only, never values, and keeps existing values unless `--force` is given. `list` shows the names stored.

The Host loads the certificate with `EphemeralKeySet`, so on Windows the private key is not written to the machine's key store. The containers mount the store read-only. Nothing is baked into an image, and nothing is written into the repository.

Sharing one store across the IdP and its clients is a convenience of a single-machine POC, not a design for production. **Superseded by D30 on 2026-12-21:** the TestSite now has its own store.

## D14. IdP pages adapted from RSK's interactive quickstart (Phase 2, 2026-12-18)

`src/PqcIdp.Host/Quickstart`, `Views` and `wwwroot` come from RSK's `samples/Quickstarts/2_InteractiveAspNetCore` at the pinned commit, with their Apache 2.0 headers. The changes are listed in `src/PqcIdp.Host/Quickstart/README.md`: device flow removed, automatic redirect after sign-out, a plain sign-out link instead of a jQuery dropdown, and analyzer fixes. The Host project turns nullable reference types off because the sample predates them.

The consent page is included, but `Host:RequireConsent` defaults to false, so the automated tests in Phase 5 don't have to click through consent. Set it to true to show the page.

## D15. Client and API validation settings (Phase 2, 2026-12-18)

- The TestSite registers one OpenID Connect scheme per route (`oidc-rs256` and so on) with its own callback, signed-out callback and remote sign-out paths. Each uses code flow with PKCE and a client secret. `TokenValidationParameters.ValidAlgorithms` holds the route's one algorithm, so ID tokens are pinned too, not only access tokens.
- The TestApi registers one JWT bearer scheme per API. Each checks issuer, audience (`api-{route}`), a single valid algorithm and `typ` `at+jwt`, and an authorization policy requires the API's scope.
- `MapInboundClaims` is false in both, so claim names stay as issued.
- Phase 2 keeps `SaveTokens = true`, so tokens live in the authentication cookie. Phase 4 moves sessions to a server-side `ITicketStore` and keeps cookie storage as a switch, to show the cookie size problem.
- Sign-out is a POST with an antiforgery token, which the endpoint checks itself, because minimal APIs do not.
- Pages and the API report decoded headers, claims and sizes, never complete tokens. A scan of the Phase 2 container logs found no JWTs (decisions D16, results.md).

## D16. Data protection keys are in memory in the containers (Phase 2, 2026-12-18)

Each container keeps its ASP.NET Core data protection keys in memory, so recreating a container makes existing cookies and antiforgery tokens unreadable. The Phase 2 logs show this once per app (`AntiforgeryValidationException: ... key ... was not found in the key ring`) after the containers were recreated. ASP.NET Core issues fresh ones and the flow carries on. This is acceptable for a POC. Persist the keys to a volume if it becomes a nuisance, and to shared storage when deploying.

## D17. ML-DSA keys: 32-byte seeds from the KeyTool, registered after RSA (Phase 3, 2026-12-18)

`KeyTool init` now also creates an ML-DSA-65 and an ML-DSA-87 key with `MLDsa.GenerateKey` and stores only the 32-byte private seed (`ExportMLDsaPrivateSeed`), under `SigningKeys:ML-DSA-65:Seed` and `SigningKeys:ML-DSA-87:Seed`, with key ids `mldsa65-poc-1` and `mldsa87-poc-1`. It zeroes its copy of the seed after encoding, and prints only the parameter set, the seed and public key sizes, and the key id. The seed APIs are not experimental in .NET 10, so no SYSLIB5006 suppression is needed. The KeyTool refuses to run where `MLDsa.IsSupported` is false.

The Host restores each key with `MLDsa.ImportMLDsaPrivateSeed`, wraps it in `MlDsaSecurityKey { KeyId = … }` and calls `AddSigningCredential(key, "ML-DSA-65")` (and the same for 87) after the RSA certificate, as in the brief. RS256 therefore stays the default. The Host logs the registered keys at startup.

## D18. Form-post redirects, and the sign-out bug they exposed (Phase 3, 2026-12-18)

The TestSite's OIDC schemes use `AuthenticationMethod = FormPost`. The end-session request carries the ID token as `id_token_hint`. An ML-DSA ID token is about 4,900 (65) or 6,700 (87) characters, too long for IIS's default 2,048-byte query string and close to Kestrel's 8 KB request line. RSK accepts POST at the authorize and end-session endpoints, as `ml_dsa.rst` recommends.

The authorize leg is not affected in practice. ASP.NET Core 9 and later uses pushed authorization requests automatically when discovery advertises them, and RSK does. So the TestSite pushes its authorize parameters to `/connect/par` on the back channel, and the browser only carries a short `request_uri`.

**Bug found and fixed.** With `FormPost`, sign-out silently stopped reaching the IdP. The TestSite signed out locally and showed "Signed out", but the IdP session stayed alive, so the next sign-in skipped the login form. The logs had no `EndSessionEndpoint` call. The cause is how the `/signout` endpoint signed out: `SignOut(new AuthenticationProperties { RedirectUri = "/SignedOut" }, cookie, oidc)`.

- Given a `RedirectUri`, the cookie handler sets a 302 to it.
- With GET redirects (Phase 2), the OIDC handler then replaced that `Location` with the end-session URL, which hid the problem.
- With `FormPost`, the OIDC handler only writes an auto-submitting form into the body. The 302 stayed, so the browser followed it to `/SignedOut` and never posted the form.

The fix: sign out of the cookie scheme with no properties, then sign out of the OIDC scheme alone with the `RedirectUri`. The OIDC handler still reads the ID token for `id_token_hint` from the request's cookie. After the fix, every sign-out POSTs to `/connect/endsession`, and the next sign-in shows the login form. This is worth knowing for MyID's own relying parties: any app that moves to `FormPost` for large ML-DSA tokens can break single sign-out without any visible error.

## D19. Routes come from configuration, with an ML-DSA switch (Phase 3, 2026-12-18)

`PocRoutes` is now built from configuration and registered in DI, so the Host, TestSite and TestApi build their clients, APIs and schemes from the same list. `Pqc:EnableMlDsa=false` (default true) drops the two ML-DSA routes and the ML-DSA key registration, leaving RS256 only. That is the configuration for a platform without ML-DSA (Phase 5, test 8). The startup platform check uses the same switch, so an app with ML-DSA enabled on such a platform stops with the clear message from `PlatformStatus`. The TestSite's home page shows whether the ML-DSA routes are enabled.

## D20. Server-side sessions with a switch back to tokens in the cookie (Phase 4, 2026-12-18)

The TestSite keeps its authentication tickets, tokens included, in an `ITicketStore` (`Sessions/MemoryTicketStore.cs`, backed by `IMemoryCache`). The cookie carries only a session key, about 320 bytes for every algorithm. `TestSite:ServerSideSessions=false` (in compose, `PQCIDP_SERVER_SIDE_SESSIONS=false docker compose up -d site`) puts the tickets back in the cookie, to demonstrate the size problem.

- The store is in memory, so restarting the TestSite signs everyone out of it. That is fine for a single-instance POC. A real deployment would use a distributed cache.
- **Knock-on effect on sign-out.** With a session store, the cookie sign-out from D18 also deletes the stored ticket, so the OIDC handler could no longer read the ID token for `id_token_hint`. Without the hint, RSK shows a logout prompt instead of returning to the site. `/signout` now reads the ID token before signing out, and an `OnRedirectToIdentityProviderForSignOut` handler passes it to the OIDC handler. Verified: sign-out returns straight to the TestSite and ends the IdP session, with the store on and off.

## D21. How the Compare page measures (Phase 4, 2026-12-18)

The user can only be signed in through one route at a time, so the Compare page measures the current route and keeps the result for the browser. Results are held in memory for 8 hours, keyed by a random id in an `HttpOnly` cookie (`pqcidp.compare`). Each column has a "Sign in with … to measure" link (`/signin/{route}?returnUrl=/Compare`). The IdP session makes the second and third sign-ins immediate. `returnUrl` is accepted only as a local path.

For each route it records:

- token and signature lengths;
- the public key size from the raw JWKS entry;
- the cookie the ticket would need without server-side sessions, computed by protecting the actual ticket with the cookie handler's own `TicketDataFormat`. With the store switched off, the real cookie came out within 0.6% of this;
- the API's self-reported validation time and the round trip, each a median of 10 calls after one warm-up call;
- a local benchmark of 200 `JsonWebTokenHandler.ValidateTokenAsync` calls on the access token, with the same checks as the API (issuer, audience, lifetime, one algorithm), using the keys the IdP publishes.

Timings are medians on one machine, for comparison between algorithms only. The page shows ratios against RS256.

## D22. Accessibility approach and what was checked (Phase 4, 2026-12-18)

TestSite pages target WCAG 2.2 AA:

- semantic landmarks, a skip link and one `h1` per page;
- table captions and `scope` on header cells;
- status shown as an icon plus text, never colour alone, with the icon hidden from screen readers;
- a two-tone focus ring: a dark 3 px outline with a yellow halo. On white the outline is 19.6:1, and in the dark header the halo is 8.9:1. The yellow-only ring used before was under 3:1 on white, which fails non-text contrast;
- at least 24 px targets;
- reflow at 320 px, with wide data tables scrolling inside a keyboard-focusable region.

What was checked, in Chromium: computed text contrast on the Home page, where every pair is at least 6.57:1; keyboard tab order and the visible focus ring; and 320 px reflow on Home and Compare, with no page-level horizontal scroll.

Not done: a screen reader pass, an automated axe scan (it would need a third-party script loaded into the page), and the IdP's quickstart pages. Those are RSK sample UI and are out of the brief's Phase 4 scope.

## D23. The IdP exposes `/platform` (Phase 4, 2026-12-18)

The TestSite's home page shows ML-DSA support for all three apps. The TestApi already reported its platform at `/`. The Host gained an anonymous `/platform` endpoint returning the same facts: OS, runtime, OpenSSL version, `MLDsa.IsSupported`, and whether the ML-DSA routes are enabled. It returns no keys and no configuration values.

## D24. How the Phase 5 tests run (Phase 5, 2026-12-18)

`tests/PqcIdp.IntegrationTests` (xUnit v3) is black-box: every test runs against real containers built from this repository's own `compose.yaml` and `eng/Dockerfile`, the same way developers run the apps. The compose file is now parameterised by ports, secrets folder, image tag and base image, and the ML-DSA switch. Each test fixture starts its own stack on its own ports:

| Stack | Ports | Image base | Used by |
|---|---|---|---|
| `pqcidp-test-main` | 6001–6005 (with nginx) | `aspnet:10.0-resolute` | tests 1–5, 7, 9, 10 |
| `pqcidp-test-rotation` | 6101–6103 | `aspnet:10.0-resolute` | test 6 (restarts the IdP and API) |
| `pqcidp-test-noml` | 6201–6203 | `aspnet:10.0` (OpenSSL 3.0), RS256 only | test 8 |

Each stack gets **its own throwaway keys**: the KeyTool (new `--store` option) writes temporary stores (since D30: `idp/secrets.json` and `site/secrets.json` under one temporary folder), which are mounted read-only into that stack and deleted afterwards. The developer stack and the developer's user secrets are never touched. Stacks are removed at the end. Set `PQCIDP_KEEP_STACKS=1` to keep them for inspection.

The tests drive the apps over HTTP with a small browser emulator (`Infrastructure/Browser.cs`). It follows redirects, submits the auto-posting forms that ASP.NET Core and RSK emit, fills RSK's login form, and follows the logged-out page's redirect link and sign-out iframe. It keeps cookies keyed by host, as browsers do for `localhost`. .NET's `CookieContainer` will not send `Secure` cookies over plain HTTP, so it cannot be used. Raw tokens for tests 2–6 come from the same code flow with PKCE and client secret, with the redirect back to the TestSite intercepted to take the code.

Tokens that are correctly signed but wrong in exactly one way are minted with the stack's own test keys using Microsoft.IdentityModel: wrong issuer, wrong audience, expired, or another published algorithm. No hand-made cryptography (brief, section 6).

Measurements go to `artifacts/phase5/measurements.jsonl` (sizes, statuses and error descriptions, never tokens), and a `.trx` file goes to `artifacts/phase5`.

## D25. Key rotation support, and the JWKS refresh interval (Phase 5, 2026-12-18)

- `KeyTool rotate ML-DSA-65` creates a new signing key with key id `…-N+1`. It keeps only the old key's **public** key, as `SigningKeys:ML-DSA-65:Previous:Pub` and `…:KeyId`; the old private seed is replaced. The Host publishes that public key as a validation-only key (`AddValidationKey`). `KeyTool withdraw ML-DSA-65` removes it.
- **RSA rotation (added 2026-12-18, after Phase 5 review).** `KeyTool rotate RS384` (or `RS256`) creates a new self-signed certificate of the same key size and keeps only the old certificate's public part (`X509ContentType.Cert`, no private key) as `SigningKeys:Rsa3072:Previous:Cert` (`SigningKeys:Rsa:Previous:Cert` for RS256). The Host publishes it with RSK's `AddValidationKey(certificate, algorithm)`, which gives it the same key id it had while signing (thumbprint + algorithm), so tokens it signed still find their key. `KeyTool withdraw RS384` removes it. Test 6 runs for both ML-DSA-65 and RSA-3072.
- The JWT bearer handler re-fetches the JWKS for an unknown `kid` at most once per `RefreshInterval`, which is 5 minutes by default in IdentityModel. It refreshes automatically every 12 hours by default, with a 5-minute minimum. So:
  1. **Publish a new key before signing with it.** Otherwise APIs reject tokens signed with the new key for up to 5 minutes. The KeyTool's `rotate` switches signing immediately, which is fine for a test but not a production procedure. A production rotation needs a "publish next key" step first.
  2. **Withdrawing a key takes effect only when each API's cache refreshes** (up to 12 hours by default). Test 6 shows an old-key token still accepted after withdrawal until the API's cache refreshed.
- The TestApi's `RefreshInterval` is configurable (`Idp:JwksRefreshIntervalSeconds`, default 300). The rotation stack sets it to 1 second so the test does not wait 5 minutes. Test 6 refreshes the API's cache by restarting the API.

## D26. Test users and claims for size testing (Phase 5, 2026-12-18)

A third test user, `carol`, carries a claim set sized like an enterprise user: 8 roles and 25 group object ids, as an Entra-backed directory would emit them, plus department and employee id. The group ids are deterministic GUIDs, so sizes repeat between runs. The API resources now list `role`, `groups`, `department` and `employee_id` as user claims, so these go into access tokens. `alice` and `bob` have none of them, so their token sizes are unchanged from Phases 2–4.

## D27. Back-channel logout in the TestSite (Phase 5, 2026-12-18)

The clients now register `BackChannelLogoutUri` (`/backchannel-logout` on the TestSite), with `BackChannelLogoutSessionRequired`.

The TestSite validates the logout token with these checks:
- the IdP's published keys, the issuer, the audience (any of its client ids) and lifetime;
- **RS256 only**, because RSK signs logout tokens with its default key whatever the client's algorithm (PR #195);
- the back-channel logout `events` claim must be present, a `nonce` must be absent, and a `sid` must be present.

It then ends every server-side session with that `sid`. The ticket store now keeps a `sid` index for this. In tokens-in-cookie mode there is nothing server-side to end, which the endpoint records.

`/diagnostics/backchannel-logout` returns the last logout's algorithm, key id, audience, `sid` and outcome, never the token, for test 9.

## D28. The legacy client for test 7 (Phase 5, 2026-12-18)

`tests/PqcIdp.LegacyApi` is a minimal JWT bearer API with only `Microsoft.AspNetCore.Authentication.JwtBearer` 10.0.16 referenced, and central package management and transitive pinning switched off. It therefore gets what an existing customer app gets by default: Microsoft.IdentityModel **8.19.2**. That also brings the vulnerable `Microsoft.Bcl.Cryptography` 10.0.2 (D11), which is left as is on purpose. The test runs it on the host, against the main test stack.

## D29. RSA-3072 as a fourth route, under RS384 (Phase 5, 2026-12-18)

James added an RSA-3072 JWT test to the brief during Phase 5 (brief, addendum). RSK selects a signing key by algorithm name only: `DefaultKeyMaterialService.cs:68` takes the first credential whose algorithm the client or API allows. So a 3072-bit key registered as a second RS256 key would never be used. James chose a fourth route under a different algorithm name:

- `web-rs3072` → `api-rs3072`, signed with a **3072-bit RSA key using RS384** (RSASSA-PKCS1-v1_5 with SHA-384). The hash differs from RS256, which has little effect on size or speed. The signature length is set by the key size: 384 bytes, against 256 for RSA-2048.
- The key comes from an X.509 certificate (`SigningKeys:Rsa3072:Pfx`, created by `KeyTool init`), like the RS256 key, so its JWKS entry carries `x5c`. It is registered after the RS256 certificate, so RS256 stays the default.
- It is a classical route: it stays enabled when `Pqc:EnableMlDsa=false`.
- The Compare page, the Home page buttons, the TestApi schemes and tests 1–5, 8 and 10 all pick it up from the shared route list. Test 4's cross-algorithm matrix is now 4×4.

## D30. Two secrets stores: the TestSite never holds a signing key (security review R1, 2026-12-21)

The security review found that the TestSite container could read the IdP's private signing keys, because D13's single store was mounted into both containers and the TestSite loaded all of it. A relying party must never hold its identity provider's signing keys: whoever compromises the site could mint tokens for any user.

- **IdP store**, user-secrets id `pqcidp-dev` (unchanged, so existing developer keys keep working): the signing keys, and the client secrets the IdP registers. Read by the Host only; mounted into the `idp` container only (`PQCIDP_IDP_SECRETS_DIR`).
- **TestSite store**, user-secrets id `pqcidp-site`: the client secrets and nothing else. Read by the TestSite only; mounted into the `site` container only (`PQCIDP_SITE_SECRETS_DIR`).
- `KeyTool init` rebuilds the TestSite store from the IdP store's client secrets on every run, so nothing else can end up in it. `rotate` and `withdraw` touch the IdP store only. `--store <folder>` now names a folder, which receives `idp/secrets.json` and `site/secrets.json`.
- `UserSecretsId` moved from `src/Directory.Build.props` into the Host and TestSite projects. Set for every project, it made the TestSite and TestApi load the IdP's store automatically when run locally in the Development environment.
- The TestApi has no store and no mount, as before.
- Regression test: `SecurityReviewTests.R1_the_TestSite_cannot_read_the_IdP_signing_keys` checks the two stores and what each running container can see.

After pulling this change, run `KeyTool init` once: it keeps the existing keys and creates the TestSite's store.

## D31. A fixed issuer, and host names restricted to `localhost` (security review R2, 2026-12-21)

The security review found that a request with `Host: evil.example` got back a discovery document naming `http://evil.example` as issuer, key address and endpoints. RSK infers the issuer from the request's host unless `IssuerUri` is set, and recommends leaving it unset; that relies on the deployer restricting host names, and all three apps had `AllowedHosts: "*"`.

- The Host sets `options.IssuerUri` from `Idp:Authority`, the same setting the TestSite and TestApi already use to find and validate the IdP. The POC has one known address, so there is nothing to infer.
- `AllowedHosts` is `localhost` in the Host, TestSite and TestApi. ASP.NET Core answers any other host name with 400. **Browse to `localhost`, not `127.0.0.1`**, which is now refused. A deployment sets `AllowedHosts` to its real name.
- Two layers on purpose: the filter stops forged host names, and the fixed issuer holds even for a host name that passes the filter.
- Not changed: RSK still builds the endpoint addresses in the discovery document from the request's host and port. With the host name restricted, only the port can vary. Behind a proxy, add forwarded-header handling so those addresses are the public ones.
- Regression test: `SecurityReviewTests.R2_the_issuer_is_fixed_and_unknown_host_names_are_refused`.

## D32. The TestSite's return-address check follows `Url.IsLocalUrl` (security review R3, 2026-12-21)

The security review found an open redirect: `/signin/{suffix}?returnUrl=/%09/host` passed the TestSite's own check, and browsers remove the tab, so the user landed on `//host` after a genuine sign-in.

- `LocalUrl.IsLocal` (`src/PqcIdp.TestSite/LocalUrl.cs`) now decides. It accepts a rooted path only, refuses `//` and `/\` at the start, and refuses any control character anywhere. Those are the rules of ASP.NET Core's `Url.IsLocalUrl`, which minimal API endpoints cannot call.
- An address that fails the check is replaced by `/Session`; the sign-in itself still goes ahead.
- Use `LocalUrl.IsLocal` for any future return address. Do not write another ad hoc check.
- Regression tests: `SecurityReviewTests.R3_*` (tab, line feed, carriage return, `//`, backslash, absolute URL, and a local page that must still work).

## D33. RFC 9964's examples as permanent tests, and the one seed in the repository (2026-12-21)

The security review checked the cryptographic libraries against RFC 9964's published examples with a scratch program. James asked for that to become a permanent test, so that a change of .NET, Microsoft.IdentityModel or base image that breaks conformance fails a test, and so that the claim "tested against the RFC's vectors" can be rerun from a clone.

- `tests/PqcIdp.Rfc9964Tests`: 8 tests for each of ML-DSA-44, -65 and -87 (K1 to K8, the numbering of SECURITY-REVIEW.md section 3.2). It references Microsoft.IdentityModel only, at the versions the apps resolve. It needs no Docker, no RSK packages and no network, and skips with the reason where ML-DSA is not supported.
- `eng/test-rfc9964.ps1` runs the same tests in `sdk:10.0-resolute`. Both runs matter: on Windows .NET uses Windows' cryptography, and in the containers it uses OpenSSL.
- **The vectors are committed** under `tests/PqcIdp.Rfc9964Tests/Vectors`, extracted from the RFC's text with only the line wrapping removed. `NOTICE.md` there records the source, the text's SHA-256 and the IETF Trust's licence legend.
- **They include the RFC's all-zero 32-byte test seed.** The brief says never to commit seeds (section 6). James decided this one is acceptable: it is published test data, protects nothing, and is needed to show that the public key is derived correctly. It is the only key material in the repository, and no other may be added. A secrets scanner may flag these files; that is expected.
- **One `SYSLIB5006` suppression**, around a single call to `MLDsa.VerifyPreHash` in test K3. The API is experimental in .NET 10. The call exists only to show that the RFC's signature does not verify as HashML-DSA (RFC 9964, section 7.2). The suppression covers that statement only, in a test, as the brief allows (section 6).
- Whether signing is randomized is written to the test output, not asserted: RFC 9964 allows both forms.

## D34. Public hosting mode (2026-12-22)

James asked for the IdP to run in a container on Azure like the VirtualFido demo. This is what security review R5 to R7 required first. The mode is simply "not Development"; local runs are unchanged.

- **One setting per store.** `PqcIdp__Store` holds the whole `secrets.json`, as a Key Vault reference. Names such as `SigningKeys:ML-DSA-65:Seed` cannot be App Service setting names. An unresolved reference stops the app with a message that never shows the value.
- **Two vaults, not one.** A vault access policy covers every secret in the vault, so one vault would undo the fix for R1.
- **Test users need a configured password** (`TestUsers:Password`). The built-in ones are the user names.
- **TestSite Content-Security-Policy.** The only script allowed is the OpenID Connect handler's form post, by a hash computed from the library at startup.
- **Own plan**, because the shared one is short of memory. **Images are pulled with each app's own identity**, not the registry's admin password.

## D35. Entra external MFA in the same IdP, with a fixed test code (2026-12-22)

James asked to add Entra support to the existing IdP, not a separate host, and to keep it simple with a fake one-time password, `123456`. This replaces the separate host and the passkey proposed in docs/entra-external-mfa.md.

- **The fixed code proves nothing about the user.** The page says so. It is only acceptable because the step works solely for requests signed by Entra, for our app id, from an allow-listed tenant. Allow a test tenant only. It is reported as `amr: otp`.
- **Off unless configured** (`EntraMfa:AppId` and `EntraMfa:AllowedTenants`).
- **The hint is fully validated**, except that its age is checked from `iat` (10 minutes), because Entra issues it already expired.
- **A completed check is tied to one request** by a hash of the hint, nonce and state, so an existing session never counts.
- **Requests stay on the server** while Entra support is on, so the hint is not in URLs.
- **RSA key ids are now the base64url certificate thumbprint**, on every route. Entra asks for a base64 `kid`; RSK's own form (hex thumbprint plus algorithm) is not valid base64. This changes D25's key id, not its behaviour.
- **Answered the same day: Entra tolerates ML-DSA keys in the key set.** The key set Entra reads also holds two `AKP` keys without `x5c`, although Microsoft says keys must have it. Entra fetched that key set and accepted our RS256 token. So one IdP can serve Entra and ML-DSA clients together. This was seen once, on one tenant; Microsoft does not document it. If it ever changes, set `Pqc__EnableMlDsa=false` to confirm the cause, then split the host.
- Tests: `tests/PqcIdp.HostTests`, in-process against a simulated Entra. A real Entra tenant completed a sign-in through the hosted IdP on 22 December 2026: the IdP logged the check as passed at 16:45:43 UTC, and Entra fetched discovery and keys within a second.

## D36. The reported MFA method is a setting, and every sign-in page says it is for evaluation (2026-12-22)

James wants to show Entra different kinds of MFA without building each one, and accepts that the claims may not match what the user did, provided the page says so.

- `EntraMfa:Method` sets the one `amr` value, default `otp`. The IdP derives `acr` from Microsoft's method-to-factor table (`MfaMethods`), so the two claims cannot contradict each other. An unknown value stops the IdP at startup.
- If Entra asks only for a kind of factor the configured method does not provide, the request is refused.
- **A banner** on the login and code pages says the system is for evaluation only. The code page also names the method that will be reported.
- The log records the `amr` and `acr` sent.
- **Passwordless was considered and dropped.** Entra uses external MFA only as a second factor. Passkeys and phone sign-in count as complete MFA, so Entra would not call us. A single-factor certificate might work with a claimed biometric, but Microsoft does not list that pair and it was not tried.
