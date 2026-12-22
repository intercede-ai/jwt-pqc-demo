# AGENTS.md

Guidance for coding agents (and people) working in this repository. The README says how to build and run it; this file says how to work on it without breaking its rules or relearning its traps.

## What this is

A proof of concept: an OpenID Connect identity provider on Rock Solid Knowledge's **Open.IdentityServer (RSK)**, built from the unmerged pull request **#195**, that signs tokens with **ML-DSA-65 and ML-DSA-87** (RFC 9964) next to RS256 (RSA-2048) and RS384 (RSA-3072). A Razor test site and a JWT test API consume the tokens with the standard ASP.NET Core handlers. Everything runs in Linux containers.

The work follows a phased brief owned by James. **Phases 0 to 5 are done. Do not start Phase 6 (FIDO with ML-DSA) or Phase 7 (Entra) until James says so**; both need inputs only he can give (brief, section 9).

Read before changing anything:

| File | What it holds |
|---|---|
| [docs/brief.md](docs/brief.md) | The spec. Sections 6 (security rules) and 8 (how to work) are binding |
| [docs/decisions.md](docs/decisions.md) | Every non-obvious choice, D1 onwards, with the reason |
| [docs/results.md](docs/results.md) | Evidence from actual runs, the run history and the recommendation |
| [docs/entra-external-mfa.md](docs/entra-external-mfa.md) | Phase 7 research (branch `entra-eam`): Entra external MFA requirements, gaps in RSK, test tenant. Built in `src/PqcIdp.Host/EntraMfa` with a fixed test code (D35), and proven with a real tenant. Setup: [docs/entra-setup-guide.md](docs/entra-setup-guide.md). Never commit tenant details or uncropped screenshots |
| [docs/azure-hosting.md](docs/azure-hosting.md) | Public hosting. Outside Development the apps behave differently (D34). Deploying is public: only when James asks |
| [README.md](README.md) | Build, run and test commands |
| [SECURITY-REVIEW.md](SECURITY-REVIEW.md) | Audit of 21 December 2026 against RFC 9964 and PR #195. Its defects R1 to R3 were in our code and are fixed (decisions D30 to D32), each with a regression test in `SecurityReviewTests`. Do not reintroduce them. R4 onwards are open |

## Rules

From the brief, not negotiable:

- **Test identities and test keys only.** No customer data, no production credentials.
- **Never commit** seeds, private keys, client secrets, certificates with private keys, or tokens. The single exception is the published all-zero test seed in RFC 9964's examples under `tests/PqcIdp.Rfc9964Tests/Vectors` (decisions D33); add no other key material there. Keys live in two .NET user-secrets stores written by the KeyTool: `pqcidp-dev` for the IdP (signing keys, client secrets) and `pqcidp-site` for the TestSite (client secrets only). **Never give the TestSite or TestApi access to the IdP's store** (decisions D30). Tests use throwaway stores. `packages/local/*.nupkg` and `artifacts/` are git-ignored.
- **No hand-made cryptography.** Use `System.Security.Cryptography.MLDsa`, Microsoft.IdentityModel and RSK. Test tokens are minted with Microsoft.IdentityModel and the stack's own keys.
- **Never turn off** issuer, audience, lifetime or signature validation to make a test pass. A test that fails on a real limit records it as a finding (see tests 6 and 10).
- **Nothing public.** The GitHub repository is private. Expose nothing to the internet before Phase 7, and not without review.
- **SYSLIB5006** (experimental ML-DSA certificate and PKCS#8 APIs): prefer seeds; if a suppression is unavoidable, scope it to the file and say why.
- **Ask James first** before changing RSK source, adding a paid dependency, exposing anything publicly, or contacting or posting to any external project (including RSK's GitHub). PR #195 is by an external contributor, not by Intercede.
- **Report what was actually run.** Mark anything not run as untested. Do not round a flaky result up to a pass.

Git: the remote is the private `intercede-ai/jwt-pqc-demo`. **Commit locally; push only when James asks.** Never commit to or rewrite the RSK submodule.

## Layout

```
external/Open.IdentityServer   RSK, git submodule pinned to PR #195's head (unmodified)
eng/build-rsk.ps1 / .sh        build, test and pack RSK into packages/local (4.0.0-pqc.N)
eng/Dockerfile                 one multi-stage image for every app (ARG PROJECT, RUNTIME_IMAGE)
eng/nginx/                     reverse proxy: default limits and 16 KB header buffers
compose.yaml                   net, idp, site, api, and proxy (profile "proxy"); parameterised
src/PqcIdp.Shared              PocRoutes (the route list), DevSecrets (secret names), PlatformStatus
src/PqcIdp.Host                the IdP; Quickstart/ and Views/ adapted from RSK's sample
src/PqcIdp.TestSite            Razor site: one OIDC scheme per route, Compare page, back-channel logout
src/PqcIdp.TestApi             JWT API: one bearer scheme per route
src/PqcIdp.KeyTool             init | list | rotate <alg> | withdraw <alg> [--store <folder>]
src/PqcIdp.PlatformCheck       Phase 0 console check of ML-DSA support
tests/PqcIdp.IntegrationTests  xUnit v3, black-box against throwaway compose stacks
tests/PqcIdp.HostTests         in-process: Entra step and public-hosting rules; no Docker
eng/azure/                     deploy.ps1, set-test-password.ps1, build.acr.yaml
tests/PqcIdp.LegacyApi         API on the framework's default IdentityModel 8.19.2 (test 7)
tests/PqcIdp.Rfc9964Tests      known-answer tests against RFC 9964 Appendix A.1; no Docker needed
eng/test-rfc9964.ps1 / .sh     the same tests inside sdk:10.0-resolute (OpenSSL)
```

## Routes

Everything is driven by `PocRoutes` in `src/PqcIdp.Shared`. Each route has its own client (`web-<suffix>`), API (`api-<suffix>`), OIDC scheme and callback paths:

| Suffix | Algorithm | Key |
|---|---|---|
| `rs256` | RS256 | RSA-2048 certificate (the default key, registered first) |
| `rs3072` | RS384 | RSA-3072 certificate |
| `mldsa65` | ML-DSA-65 | 32-byte seed |
| `mldsa87` | ML-DSA-87 | 32-byte seed |

`Pqc:EnableMlDsa=false` drops the ML-DSA routes. To add a route, add it to `PocRoutes`, give the KeyTool and Host its key, and the Host, TestSite, TestApi and tests pick it up.

## Build, run and test

Exact commands are in the README. In short:

1. `git config --global core.longpaths true` on Windows, then clone with `--recurse-submodules`.
2. `./eng/build-rsk.ps1` builds RSK in `sdk:10.0-resolute` (runs RSK's own tests) into `packages/local`. Needed after a clone or a pin change.
3. `dotnet run --project src/PqcIdp.KeyTool -- init` creates the developer keys and secrets.
4. `docker compose up --build -d`: IdP 5001, site 5002, API 5003 (proxy profile adds 5004 to 5007).
5. `dotnet test tests/PqcIdp.Rfc9964Tests` (seconds, 24 tests) and `./eng/test-rfc9964.ps1` for the same in the Linux image. Run both after any change to the .NET, IdentityModel or base-image versions.
6. `dotnet test tests/PqcIdp.IntegrationTests`: about 11 minutes, 35 tests, own stacks on 6001 to 6203. `PQCIDP_KEEP_STACKS=1` keeps them for inspection (their temporary secrets are still deleted).

`dotnet build PqcIdp.slnx` builds everything. Warnings are errors.

## Traps already found

Each of these cost time once. The decision number has the detail.

**Platform and packages**

- ML-DSA needs **OpenSSL 3.5+**. Use the `mcr.microsoft.com/dotnet/*:10.0-resolute` images; the default `10.0` images have OpenSSL 3.0 and `MLDsa.IsSupported` is false (D2). Every app calls `PlatformStatus.CheckAtStartup` and stops with a clear message if ML-DSA is configured but unsupported. Keep it that way.
- Microsoft.IdentityModel must be **8.25.0** for `AKP` keys; JwtBearer 10.0.16 alone brings 8.19.2. Central package management with transitive pinning enforces it (D10). Do not add per-project versions.
- `nuget.config` maps `Open.IdentityServer*` to `packages/local` **only**: 3.1.6 is public on nuget.org and would otherwise be restored (D10).
- **Bump `RskVersion`** in `Directory.Packages.props` whenever the RSK pin changes. NuGet caches a version forever, so a rebuild under the same version is silently ignored.
- `Microsoft.Bcl.Cryptography` is pinned to 10.0.16 for CVE-2026-128145 (D11). The NU1903 warning from `tests/PqcIdp.LegacyApi` is expected: that project deliberately opts out of central package management.
- The host has SDK 11; it builds `net10.0` fine. `PqcIdp.slnx` is hand-written because `dotnet sln add` misbehaves on SDK 11; edit it by hand.
- The Host's adapted quickstart has `Nullable` disabled; the rest of `src` has it enabled.

**RSK behaviour**

- RSK picks a signing key by **algorithm name only**. A second RSA key under RS256 would never be used, which is why RSA-3072 signs as RS384 (D29).
- Register the RS256 certificate **first**: it is the default for anything that names no algorithm, including **back-channel logout tokens, which are always RS256** (D27).
- Back-channel logout is sent when the browser loads the IdP's **sign-out iframe** (`/connect/endsession/callback`), not when the user signs out. The test harness has to fetch that iframe.
- RSA key ids come from `RsaKeys` (base64url thumbprint), because Entra wants a base64 `kid`. Use it for signing and validation keys alike, never RSK's certificate overloads, or rotation breaks (D25, D35).
- RSK **ignores** `id_token_hint` and `claims` at the authorize endpoint. `EntraRequestReader` validates them.
- The method reported to Entra is `EntraMfa:Method` (`MfaMethods` lists the valid ones and derives `acr`). Keep the evaluation banner on every sign-in page while the check is fake (D36).

**ASP.NET Core**

- With OIDC `AuthenticationMethod = FormPost`, signing out the cookie **with** properties makes its 302 win over the OIDC form, and the IdP never sees the sign-out. Sign out the cookie without properties (D18). This was our bug, not RSK's.
- Return addresses go through `LocalUrl.IsLocal` in the TestSite. A hand-written check missed that browsers strip tabs from URLs, which gave an open redirect (D32).
- With the server-side ticket store, the cookie sign-out deletes the ticket and the `id_token_hint` with it. `/signout` passes the id token through `HttpContext.Items` to `OnRedirectToIdentityProviderForSignOut` (D20).
- Razor omits the antiforgery token when a form has an explicit `action`; add `asp-antiforgery="true"`.
- ASP.NET Core 9+ uses **PAR** automatically against RSK. Expect it in logs.
- The IdP's issuer is fixed (`IssuerUri` from `Idp:Authority`) and all three apps answer only to the host name in `AllowedHosts` (`localhost`). `127.0.0.1` gets 400. Do not set `AllowedHosts` back to `*` (D31).
- JwtBearer rejects the **first** request with an unknown `kid` and only then refreshes the JWKS, at most once per `RefreshInterval` (5 min default). Withdrawn keys keep validating until the API's cache refreshes (12 h default). Both are findings in test 6, for RSA and ML-DSA alike (D25).
- `Microsoft.AspNetCore.*` cookie and antiforgery errors after recreating containers are expected: data protection keys are in memory (D16).

**Sizes**

- ML-DSA-87 tokens with a realistic claim set exceed nginx's default **8 KB** header line; 16 KB buffers work (test 10). Keep tokens out of cookies: server-side sessions are on by default (D20).

**Containers and compose**

- All apps share the `net` container's network namespace and plain `http://localhost`, so the issuer is the same for the browser and the back channel. Cookies are forced `Secure`, which browsers accept on localhost (D12).
- `site` and `api` depend on `idp`, and everything runs in `net`'s namespace. `docker compose up --build site` also builds `idp` and recreates it if it changed, which signs everyone out; add `--no-deps` to touch only the site. Recreating `net` takes every app down with it.
- The test harness's browser keeps its own cookie jar keyed by host, because `CookieContainer` refuses `Secure` cookies over HTTP (D24).

**Shell (Windows host)**

- Git Bash mangles MSBuild `/p:` switches; use `-p:`.
- Bash cannot set environment variable names containing dots. Use `env 'Logging__LogLevel__Microsoft.AspNetCore.Authentication=Debug' dotnet run …`.
- Shell scripts and the Dockerfile must stay LF (`.gitattributes` enforces it).

## Keeping the record

- A new non-obvious choice gets the next decision number (D30 onwards) in `docs/decisions.md`, dated, with the reason.
- New test evidence goes into `docs/results.md`, including a row in the run history for every full run, failures and all.
- Keep the README's status table and commands true. If you change a command, run it.
- Secret names come from `DevSecrets`; never hard-code them, and never print values.

## Known open items

- **Test 9 (back-channel logout) failed once** in a full run (run 3, cause unknown; it has passed in every other run). It now reports whether the sign-out iframe was loaded. If it fails again, keep the stack (`PQCIDP_KEEP_STACKS=1`) and read the `idp` and `site` logs before changing anything.
- **ML-KEM is not used or tested.** The POC signs tokens with ML-DSA and has no TLS. Do not describe it as quantum-safe end to end: logout tokens, the IdP's validation of its own tokens and key distribution still rest on classical cryptography (review R4).
- Not tested: IIS and http.sys limits, Windows Server 2025 hosting, browsers other than the built-in one, and a screen-reader pass.
- The whole project depends on [RSK PR #195](https://github.com/RockSolidKnowledge/Open.IdentityServer/pull/195), still unmerged (README, "Depends on an unmerged RSK pull request"). RSK 4.0 has no release date. If the PR moves, update the submodule pin, bump `RskVersion`, rebuild and rerun everything, and update that README section's date and state.
- Open questions for James are in the brief, section 9.
