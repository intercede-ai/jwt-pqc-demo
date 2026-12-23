# JWT PQC Demo (PqcIdp)

A proof of concept: an OpenID Connect identity provider, built on Rock Solid Knowledge's Open.IdentityServer, that signs tokens with ML-DSA-65 and ML-DSA-87 (RFC 9964) alongside RS256 (RSA-2048) and RS384 (RSA-3072). It comes with a test website and API that consume those tokens using the standard ASP.NET Core handlers.

- [docs/brief.md](docs/brief.md): the handoff brief this work follows
- [docs/decisions.md](docs/decisions.md): choices made and why
- [docs/results.md](docs/results.md): evidence from the test runs
- [SECURITY-REVIEW.md](SECURITY-REVIEW.md): audit against RFC 9964 and PR #195, with findings to fix before this leaves `localhost`
- [docs/entra-external-mfa.md](docs/entra-external-mfa.md): Entra external MFA (Phase 7): requirements, Microsoft's PQC position, and the test tenant. Built with a fixed test code, and working with a real Entra tenant
- [docs/entra-setup-guide.md](docs/entra-setup-guide.md): step-by-step Entra setup, with screenshots
- PDF guides to hand to a colleague: [Part 1, create the tenant](<docs/Entra test tenant - Part 1 - Create the tenant.pdf>) and [Part 2, set up external MFA](<docs/Entra test tenant - Part 2 - Set up external MFA.pdf>)
- [docs/azure-hosting.md](docs/azure-hosting.md): running the three apps publicly on Azure

## Depends on an unmerged RSK pull request

ML-DSA signing comes from **[RockSolidKnowledge/Open.IdentityServer pull request #195](https://github.com/RockSolidKnowledge/Open.IdentityServer/pull/195)**, "Support ML-DSA signing keys", by an external contributor. It is **not merged**: as of 21 December 2026 it is open against RSK's `release/4.0` branch, and no released Open.IdentityServer package supports ML-DSA.

This project depends on that pull request being accepted and shipped in an RSK release (expected to be 4.0). Until then it builds RSK from the pull request's head commit (`ebb042a9`), pinned as a submodule, into local packages versioned `4.0.0-pqc.N` ([decisions D4 and D7](docs/decisions.md)). Do not use it in production on that basis.

If the pull request changes, is merged or is withdrawn, update the submodule pin, bump `RskVersion` in `Directory.Packages.props`, rebuild with `eng/build-rsk.ps1` and rerun the tests. Once a release includes ML-DSA, switch to the published package.

## Status

| Phase | State |
|---|---|
| 0. Environment check | done |
| 1. Build RSK from PR #195 | done |
| 2. Classical (RS256) baseline | done |
| 3. ML-DSA signing | done |
| 4. Test website and API | done |
| 5. Automated proof and report | done; review with James before Phase 6 |
| Security review (21 December 2026) | done; its three defects in our code are fixed |

**What has been tested.** ML-DSA-65 and ML-DSA-87 token signing has been tested end to end (sign-in, API call, refresh, sign-out, key rotation) and against the test vectors in RFC 9964, Appendix A.1. The evidence and references are in [docs/results.md](docs/results.md), "ML-DSA: what has been tested, and against what". **ML-KEM has not been tested:** the POC signs tokens and has no TLS, so nothing in it exchanges keys.

## Getting started

Needs Git and Docker with the Linux engine. RSK is a submodule pinned to PR #195.

On Windows, turn on long paths first. Some RSK test file paths are deep enough to exceed the 260-character limit, depending on where you clone:

```powershell
git config --global core.longpaths true
```

```powershell
git clone --recurse-submodules https://github.com/intercede-ai/jwt-pqc-demo.git
```

In an existing clone, fetch it with:

```powershell
git submodule update --init
```

Build, test and pack RSK into `packages/local`. It runs in the `sdk:10.0-resolute` container:

```powershell
./eng/build-rsk.ps1
```

The packages are not committed. Rebuild them after a fresh clone or a change to the RSK pin, and bump `RskVersion` in `Directory.Packages.props` when the pin changes.

## Run it locally (Linux containers)

After building the RSK packages (above), create the test keys and secrets once: the RS256 (RSA-2048) and RS384 (RSA-3072) certificates, the ML-DSA-65 and ML-DSA-87 keys, and the client secrets. They go into two .NET user-secrets stores, never into the repository: the IdP's store holds the signing keys and the client secrets, and the TestSite's store holds its client secrets only, so the site never has a signing key (decisions D30). The KeyTool prints names only:

```powershell
dotnet run --project src/PqcIdp.KeyTool -- init
```

To try a key rotation, `rotate` switches the IdP to a new key for one algorithm (`RS256`, `RS384`, `ML-DSA-65` or `ML-DSA-87`) and keeps publishing the old public key; `withdraw` stops publishing it. Restart the IdP after either (`docker compose restart idp`). Decisions D25 explains why this is a test procedure, not a production one.

```powershell
dotnet run --project src/PqcIdp.KeyTool -- rotate RS384
```

```powershell
dotnet run --project src/PqcIdp.KeyTool -- withdraw RS384
```

Then start the IdP, TestSite and TestApi:

```powershell
docker compose up --build -d
```

Browse to http://localhost:5002 (use `localhost`; the apps refuse `127.0.0.1` and any other host name, decisions D31), choose an algorithm, and sign in as `alice` (password `alice`) or `bob` (password `bob`), the test users from RSK's quickstart, or `carol` (password `carol`), who has an enterprise-sized claim set. The IdP is on port 5001 and the API on port 5003, bound to this machine only.

The **Compare** page puts RS256, ML-DSA-65 and ML-DSA-87 side by side. Use its links to sign in through each algorithm in turn; after the first sign-in, the IdP signs you straight in.

The TestSite keeps tokens in server-side sessions. To see the cookie size problem, put them back in the cookie:

```powershell
$env:PQCIDP_SERVER_SIDE_SESSIONS='false'; docker compose up -d site
```

Undo it with:

```powershell
Remove-Item Env:PQCIDP_SERVER_SIDE_SESSIONS; docker compose up -d site
```

Stop it with:

```powershell
docker compose down
```

The `compose.yaml` mounts the two user-secrets folders from `%APPDATA%`, so it assumes Windows. On Linux or macOS, set `PQCIDP_IDP_SECRETS_DIR` to `~/.microsoft/usersecrets/pqcidp-dev` and `PQCIDP_SITE_SECRETS_DIR` to `~/.microsoft/usersecrets/pqcidp-site`.

## Run the tests

The quick check first: the libraries that do the ML-DSA work, against the published examples in RFC 9964, Appendix A.1. It takes a few seconds. The first command uses Windows' own cryptography and needs no Docker; the second runs the same tests in the Linux image the containers use.

```powershell
dotnet test tests/PqcIdp.Rfc9964Tests
```

```powershell
./eng/test-rfc9964.ps1
```

The in-process tests cover the Entra external MFA step, against a simulated Entra, and the public-hosting rules. They need the RSK packages but no Docker:

```powershell
dotnet test tests/PqcIdp.HostTests
```

The integration tests cover the brief's Phase 5 tests 1 to 10 against real containers, plus regression tests for the defects the security review found. They need Docker, and the RSK packages built as above. The tests make their own throwaway keys and start their own stacks on ports 6001 to 6203, so the developer stack on 5001 to 5007 can keep running.

```powershell
dotnet test tests/PqcIdp.IntegrationTests
```

The first run takes about 11 minutes, because it builds the images and starts three stacks. Measurements go to `artifacts/phase5/measurements.jsonl`. Set `PQCIDP_KEEP_STACKS=1` to keep the stacks for inspection afterwards. What each test does and the latest results are in [docs/results.md](docs/results.md).

The compose file also has an nginx profile, with nginx defaults on ports 5004 and 5005 and 16 KB header buffers on ports 5006 and 5007:

```powershell
docker compose --profile proxy up -d
```

## Platform requirement

ML-DSA uses the operating system's cryptography:

- **Linux:** OpenSSL 3.5 or later. Use the `mcr.microsoft.com/dotnet/*:10.0-resolute` images. The default `10.0` images ship OpenSSL 3.0 and do **not** support ML-DSA.
- **Windows:** Windows 11 24H2 or later, or Windows Server 2025, with the November 2025 updates or later.

## Check a platform

In a Linux container (needs Docker):

```powershell
docker build -f src/PqcIdp.PlatformCheck/Dockerfile -t pqcidp-platformcheck .
```

```powershell
docker run --rm pqcidp-platformcheck
```

On the host:

```powershell
dotnet run --project src/PqcIdp.PlatformCheck
```

The exit code is 0 when ML-DSA is supported and 2 when it is not.
