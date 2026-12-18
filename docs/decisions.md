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
