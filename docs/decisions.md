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
