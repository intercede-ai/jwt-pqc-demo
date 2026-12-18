# JWT PQC Demo (PqcIdp)

A proof of concept: an OpenID Connect identity provider, built on Rock Solid Knowledge's Open.IdentityServer, that signs tokens with ML-DSA (RFC 9964) alongside RS256. It comes with a test website and API that consume those tokens using the standard ASP.NET Core handlers.

- [docs/decisions.md](docs/decisions.md): choices made and why
- [docs/results.md](docs/results.md): evidence from the test runs

## Status

| Phase | State |
|---|---|
| 0. Environment check | done |
| 1. Build RSK from PR #195 | not started |
| 2. Classical (RS256) baseline | not started |
| 3. ML-DSA signing | not started |
| 4. Test website and API | not started |
| 5. Automated proof and report | not started |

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
