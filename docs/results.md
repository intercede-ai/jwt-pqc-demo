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
