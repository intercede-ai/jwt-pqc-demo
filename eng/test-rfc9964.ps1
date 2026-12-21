<#
.SYNOPSIS
  Runs the RFC 9964 known-answer tests on the platform the POC's containers use.

.DESCRIPTION
  Runs eng/test-rfc9964.sh inside mcr.microsoft.com/dotnet/sdk:10.0-resolute (Ubuntu 26.04,
  OpenSSL 3.5), where .NET's ML-DSA comes from OpenSSL. On the Windows host the same tests
  exercise Windows' own cryptography: "dotnet test tests/PqcIdp.Rfc9964Tests".
  The repository is mounted read-only and the tests run on a copy. Needs Docker with the
  Linux engine. No RSK packages and no keys are needed.
#>
$ErrorActionPreference = "Stop"
$repo = Resolve-Path "$PSScriptRoot/.."

docker run --rm `
    -v "${repo}:/repo:ro" `
    -v pqcidp-nuget-cache:/root/.nuget/packages `
    mcr.microsoft.com/dotnet/sdk:10.0-resolute `
    bash /repo/eng/test-rfc9964.sh
if ($LASTEXITCODE -ne 0) { throw "RFC 9964 tests failed in the Linux image (exit $LASTEXITCODE)" }
