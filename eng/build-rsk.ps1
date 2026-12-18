<#
.SYNOPSIS
  Builds, tests and packs the pinned RSK Open.IdentityServer into packages/local.

.DESCRIPTION
  Runs eng/build-rsk.sh inside mcr.microsoft.com/dotnet/sdk:10.0-resolute, which has
  OpenSSL 3.5, so RSK's ML-DSA tests run rather than skip. Test results (.trx) go to
  artifacts/rsk-tests. Needs Docker with the Linux engine.
#>
param(
    [string] $Version = "4.0.0-pqc.1"
)
$ErrorActionPreference = "Stop"
$repo = Resolve-Path "$PSScriptRoot/.."

if (-not (Test-Path "$repo/external/Open.IdentityServer/src")) {
    throw "RSK source missing. Run: git submodule update --init"
}

$out = New-Item -ItemType Directory -Force "$repo/packages/local"
Get-ChildItem $out -Filter "*.nupkg" | Remove-Item
$results = "$repo/artifacts/rsk-tests"
if (Test-Path $results) { Remove-Item -Recurse -Force $results }
New-Item -ItemType Directory -Force $results | Out-Null

docker run --rm `
    -e RSK_VERSION=$Version `
    -v "${repo}:/repo:ro" `
    -v "${out}:/out" `
    -v "${results}:/results" `
    -v pqcidp-nuget-cache:/root/.nuget/packages `
    mcr.microsoft.com/dotnet/sdk:10.0-resolute `
    bash /repo/eng/build-rsk.sh
if ($LASTEXITCODE -ne 0) { throw "RSK build failed (exit $LASTEXITCODE)" }
