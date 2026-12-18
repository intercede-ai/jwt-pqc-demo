#!/usr/bin/env bash
# Builds, tests and packs the pinned RSK Open.IdentityServer source inside the
# sdk:10.0-resolute container (OpenSSL 3.5, so the ML-DSA tests run rather than skip).
# Invoked by eng/build-rsk.ps1; do not run on the host.
#
#   /repo            read-only bind mount of this repository
#   /out             bind mount of packages/local (receives the .nupkg files)
#   /results         bind mount of artifacts/rsk-tests (receives .trx test results)
#   RSK_VERSION      package version to stamp, e.g. 4.0.0-pqc.1
set -euo pipefail

: "${RSK_VERSION:?RSK_VERSION must be set}"

# Work on a copy so the submodule checkout stays free of build output.
rm -rf /work && mkdir /work
cp -a /repo/external/Open.IdentityServer/. /work/
rm -f /work/.git     # submodule gitlink; it points outside the copy

# MSBuild reads environment variables as properties.
export MinVerVersionOverride="$RSK_VERSION"   # MinVer would otherwise read git tags
export EnableSourceLink=false                  # needs a git repository
export EnableSourceControlManagerQueries=false
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1

echo "== platform =="
dotnet --version
openssl version

mkdir -p /work/nuget

# Same component order as RSK's own build.sh: Storage is consumed by Open.IdentityServer
# as a package from ./nuget, so it must be packed first.
for component in Storage Open.IdentityServer; do
  echo "== $component: build and pack (RSK Bullseye 'quick' target) =="
  (cd "/work/src/$component" && dotnet run --project build -- quick)

  echo "== $component: test (RSK's 'test' target command, plus a trx logger) =="
  (cd "/work/src/$component" && dotnet test -c Release --no-build \
      --logger "trx" --results-directory "/results/$component")
done

cp /work/nuget/*.nupkg /out/
echo "== packages =="
ls -l /out
