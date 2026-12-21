#!/usr/bin/env bash
# Runs the RFC 9964 known-answer tests inside the sdk:10.0-resolute container (OpenSSL 3.5),
# the platform the POC's containers use. Invoked by eng/test-rfc9964.ps1; do not run on the host.
#
#   /repo    read-only bind mount of this repository
set -euo pipefail

# Work on a copy, so nothing is written into the repository.
rm -rf /work && mkdir -p /work/tests /work/packages/local
# nuget.config names packages/local as a source, so the folder must exist. It stays empty:
# these tests use no RSK package.
cp /repo/nuget.config /repo/Directory.Packages.props /work/
cp -r /repo/tests/PqcIdp.Rfc9964Tests /work/tests/
cd /work/tests/PqcIdp.Rfc9964Tests
rm -rf bin obj   # build output copied from the host, if any

export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1

echo "== platform =="
dotnet --version
openssl version

echo "== RFC 9964 known-answer tests =="
dotnet test --logger "console;verbosity=normal"
