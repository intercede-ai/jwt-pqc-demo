# Build context: repository root.
#   docker build -f src/PqcIdp.PlatformCheck/Dockerfile -t pqcidp-platformcheck .
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0-resolute
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/runtime:10.0-resolute

FROM ${SDK_IMAGE} AS build
WORKDIR /src
COPY src/Directory.Build.props src/
COPY src/PqcIdp.PlatformCheck/ src/PqcIdp.PlatformCheck/
RUN dotnet publish src/PqcIdp.PlatformCheck -c Release -o /out

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=build /out .
ENTRYPOINT ["dotnet", "PqcIdp.PlatformCheck.dll"]
