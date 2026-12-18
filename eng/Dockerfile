# Builds one PqcIdp web app onto the -resolute images (Ubuntu 26.04, OpenSSL 3.5), which
# support ML-DSA; the default 10.0 images do not (docs/results.md, Phase 0).
# Build context: repository root. packages/local must hold the RSK packages (eng/build-rsk.ps1).
#   docker build -f eng/Dockerfile --build-arg PROJECT=PqcIdp.Host .
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0-resolute
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0-resolute

FROM ${SDK_IMAGE} AS build
ARG PROJECT
WORKDIR /src
COPY nuget.config Directory.Packages.props ./
COPY packages/local/ packages/local/
COPY src/ src/
RUN --mount=type=cache,target=/root/.nuget/packages,sharing=locked \
    test -n "$PROJECT" && \
    ls packages/local/Open.IdentityServer.*.nupkg >/dev/null && \
    dotnet publish "src/$PROJECT/$PROJECT.csproj" -c Release -o /app --nologo

FROM ${RUNTIME_IMAGE}
ARG PROJECT
ENV APP_DLL=${PROJECT}.dll
WORKDIR /app
COPY --from=build /app .
USER app
ENTRYPOINT ["sh", "-c", "exec dotnet \"$APP_DLL\""]
