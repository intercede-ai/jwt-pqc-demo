using PqcIdp.IntegrationTests.Infrastructure;
using PqcIdp.Shared;

namespace PqcIdp.IntegrationTests;

/// <summary>Routes as defined for the POC (RS256, RSA-3072/RS384, ML-DSA-65, ML-DSA-87).</summary>

public static class Routes
{
    public static PocRoute Rs256 => PocRoutes.AllDefined.Single(r => r.Algorithm == PocRoutes.RS256);
    public static PocRoute Rs3072 => PocRoutes.AllDefined.Single(r => r.Algorithm == PocRoutes.RS384);
    public static PocRoute MlDsa65 => PocRoutes.AllDefined.Single(r => r.Algorithm == PocRoutes.MlDsa65);
    public static PocRoute MlDsa87 => PocRoutes.AllDefined.Single(r => r.Algorithm == PocRoutes.MlDsa87);

    public static TheoryData<string> AllSuffixes => new(PocRoutes.AllDefined.Select(r => r.Suffix));
    public static PocRoute BySuffix(string suffix) => PocRoutes.AllDefined.Single(r => r.Suffix == suffix);
}

/// <summary>The main stack: -resolute images, ML-DSA on, nginx proxy profile. Ports 6001-6007.</summary>
public sealed class MainStack : IAsyncLifetime
{
    public Stack Stack { get; private set; } = null!;
    public async ValueTask InitializeAsync() => Stack = await Infrastructure.Stack.StartAsync("pqcidp-test-main", 6000, proxy: true);
    public ValueTask DisposeAsync() => Stack.DisposeAsync();
}

[CollectionDefinition(nameof(MainStack))]
public sealed class MainStackCollection : ICollectionFixture<MainStack>;

/// <summary>A separate stack for key rotation, because it restarts the IdP and API. Ports 6101-6103.</summary>
public sealed class RotationStack : IAsyncLifetime
{
    public Stack Stack { get; private set; } = null!;
    public async ValueTask InitializeAsync() => Stack = await Infrastructure.Stack.StartAsync("pqcidp-test-rotation", 6100, jwksRefreshSeconds: 1);
    public ValueTask DisposeAsync() => Stack.DisposeAsync();
}

[CollectionDefinition(nameof(RotationStack))]
public sealed class RotationStackCollection : ICollectionFixture<RotationStack>;

/// <summary>
/// The platform without ML-DSA: the same apps on the default mcr.microsoft.com/dotnet/aspnet:10.0
/// image (Ubuntu 24.04, OpenSSL 3.0), configured RS256-only. Ports 6201-6203.
/// </summary>
public sealed class NoMlDsaStack : IAsyncLifetime
{
    public const string RuntimeImage = "mcr.microsoft.com/dotnet/aspnet:10.0";
    public const string Tag = "noml";
    public Stack Stack { get; private set; } = null!;
    public async ValueTask InitializeAsync() =>
        Stack = await Infrastructure.Stack.StartAsync("pqcidp-test-noml", 6200, tag: Tag, runtimeImage: RuntimeImage, enableMlDsa: false);
    public ValueTask DisposeAsync() => Stack.DisposeAsync();
}

[CollectionDefinition(nameof(NoMlDsaStack))]
public sealed class NoMlDsaStackCollection : ICollectionFixture<NoMlDsaStack>;
