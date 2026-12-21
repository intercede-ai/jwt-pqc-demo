using System.Collections.Concurrent;
using System.Text.Json.Nodes;

namespace PqcIdp.IntegrationTests.Infrastructure;

/// <summary>
/// One docker compose stack of the IdP, TestSite and TestApi (and optionally nginx), on its own
/// ports, with its own throwaway test keys made by the KeyTool in a temporary folder. Uses the
/// repository's compose.yaml, so the tests run exactly what developers run.
/// </summary>
public sealed class Stack : IAsyncDisposable
{
    private static readonly ConcurrentDictionary<string, Lazy<Task>> Builds = new();
    private static readonly Lazy<Task> KeyToolBuild = new(() =>
        Shell.RunAsync("dotnet", ["build", "src/PqcIdp.KeyTool", "-nologo", "-v", "q"]).ContinueWith(t => t.Result.EnsureSuccess("Building the KeyTool")));

    public string Project { get; }
    public int IdpPort { get; }
    public int SitePort => IdpPort + 1;
    public int ApiPort => IdpPort + 2;
    public int ProxyApiPort => IdpPort + 3;
    public int ProxySitePort => IdpPort + 4;
    public int TunedProxyApiPort => IdpPort + 5;
    public int TunedProxySitePort => IdpPort + 6;
    public string Idp => $"http://localhost:{IdpPort}";
    public string Site => $"http://localhost:{SitePort}";
    public string Api => $"http://localhost:{ApiPort}";
    public string ProxyApi => $"http://localhost:{ProxyApiPort}";
    public string ProxySite => $"http://localhost:{ProxySitePort}";
    public string TunedProxyApi => $"http://localhost:{TunedProxyApiPort}";
    public string TunedProxySite => $"http://localhost:{TunedProxySitePort}";
    /// <summary>Temporary folder the KeyTool writes this stack's two stores into (--store).</summary>
    public string SecretsDir { get; }
    /// <summary>The IdP's store: signing keys and client secrets. Mounted into the IdP only.</summary>
    public string IdpSecretsDir => Path.Combine(SecretsDir, "idp");
    /// <summary>The TestSite's store: client secrets only. Mounted into the TestSite only.</summary>
    public string SiteSecretsDir => Path.Combine(SecretsDir, "site");
    public bool Proxy { get; }

    private readonly Dictionary<string, string> _env;

    private Stack(string project, int basePort, string tag, string? runtimeImage, bool enableMlDsa, bool proxy)
    {
        Project = project;
        IdpPort = basePort + 1;
        Proxy = proxy;
        SecretsDir = Path.Combine(Path.GetTempPath(), "pqcidp-tests", $"{project}-{Guid.NewGuid():N}");
        _env = new()
        {
            ["PQCIDP_IDP_PORT"] = IdpPort.ToString(),
            ["PQCIDP_SITE_PORT"] = SitePort.ToString(),
            ["PQCIDP_API_PORT"] = ApiPort.ToString(),
            ["PQCIDP_PROXY_API_PORT"] = ProxyApiPort.ToString(),
            ["PQCIDP_PROXY_SITE_PORT"] = ProxySitePort.ToString(),
            ["PQCIDP_TUNED_PROXY_API_PORT"] = TunedProxyApiPort.ToString(),
            ["PQCIDP_TUNED_PROXY_SITE_PORT"] = TunedProxySitePort.ToString(),
            ["PQCIDP_IDP_SECRETS_DIR"] = IdpSecretsDir,
            ["PQCIDP_SITE_SECRETS_DIR"] = SiteSecretsDir,
            ["PQCIDP_TAG"] = tag,
            ["PQCIDP_ENABLE_MLDSA"] = enableMlDsa ? "true" : "false",
        };
        if (runtimeImage is not null) _env["PQCIDP_RUNTIME_IMAGE"] = runtimeImage;
    }

    public IReadOnlyDictionary<string, string> Environment => _env;

    public static async Task<Stack> StartAsync(
        string project, int basePort, string tag = "local", string? runtimeImage = null,
        bool enableMlDsa = true, bool proxy = false, int? jwksRefreshSeconds = null)
    {
        var stack = new Stack(project, basePort, tag, runtimeImage, enableMlDsa, proxy);
        if (jwksRefreshSeconds is { } s) stack._env["PQCIDP_JWKS_REFRESH_SECONDS"] = s.ToString();
        Directory.CreateDirectory(stack.SecretsDir);
        await stack.KeyToolAsync("init");

        // Build each image tag once per test run; compose caches layers between runs.
        await Builds.GetOrAdd(tag, _ => new Lazy<Task>(() =>
            Shell.RunAsync("docker", ["compose", "-p", project, "build"], stack._env, TimeSpan.FromMinutes(20))
                .ContinueWith(t => t.Result.EnsureSuccess($"Building the {tag} images")))).Value;

        await stack.ComposeAsync(["up", "-d"]);
        await stack.WaitReadyAsync();
        return stack;
    }

    public Task<Shell.Result> KeyToolAsync(params string[] args) => KeyToolCoreAsync(args);

    private async Task<Shell.Result> KeyToolCoreAsync(string[] args)
    {
        await KeyToolBuild.Value;
        return (await Shell.RunAsync("dotnet",
            ["run", "--no-build", "--project", "src/PqcIdp.KeyTool", "--", .. args, "--store", SecretsDir]))
            .EnsureSuccess("KeyTool " + string.Join(' ', args));
    }

    /// <summary>The IdP's store, as the KeyTool wrote it: the stack's test keys and client secrets.</summary>
    public JsonObject ReadSecrets() => (JsonNode.Parse(File.ReadAllText(Path.Combine(IdpSecretsDir, "secrets.json"))) as JsonObject)!;

    /// <summary>The TestSite's store, as the KeyTool wrote it.</summary>
    public JsonObject ReadSiteSecrets() => (JsonNode.Parse(File.ReadAllText(Path.Combine(SiteSecretsDir, "secrets.json"))) as JsonObject)!;

    public async Task RestartAsync(string service)
    {
        await ComposeAsync(["restart", service]);
        await WaitReadyAsync();
    }

    public Task<Shell.Result> ComposeAsync(IEnumerable<string> args)
    {
        IEnumerable<string> all = ["compose", "-p", Project, .. (Proxy ? new[] { "--profile", "proxy" } : []), .. args];
        return Shell.RunAsync("docker", all, _env).ContinueWith(t => t.Result.EnsureSuccess("docker " + string.Join(' ', all)));
    }

    public async Task<string> LogsAsync(string service) =>
        (await Shell.RunAsync("docker", ["compose", "-p", Project, "logs", "--no-color", service], _env)).Output;

    public async Task WaitReadyAsync()
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        var deadline = DateTime.UtcNow.AddSeconds(120);
        string[] probes = [$"{Idp}/.well-known/openid-configuration", $"{Site}/SignedOut", $"{Api}/"];
        foreach (var url in probes)
        {
            while (true)
            {
                try
                {
                    using var r = await http.GetAsync(url);
                    if (r.IsSuccessStatusCode) break;
                }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { }
                if (DateTime.UtcNow > deadline) throw new TimeoutException($"{Project}: {url} did not come up.");
                await Task.Delay(500);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (System.Environment.GetEnvironmentVariable("PQCIDP_KEEP_STACKS") != "1")
        {
            await Shell.RunAsync("docker", ["compose", "-p", Project, "--profile", "proxy", "down"], _env);
        }
        try { Directory.Delete(SecretsDir, recursive: true); } catch (IOException) { }
    }
}
