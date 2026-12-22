using System.Text.Json;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqcIdp.Shared;

namespace PqcIdp.TestSite.Pages;

public class IndexModel(IHttpClientFactory httpClientFactory, PocRoutes routes, IHostEnvironment environment) : PageModel
{
    public PocRoutes Routes => routes;
    public List<(string Name, PlatformStatus? Status, string? Error)> Platforms { get; } = [];

    public async Task OnGetAsync()
    {
        Platforms.Add(("TestSite (this site)", PlatformStatus.Current.ForPublic(environment), null));
        Platforms.Add(await Fetch("Identity provider", "idp", "platform"));
        Platforms.Add(await Fetch("Test API", "api", ""));
    }

    private async Task<(string, PlatformStatus?, string?)> Fetch(string name, string client, string path)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var json = await httpClientFactory.CreateClient(client).GetFromJsonAsync<JsonElement>(path, cts.Token);
            var p = json.GetProperty("platform");
            return (name, new PlatformStatus(
                p.GetProperty("operatingSystem").GetString() ?? "",
                p.GetProperty("runtime").GetString() ?? "",
                p.TryGetProperty("openSsl", out var o) ? o.GetString() : null,
                p.GetProperty("mlDsaSupported").GetBoolean()), null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or KeyNotFoundException or JsonException)
        {
            return (name, null, "Could not be reached");
        }
    }
}
