using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqcIdp.Shared;
using PqcIdp.TestSite.Measurements;

namespace PqcIdp.TestSite.Pages;

public class CompareModel(PocRoutes routes, Measurer measurer, SiteSettings settings) : PageModel
{
    public PocRoutes Routes => routes;
    public SiteSettings Settings => settings;
    public PocRoute? Current { get; private set; }
    public IReadOnlyDictionary<string, RouteMeasurement> Measurements { get; private set; } = new Dictionary<string, RouteMeasurement>();
    public string? Message { get; private set; }

    public async Task OnGetAsync(bool measure = false)
    {
        var auth = await HttpContext.AuthenticateAsync();
        Current = auth.Succeeded ? routes.ForScheme(auth.Properties?.Items[".AuthScheme"]) : null;
        Measurements = measurer.ForBrowser(HttpContext);

        // Measure the signed-in route when asked, or the first time it is seen.
        if (Current is not null && (measure || !Measurements.ContainsKey(Current.Suffix)))
        {
            try
            {
                var m = await measurer.MeasureAsync(HttpContext, Current);
                Measurements = new Dictionary<string, RouteMeasurement>(Measurements) { [Current.Suffix] = m };
                Message = $"Measured {Current.Algorithm}.";
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException)
            {
                Message = $"Could not measure {Current.Algorithm}: {ex.Message}";
            }
        }
    }

    /// <summary>"×4.8" against the RS256 column, when both are known.</summary>
    public string Ratio(Func<RouteMeasurement, double?> value, RouteMeasurement m)
    {
        if (m.Algorithm == PocRoutes.RS256) return "";
        if (!Measurements.TryGetValue("rs256", out var baseline)) return "";
        var b = value(baseline);
        var v = value(m);
        return b is > 0 && v is not null ? $" (×{v / b:0.0})" : "";
    }
}
