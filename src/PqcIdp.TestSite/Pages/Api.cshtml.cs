using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqcIdp.Shared;

namespace PqcIdp.TestSite.Pages;

public class ApiModel(IHttpClientFactory httpClientFactory) : PageModel
{
    public PocRoute? Route { get; private set; }
    public int? ApiStatus { get; private set; }
    public string? Error { get; private set; }
    public JsonElement? Result { get; private set; }

    public async Task OnGetAsync()
    {
        var auth = await HttpContext.AuthenticateAsync();
        Route = PocRoutes.All.FirstOrDefault(r => r.Scheme == auth.Properties?.Items[".AuthScheme"]);
        var accessToken = auth.Properties?.GetTokenValue("access_token");
        if (Route is null || accessToken is null)
        {
            Error = "This session has no access token for a known route. Sign out and sign in again.";
            return;
        }

        // Call the API that matches the route the user signed in with.
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/{Route.Api}/whoami");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        try
        {
            using var response = await httpClientFactory.CreateClient("api").SendAsync(request);
            ApiStatus = (int)response.StatusCode;
            if (response.IsSuccessStatusCode)
            {
                Result = await response.Content.ReadFromJsonAsync<JsonElement>();
            }
            else
            {
                Error = $"The API refused the call: {(int)response.StatusCode} {response.ReasonPhrase}. {response.Headers.WwwAuthenticate}";
            }
        }
        catch (HttpRequestException ex)
        {
            Error = $"The API could not be reached: {ex.Message}";
        }
    }
}
