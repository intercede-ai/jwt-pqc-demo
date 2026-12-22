using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using IdentityServerHost.Quickstart.UI;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Open.IdentityServer;
using Open.IdentityServer.Models;
using Open.IdentityServer.Services;

namespace PqcIdp.Host.EntraMfa;

public sealed record EntraMfaViewModel(string ReturnUrl, string User, string Error = null);

/// <summary>The second factor for Entra: a page asking for a code. The code is a fixed test value (decisions D35).</summary>
[SecurityHeaders]
[AllowAnonymous]
[Route("entra-mfa")]
public sealed class EntraMfaController(
    EntraMfaOptions options, IIdentityServerInteractionService interaction, IServiceProvider services, ILogger<EntraMfaController> logger) : Controller
{
    [HttpGet]
    public async Task<IActionResult> Index(string returnUrl) =>
        await FindAsync(returnUrl) is { } found ? View(new EntraMfaViewModel(returnUrl, found.Entra.DisplayName)) : BadAttempt();

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Index(string returnUrl, string code, string button)
    {
        if (await FindAsync(returnUrl) is not { } found) return BadAttempt();
        var (context, entra) = found;

        if (button == "cancel")
        {
            await interaction.DenyAuthorizationAsync(context, AuthorizationError.AccessDenied);
            return Redirect(returnUrl);
        }

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(code?.Trim() ?? ""), Encoding.UTF8.GetBytes(options.TestCode)))
        {
            logger.LogInformation("Entra external MFA: wrong code for oid {Oid}", entra.ObjectId);
            return View(new EntraMfaViewModel(returnUrl, entra.DisplayName, "That code is not right. Check it and try again."));
        }

        // sub, acr and amr of the ID token come from here. The request id ties this check to this request.
        await HttpContext.SignInAsync(new IdentityServerUser(entra.Subject)
        {
            AuthenticationMethods = { options.Method },
            AdditionalClaims =
            {
                new Claim("acr", entra.Acr),
                new Claim(EntraInteractionResponseGenerator.RequestClaim, entra.RequestId),
            },
        });
        logger.LogInformation("Entra external MFA: passed for oid {Oid} in tenant {Tid}; reporting amr={Amr} acr={Acr}", entra.ObjectId, entra.TenantId, options.Method, entra.Acr);
        return Redirect(returnUrl);
    }

    /// <summary>The Entra request behind the return address, validated again; null if there is none.</summary>
    private async Task<(AuthorizationRequest Context, EntraRequest Entra)?> FindAsync(string returnUrl)
    {
        if (!options.Enabled || !interaction.IsValidReturnUrl(returnUrl)) return null;
        var context = await interaction.GetAuthorizationContextAsync(returnUrl);
        if (context?.Client.ClientId != options.ClientId) return null;
        var (entra, _) = await services.GetRequiredService<EntraRequestReader>().ReadAsync(context.Parameters);
        return entra is null ? null : (context, entra);
    }

    private ViewResult BadAttempt()
    {
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return View("Expired");
    }
}
