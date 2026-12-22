using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Open.IdentityServer;
using Open.IdentityServer.Models;
using Open.IdentityServer.ResponseHandling;
using Open.IdentityServer.Services;
using Open.IdentityServer.Stores.Default;
using Open.IdentityServer.Validation;
using PqcIdp.Shared;

namespace PqcIdp.Host.EntraMfa;

public static class EntraMfaExtensions
{
    /// <summary>Hooks the Entra step into RSK through its public extension points; RSK itself is unchanged.</summary>
    public static IIdentityServerBuilder AddEntraMfa(this IIdentityServerBuilder builder, EntraMfaOptions options)
    {
        builder.Services.AddSingleton(options);
        if (!MfaMethods.All.ContainsKey(options.Method))
        {
            throw new InvalidOperationException(
                $"EntraMfa:Method is '{options.Method}'. Entra accepts one of: {string.Join(", ", MfaMethods.All.Keys)}.");
        }
        if (!options.Enabled) return builder;

        if (string.IsNullOrWhiteSpace(options.TestCode)) throw new InvalidOperationException("EntraMfa:TestCode is empty.");

        builder.Services.AddSingleton<IConfigurationManager<OpenIdConnectConfiguration>>(
            new ConfigurationManager<OpenIdConnectConfiguration>(options.MetadataAddress, new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever { RequireHttps = true }));
        builder.Services.AddSingleton<EntraRequestReader>();
        builder.AddCustomAuthorizeRequestValidator<EntraAuthorizeRequestValidator>();
        builder.AddAuthorizeInteractionResponseGenerator<EntraInteractionResponseGenerator>();
        // Keep authorize requests on the server while the user is at a page. By default RSK puts
        // the whole request in the URL, and Entra's id_token_hint holds personal data.
        builder.AddAuthorizationParametersMessageStore<DistributedCacheAuthorizationParametersMessageStore>();
        return builder;
    }

    /// <summary>Entra as a client: implicit flow, ID token only, RS256 only, one redirect address.</summary>
    public static Client Client(EntraMfaOptions options) => new()
    {
        ClientId = options.ClientId,
        ClientName = "Microsoft Entra external MFA",
        AllowedGrantTypes = GrantTypes.Implicit,
        RequireClientSecret = false,
        AllowAccessTokensViaBrowser = false,
        RedirectUris = { options.RedirectUri },
        AllowedScopes = { "openid" },
        AllowedIdentityTokenSigningAlgorithms = { PocRoutes.RS256 },
        IdentityTokenLifetime = 300,
        RequireConsent = false,
    };

    /// <summary>
    /// Entra requires a Content-Length on the discovery document; RSK sends it, and the key set,
    /// chunked. Both are small, so buffer them and say how long they are.
    /// </summary>
    public static void UseDiscoveryContentLength(this IApplicationBuilder app) =>
        app.UseWhen(c => c.Request.Path.StartsWithSegments("/.well-known"), branch => branch.Use(async (context, next) =>
        {
            var original = context.Response.Body;
            using var buffer = new MemoryStream();
            context.Response.Body = buffer;
            try
            {
                await next(context);
            }
            finally
            {
                context.Response.Body = original;
            }
            context.Response.ContentLength = buffer.Length;
            buffer.Position = 0;
            await buffer.CopyToAsync(original);
        }));
}

/// <summary>Refuses an Entra request at the door unless its id_token_hint and claims are good.</summary>
public sealed class EntraAuthorizeRequestValidator(EntraMfaOptions options, EntraRequestReader reader) : ICustomAuthorizeRequestValidator
{
    public async Task ValidateAsync(CustomAuthorizeRequestValidationContext context)
    {
        var request = context.Result.ValidatedRequest;
        if (request.ClientId != options.ClientId) return;
        var (_, error) = await reader.ReadAsync(request.Raw);
        if (error is null) return;
        context.Result.IsError = true;
        context.Result.Error = "invalid_request";
        context.Result.ErrorDescription = "The request is not a valid Entra external MFA request.";
    }
}

/// <summary>
/// Sends every Entra request to the MFA page. An existing sign-in never counts: only the check made
/// for this very request does.
/// </summary>
public sealed class EntraInteractionResponseGenerator(
    TimeProvider clock, ILogger<AuthorizeInteractionResponseGenerator> logger, IConsentService consentService,
    IProfileService profile, ITelemetryService telemetry, EntraMfaOptions options, EntraRequestReader reader)
    : AuthorizeInteractionResponseGenerator(clock, logger, consentService, profile, telemetry)
{
    public const string RequestClaim = "entra_mfa_request";

    public override async Task<InteractionResponse> ProcessInteractionAsync(ValidatedAuthorizeRequest request, ConsentResponse consent = null)
    {
        // Other clients, and a cancelled attempt, follow RSK's normal rules.
        if (request.ClientId != options.ClientId || consent is { Granted: false }) return await base.ProcessInteractionAsync(request, consent);

        var (entra, error) = await reader.ReadAsync(request.Raw);
        if (error is not null) return new InteractionResponse { Error = "access_denied" };

        return request.Subject.FindFirst(RequestClaim)?.Value == entra.RequestId
            ? new InteractionResponse()
            : new InteractionResponse { RedirectUrl = "/entra-mfa" };
    }
}
