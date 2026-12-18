using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Caching.Memory;

namespace PqcIdp.TestSite.Sessions;

/// <summary>
/// Keeps authentication tickets, tokens included, on the server; the cookie carries only a
/// random session key (brief, Phase 4). In memory, so sessions end when the site restarts:
/// enough for a single-instance POC. A real deployment would use a distributed cache.
/// </summary>
public sealed class MemoryTicketStore(IMemoryCache cache) : ITicketStore
{
    private const string Prefix = "ticket:";

    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var key = Guid.NewGuid().ToString("N");
        Set(key, ticket);
        return Task.FromResult(key);
    }

    public Task RenewAsync(string key, AuthenticationTicket ticket)
    {
        Set(key, ticket);
        return Task.CompletedTask;
    }

    public Task<AuthenticationTicket?> RetrieveAsync(string key) =>
        Task.FromResult(cache.Get<AuthenticationTicket>(Prefix + key));

    public Task RemoveAsync(string key)
    {
        cache.Remove(Prefix + key);
        return Task.CompletedTask;
    }

    private void Set(string key, AuthenticationTicket ticket)
    {
        var options = new MemoryCacheEntryOptions();
        if (ticket.Properties.ExpiresUtc is { } expires) options.AbsoluteExpiration = expires;
        else options.SlidingExpiration = TimeSpan.FromHours(1);
        cache.Set(Prefix + key, ticket, options);
    }
}

/// <summary>Points the cookie scheme at the ticket store when server-side sessions are on.</summary>
public sealed class TicketStoreSetup(MemoryTicketStore store) :
    Microsoft.Extensions.Options.IPostConfigureOptions<CookieAuthenticationOptions>
{
    public void PostConfigure(string? name, CookieAuthenticationOptions options)
    {
        if (name == CookieAuthenticationDefaults.AuthenticationScheme) options.SessionStore = store;
    }
}
