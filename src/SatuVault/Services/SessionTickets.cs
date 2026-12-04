using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace SatuVault.Services;

/// <summary>Connection details for one browser session. Lives only on the server, for a minute.</summary>
/// <summary>ItemId is null for a manually typed login (no vault credential was used).</summary>
public sealed record SessionTicket(string UserId, string ServerId, string? ItemId, string Protocol, string Host, int Port, string? Username, string? Password, string? PrivateKey, DateTimeOffset ExpiresAt);

/// <summary>
/// Single-use, short-lived handles. The start request puts decrypted credentials in here and
/// returns only the id; the WebSocket trades the id back for the details. Nothing is persisted.
/// </summary>
public sealed class SessionTickets(TimeProvider clock)
{
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(60);
    private readonly ConcurrentDictionary<string, SessionTicket> _tickets = new();

    public string Issue(SessionTicket t)
    {
        PurgeExpired();
        var id = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        _tickets[id] = t with { ExpiresAt = clock.GetUtcNow() + Ttl };
        return id;
    }

    /// <summary>Removes the ticket whether or not it is usable, so a stolen id works at most once.</summary>
    public SessionTicket? Consume(string id, string userId)
    {
        if (!_tickets.TryRemove(id, out var t)) return null;
        if (clock.GetUtcNow() >= t.ExpiresAt) return null;
        return t.UserId == userId ? t : null;
    }

    private void PurgeExpired()
    {
        var now = clock.GetUtcNow();
        foreach (var kv in _tickets)
            if (now >= kv.Value.ExpiresAt) _tickets.TryRemove(kv);
    }
}
