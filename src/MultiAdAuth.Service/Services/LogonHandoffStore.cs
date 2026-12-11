using System.Collections.Concurrent;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Holds short-lived, single-claim SSO handoff payloads in memory between Lockscreen AD authentication
/// and the user-session MultiAdAuth.Agent startup.
/// </summary>
public sealed class LogonHandoffStore
{
    private sealed record Entry(string? UserSid, string? FullIdentity, string? SamAccount, LogonHandoffPayload Payload);

    private readonly ConcurrentDictionary<string, Entry> _pending = new(StringComparer.OrdinalIgnoreCase);

    public void Store(
        string localUsername,
        AdProfile profile,
        string adPassword,
        TimeSpan? ttl = null,
        string? localUserSid = null)
    {
        SweepExpired();

        var payload = new LogonHandoffPayload
        {
            Profile = profile,
            AdPassword = adPassword,
            ExpiresAtUtc = DateTimeOffset.UtcNow + (ttl ?? TimeSpan.FromMinutes(5))
        };

        if (!string.IsNullOrWhiteSpace(localUserSid))
        {
            var sid = localUserSid.Trim();
            _pending[$"sid:{sid}"] = new Entry(sid, null, null, payload);
            return;
        }

        var sam = NormalizeAccountName(localUsername);
        _pending[$"sam:{sam}"] = new Entry(null, localUsername.Trim(), sam, payload);
    }

    public LogonHandoffPayload? Claim(string callerWindowsIdentity, string? callerSid = null)
    {
        SweepExpired();

        if (!string.IsNullOrWhiteSpace(callerSid))
        {
            var sidKey = $"sid:{callerSid.Trim()}";
            if (_pending.TryRemove(sidKey, out var sidEntry))
            {
                return sidEntry.Payload.ExpiresAtUtc >= DateTimeOffset.UtcNow
                    ? sidEntry.Payload
                    : null;
            }
        }

        // Fallback matching only when an entry was explicitly stored without a SID (e.g., in-memory tests)
        var sam = NormalizeAccountName(callerWindowsIdentity);
        if (string.IsNullOrEmpty(sam))
            return null;

        if (_pending.TryRemove($"sam:{sam}", out var entry))
        {
            return entry.Payload.ExpiresAtUtc >= DateTimeOffset.UtcNow
                ? entry.Payload
                : null;
        }

        return null;
    }

    private void SweepExpired()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kvp in _pending)
        {
            if (kvp.Value.Payload.ExpiresAtUtc < now)
                _pending.TryRemove(kvp.Key, out _);
        }
    }

    public static string NormalizeAccountName(string identity)
    {
        if (string.IsNullOrWhiteSpace(identity))
            return string.Empty;

        var trimmed = identity.Trim();
        var slash = trimmed.IndexOf('\\');
        return (slash >= 0 && slash < trimmed.Length - 1 ? trimmed[(slash + 1)..] : trimmed).ToLowerInvariant();
    }
}
