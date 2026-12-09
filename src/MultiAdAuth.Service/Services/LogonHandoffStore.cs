using System.Collections.Concurrent;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Holds short-lived, single-claim SSO handoff payloads in memory between Lockscreen AD authentication
/// and the user-session MultiAdAuth.Agent startup.
/// </summary>
public sealed class LogonHandoffStore
{
    private readonly ConcurrentDictionary<string, LogonHandoffPayload> _pending = new(StringComparer.OrdinalIgnoreCase);

    public void Store(string localUsername, AdProfile profile, string adPassword, TimeSpan? ttl = null)
    {
        var key = NormalizeAccountName(localUsername);
        _pending[key] = new LogonHandoffPayload
        {
            Profile = profile,
            AdPassword = adPassword,
            ExpiresAtUtc = DateTimeOffset.UtcNow + (ttl ?? TimeSpan.FromMinutes(5))
        };
    }

    public LogonHandoffPayload? Claim(string callerWindowsIdentity)
    {
        var key = NormalizeAccountName(callerWindowsIdentity);
        if (!_pending.TryRemove(key, out var payload))
            return null;

        if (payload.ExpiresAtUtc < DateTimeOffset.UtcNow)
            return null;

        return payload;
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
