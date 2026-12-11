using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Manages Edge & Chrome AuthServerAllowlist / AuthNegotiateDelegateAllowlist policies
/// so integrated Windows Authentication (Kerberos/Negotiate) works seamlessly on external AD domains.
/// </summary>
public sealed class BrowserPolicyConfigurator
{
    private const string EdgePolicyPath = @"SOFTWARE\Policies\Microsoft\Edge";
    private const string ChromePolicyPath = @"SOFTWARE\Policies\Google\Chrome";
    private const string StatePath = @"SOFTWARE\MultiAdAuth\ManagedState\Browser";

    private readonly IRegistryStore _registry;

    public BrowserPolicyConfigurator(IRegistryStore registry)
    {
        _registry = registry;
    }

    public IReadOnlyList<string> SyncAllowlist(IReadOnlyList<RealmSystemConfig> realms)
    {
        var desiredPatterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var realm in realms)
        {
            if (!realm.Enabled || !realm.EnableBrowserAllowlist)
                continue;

            foreach (var raw in realm.HostPatterns)
            {
                var normalized = NormalizeBrowserPattern(raw);
                if (!string.IsNullOrEmpty(normalized))
                    desiredPatterns.Add(normalized);
            }

            if (!string.IsNullOrWhiteSpace(realm.DnsDomain))
            {
                var d = NormalizeBrowserDomain(realm.DnsDomain);
                if (!string.IsNullOrEmpty(d))
                {
                    desiredPatterns.Add($"*.{d}");
                    desiredPatterns.Add(d);
                }
            }
        }

        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(StatePath, "ManagedAllowlist"),
            StringComparer.OrdinalIgnoreCase);

        var sortedDesired = desiredPatterns.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

        MergeAllowlistValue(EdgePolicyPath, "AuthServerAllowlist", prevManaged, sortedDesired);
        MergeAllowlistValue(EdgePolicyPath, "AuthNegotiateDelegateAllowlist", prevManaged, sortedDesired);
        MergeAllowlistValue(ChromePolicyPath, "AuthServerAllowlist", prevManaged, sortedDesired);
        MergeAllowlistValue(ChromePolicyPath, "AuthNegotiateDelegateAllowlist", prevManaged, sortedDesired);

        _registry.SetMultiString(StatePath, "ManagedAllowlist", sortedDesired.ToArray());

        return sortedDesired;
    }

    public void ClearAllManaged()
    {
        SyncAllowlist([]);
    }

    private void MergeAllowlistValue(
        string policyKeyPath,
        string valueName,
        HashSet<string> prevManaged,
        IReadOnlyList<string> desiredManaged)
    {
        var existingRaw = _registry.GetString(policyKeyPath, valueName) ?? string.Empty;
        var existingItems = existingRaw
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var merged = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in existingItems)
        {
            if (!prevManaged.Contains(item))
                merged.Add(item);
        }

        foreach (var item in desiredManaged)
        {
            merged.Add(item);
        }

        if (merged.Count == 0)
        {
            _registry.DeleteValue(policyKeyPath, valueName);
        }
        else
        {
            var joined = string.Join(',', merged.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
            _registry.SetString(policyKeyPath, valueName, joined);
        }
    }

    private static string NormalizeBrowserPattern(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
        if (p == "*" || p == "*." || p.Contains(',') || p.Contains(';') ||
            p.Contains('\\') || p.Contains('/') || p.Any(char.IsWhiteSpace))
        {
            return string.Empty;
        }

        if (p.StartsWith('.'))
        {
            var suffix = p[1..];
            return string.IsNullOrEmpty(suffix) || suffix.Contains('*') ? string.Empty : "*." + suffix;
        }

        if (p.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = p[2..];
            return string.IsNullOrEmpty(suffix) || suffix.Contains('*') ? string.Empty : "*." + suffix;
        }

        return p.Contains('*') ? string.Empty : p;
    }

    private static string NormalizeBrowserDomain(string raw)
    {
        var d = NormalizeBrowserPattern(raw);
        return d.StartsWith("*.", StringComparison.Ordinal) ? string.Empty : d;
    }
}
