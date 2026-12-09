using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Configures Windows protocols needed specifically on non-domain-joined (Workgroup / Standalone)
/// clients and servers: Internet Intranet ZoneMap, WinRM Client TrustedHosts, and optional RDP CredSSP delegation.
/// </summary>
public sealed class WorkgroupProtocolConfigurator
{
    private const string ZoneMapDomainsBase = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains";
    private const string WsManClientPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client";
    private const string CredDelegationBase = @"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation";
    private const string StatePath = @"SOFTWARE\MultiAdAuth\ManagedState\Workgroup";

    private readonly IRegistryStore _registry;

    public WorkgroupProtocolConfigurator(IRegistryStore registry)
    {
        _registry = registry;
    }

    public (List<string> ZoneMapDomains, List<string> WinRmHosts) SyncWorkgroupProtocols(IReadOnlyList<RealmSystemConfig> realms)
    {
        var zoneDomains = SyncZoneMap(realms);
        var winRmHosts = SyncWinRmTrustedHosts(realms);
        SyncCredSspDelegation(realms);
        return (zoneDomains, winRmHosts);
    }

    public void ClearAllManaged()
    {
        SyncWorkgroupProtocols([]);
    }

    private List<string> SyncZoneMap(IReadOnlyList<RealmSystemConfig> realms)
    {
        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || !cfg.EnableZoneMap)
                continue;

            if (!string.IsNullOrWhiteSpace(cfg.DnsDomain))
                desired.Add(cfg.DnsDomain.Trim().TrimStart('*', '.').TrimEnd('.').ToLowerInvariant());

            foreach (var raw in cfg.HostPatterns)
            {
                var clean = raw.Trim().TrimStart('*', '.').TrimEnd('.').ToLowerInvariant();
                if (!string.IsNullOrEmpty(clean) && !clean.Contains('*') && !clean.Contains('\\'))
                    desired.Add(clean);
            }
        }

        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(StatePath, "ManagedZoneMapDomains"),
            StringComparer.OrdinalIgnoreCase);

        foreach (var oldDomain in prevManaged)
        {
            if (!desired.Contains(oldDomain))
            {
                _registry.DeleteValue($@"{ZoneMapDomainsBase}\{oldDomain}", "*");
                _registry.DeleteSubKeyTree($@"{ZoneMapDomainsBase}\{oldDomain}");
            }
        }

        var actuallyManaged = new List<string>();
        foreach (var domain in desired.OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
        {
            var keyPath = $@"{ZoneMapDomainsBase}\{domain}";
            var existingZone = _registry.GetDword(keyPath, "*");
            if (existingZone is null || prevManaged.Contains(domain))
            {
                _registry.SetDword(keyPath, "*", 1); // 1 = Local Intranet Zone
                actuallyManaged.Add(domain);
            }
        }

        _registry.SetMultiString(StatePath, "ManagedZoneMapDomains", actuallyManaged.ToArray());
        return actuallyManaged;
    }

    private List<string> SyncWinRmTrustedHosts(IReadOnlyList<RealmSystemConfig> realms)
    {
        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || !cfg.EnableWinRmTrustedHosts)
                continue;

            foreach (var raw in cfg.HostPatterns)
            {
                var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (p.StartsWith('.'))
                    p = "*" + p;
                if (!string.IsNullOrEmpty(p))
                    desired.Add(p);
            }

            if (!string.IsNullOrWhiteSpace(cfg.DnsDomain))
                desired.Add("*." + cfg.DnsDomain.Trim().TrimEnd('.').ToLowerInvariant());
        }

        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(StatePath, "ManagedWinRmTrustedHosts"),
            StringComparer.OrdinalIgnoreCase);

        var currentRaw = _registry.GetString(WsManClientPath, "trusted_hosts") ?? string.Empty;
        if (currentRaw.Trim() == "*")
        {
            // Keep existing wildcard-all policy untouched
            _registry.SetMultiString(StatePath, "ManagedWinRmTrustedHosts", []);
            return ["*"];
        }

        var merged = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in currentRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!prevManaged.Contains(item))
                merged.Add(item);
        }

        var sortedDesired = desired.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var item in sortedDesired)
            merged.Add(item);

        if (merged.Count == 0)
            _registry.DeleteValue(WsManClientPath, "trusted_hosts");
        else
            _registry.SetString(WsManClientPath, "trusted_hosts", string.Join(',', merged.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)));

        _registry.SetMultiString(StatePath, "ManagedWinRmTrustedHosts", sortedDesired.ToArray());
        return sortedDesired;
    }

    private void SyncCredSspDelegation(IReadOnlyList<RealmSystemConfig> realms)
    {
        var desiredSpns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || !cfg.EnableCredSspDelegation)
                continue;

            foreach (var raw in cfg.HostPatterns)
            {
                var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (p.StartsWith('.'))
                    p = "*" + p;
                if (!string.IsNullOrEmpty(p))
                    desiredSpns.Add($"TERMSRV/{p}");
            }

            if (!string.IsNullOrWhiteSpace(cfg.DnsDomain))
                desiredSpns.Add($"TERMSRV/*.{cfg.DnsDomain.Trim().TrimEnd('.').ToLowerInvariant()}");
        }

        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(StatePath, "ManagedCredSspSpns"),
            StringComparer.OrdinalIgnoreCase);

        var sortedDesired = desiredSpns.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        SyncCredSspList("AllowFreshCredentials", prevManaged, sortedDesired);
        SyncCredSspList("AllowFreshCredentialsWhenNTLMOnly", prevManaged, sortedDesired);

        _registry.SetMultiString(StatePath, "ManagedCredSspSpns", sortedDesired.ToArray());
    }

    private void SyncCredSspList(string policyName, HashSet<string> prevManaged, IReadOnlyList<string> desired)
    {
        var subKey = $@"{CredDelegationBase}\{policyName}";
        // Preserve any non-managed entries if present
        var preserved = new List<string>();
        var idx = 1;
        while (true)
        {
            var val = _registry.GetString(subKey, idx.ToString());
            if (val is null)
                break;
            if (!prevManaged.Contains(val))
                preserved.Add(val);
            _registry.DeleteValue(subKey, idx.ToString());
            idx++;
        }

        var combined = preserved
            .Concat(desired)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (combined.Count == 0)
        {
            _registry.DeleteSubKeyTree(subKey);
            if (prevManaged.Count > 0)
                _registry.DeleteValue(CredDelegationBase, policyName);
            return;
        }

        _registry.SetDword(CredDelegationBase, policyName, 1);
        for (int i = 0; i < combined.Count; i++)
        {
            _registry.SetString(subKey, (i + 1).ToString(), combined[i]);
        }
    }
}
