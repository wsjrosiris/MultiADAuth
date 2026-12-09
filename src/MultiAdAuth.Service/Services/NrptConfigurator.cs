using System.Net;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Manages Windows Name Resolution Policy Table (NRPT) rules in HKLM for split-DNS AD environments.
/// </summary>
public sealed class NrptConfigurator
{
    private const string DnsPolicyConfigBase = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    private const string RulePrefix = "MultiAdAuth_";
    private const int DnsConfigPolicyGeneric = 8;

    private readonly IRegistryStore _registry;
    private readonly Action _flushDnsCache;

    public NrptConfigurator(IRegistryStore registry, Action? flushDnsCache = null)
    {
        _registry = registry;
        _flushDnsCache = flushDnsCache ?? DefaultFlushDnsCache;
    }

    private static void DefaultFlushDnsCache() => WindowsDnsSrvResolver.FlushDnsCache();

    public IReadOnlyList<string> SyncNrptRules(IReadOnlyList<RealmSystemConfig> realms)
    {
        var desiredRules = new Dictionary<string, (string[] Names, string Servers)>(StringComparer.OrdinalIgnoreCase);

        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || !cfg.EnableNrpt || cfg.DnsServers.Count == 0 || string.IsNullOrWhiteSpace(cfg.Realm))
                continue;

            var validServers = cfg.DnsServers
                .Select(s => s.Trim())
                .Where(s => IPAddress.TryParse(s, out _))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (validServers.Length == 0)
                continue;

            var realmKey = KerberosRegistryConfigurator.NormalizeSafeRealm(cfg.Realm);
            var ruleName = RulePrefix + realmKey;

            var namespaces = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(cfg.DnsDomain))
            {
                var d = cfg.DnsDomain.Trim().TrimEnd('.').ToLowerInvariant();
                namespaces.Add("." + d);
            }

            foreach (var raw in cfg.HostPatterns)
            {
                var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (p.StartsWith("*.", StringComparison.Ordinal))
                    namespaces.Add(p[1..]); // .domain.tld
                else if (p.StartsWith(".", StringComparison.Ordinal))
                    namespaces.Add(p);
                else if (!string.IsNullOrEmpty(p))
                    namespaces.Add(p);
            }

            if (namespaces.Count > 0)
            {
                desiredRules[ruleName] = (
                    namespaces.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray(),
                    string.Join(';', validServers));
            }
        }

        // Remove stale MultiAdAuth_* rules
        foreach (var subKey in _registry.GetSubKeyNames(DnsPolicyConfigBase))
        {
            if (subKey.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase) &&
                !desiredRules.ContainsKey(subKey))
            {
                _registry.DeleteSubKeyTree($@"{DnsPolicyConfigBase}\{subKey}");
            }
        }

        foreach (var (ruleName, (names, servers)) in desiredRules)
        {
            var path = $@"{DnsPolicyConfigBase}\{ruleName}";
            _registry.SetDword(path, "Version", 2);
            _registry.SetMultiString(path, "Name", names);
            _registry.SetString(path, "GenericDNSServers", servers);
            _registry.SetDword(path, "ConfigOptions", DnsConfigPolicyGeneric);
        }

        _flushDnsCache();

        return desiredRules.Select(kvp => $"{kvp.Key} ({string.Join(", ", kvp.Value.Names)} -> {kvp.Value.Servers})").ToList();
    }

    public void ClearAllManaged()
    {
        SyncNrptRules([]);
    }
}
