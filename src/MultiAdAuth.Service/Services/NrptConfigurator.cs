using System.Net;
using System.Net.Sockets;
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
        var accRules = new Dictionary<string, (HashSet<string> Names, HashSet<string> Servers)>(StringComparer.OrdinalIgnoreCase);

        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || !cfg.EnableNrpt || cfg.DnsServers.Count == 0 || string.IsNullOrWhiteSpace(cfg.Realm))
                continue;

            var validServers = cfg.DnsServers
                .Select(s => s.Trim())
                .Where(IsValidDnsServerIp)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (validServers.Length == 0)
                continue;

            var realmKey = KerberosRegistryConfigurator.NormalizeSafeRealm(cfg.Realm);
            var ruleName = RulePrefix + realmKey;

            if (!accRules.TryGetValue(ruleName, out var bucket))
            {
                bucket = (new HashSet<string>(StringComparer.OrdinalIgnoreCase), new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                accRules[ruleName] = bucket;
            }

            if (!string.IsNullOrWhiteSpace(cfg.DnsDomain))
            {
                var d = cfg.DnsDomain.Trim().TrimStart('*', '.').TrimEnd('.').ToLowerInvariant();
                if (!string.IsNullOrEmpty(d) && !d.Contains('\\') && !d.Contains('/'))
                    bucket.Names.Add("." + d);
            }

            foreach (var raw in cfg.HostPatterns)
            {
                var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (string.IsNullOrEmpty(p) || p == "*" || p.Contains('\\') || p.Contains('/'))
                    continue;

                if (p.StartsWith("*.", StringComparison.Ordinal))
                {
                    var suffix = p[2..];
                    if (!string.IsNullOrEmpty(suffix) && !suffix.Contains('*'))
                        bucket.Names.Add("." + suffix);
                }
                else if (p.StartsWith(".", StringComparison.Ordinal))
                {
                    var suffix = p[1..];
                    if (!string.IsNullOrEmpty(suffix) && !suffix.Contains('*'))
                        bucket.Names.Add(p);
                }
                else if (!p.Contains('*'))
                {
                    bucket.Names.Add(p);
                }
            }

            foreach (var srv in validServers)
                bucket.Servers.Add(srv);
        }

        var desiredRules = accRules
            .Where(kvp => kvp.Value.Names.Count > 0 && kvp.Value.Servers.Count > 0)
            .ToDictionary(
                kvp => kvp.Key,
                kvp => (
                    Names: kvp.Value.Names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray(),
                    Servers: string.Join(';', kvp.Value.Servers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))),
                StringComparer.OrdinalIgnoreCase);

        var changed = false;

        // Remove stale MultiAdAuth_* rules
        foreach (var subKey in _registry.GetSubKeyNames(DnsPolicyConfigBase))
        {
            if (subKey.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase) &&
                !desiredRules.ContainsKey(subKey))
            {
                _registry.DeleteSubKeyTree($@"{DnsPolicyConfigBase}\{subKey}");
                changed = true;
            }
        }

        foreach (var (ruleName, (names, servers)) in desiredRules)
        {
            var path = $@"{DnsPolicyConfigBase}\{ruleName}";
            _registry.SetDword(path, "Version", 2);
            _registry.SetMultiString(path, "Name", names);
            _registry.SetString(path, "GenericDNSServers", servers);
            _registry.SetDword(path, "ConfigOptions", DnsConfigPolicyGeneric);
            changed = true;
        }

        if (changed)
            _flushDnsCache();

        return desiredRules.Select(kvp => $"{kvp.Key} ({string.Join(", ", kvp.Value.Names)} -> {kvp.Value.Servers})").ToList();
    }

    public void ClearAllManaged()
    {
        SyncNrptRules([]);
    }

    private static bool IsValidDnsServerIp(string candidate)
    {
        if (!IPAddress.TryParse(candidate, out var ip))
            return false;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return candidate.Count(c => c == '.') == 3;

        return ip.AddressFamily == AddressFamily.InterNetworkV6 && candidate.Contains(':');
    }
}
