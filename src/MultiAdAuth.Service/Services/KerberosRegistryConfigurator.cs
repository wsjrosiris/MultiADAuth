using System.Text.RegularExpressions;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Configures Windows Kerberos HostToRealm SPN mappings and Realm KDC/KdcProxy routing in HKLM,
/// while tracking managed entries so pre-existing corporate settings are never clobbered.
/// </summary>
public sealed partial class KerberosRegistryConfigurator
{
    private const string HostToRealmBase = @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm";
    private const string DomainsBase = @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains";
    private const string StateBase = @"SOFTWARE\MultiAdAuth\ManagedState\Kerberos";

    private readonly IRegistryStore _registry;

    public KerberosRegistryConfigurator(IRegistryStore registry)
    {
        _registry = registry;
    }

    public (List<string> ManagedRealms, List<string> ManagedMappings) SyncRealms(IReadOnlyList<RealmSystemConfig> realms)
    {
        var previousRealms = _registry.GetMultiString(StateBase, "ManagedRealms");
        var desiredByRealm = new Dictionary<string, RealmSystemConfig>(StringComparer.OrdinalIgnoreCase);

        foreach (var cfg in realms)
        {
            if (!cfg.Enabled || string.IsNullOrWhiteSpace(cfg.Realm))
                continue;

            var realm = NormalizeSafeRealm(cfg.Realm);
            if (!desiredByRealm.TryGetValue(realm, out var existing))
            {
                desiredByRealm[realm] = new RealmSystemConfig
                {
                    ProfileId = cfg.ProfileId,
                    Realm = realm,
                    DnsDomain = cfg.DnsDomain,
                    HostPatterns = [.. cfg.HostPatterns],
                    KdcAddresses = [.. cfg.KdcAddresses],
                    KdcProxyUrl = cfg.KdcProxyUrl,
                    DnsServers = [.. cfg.DnsServers],
                    EnableBrowserAllowlist = cfg.EnableBrowserAllowlist,
                    EnableNrpt = cfg.EnableNrpt,
                    Enabled = cfg.Enabled
                };
            }
            else
            {
                if (string.IsNullOrWhiteSpace(existing.DnsDomain) && !string.IsNullOrWhiteSpace(cfg.DnsDomain))
                    existing.DnsDomain = cfg.DnsDomain;
                existing.HostPatterns.AddRange(cfg.HostPatterns);
                existing.KdcAddresses.AddRange(cfg.KdcAddresses);
                if (string.IsNullOrWhiteSpace(existing.KdcProxyUrl))
                    existing.KdcProxyUrl = cfg.KdcProxyUrl;
            }
        }

        // Remove realms no longer managed
        foreach (var oldRealm in previousRealms)
        {
            if (!desiredByRealm.ContainsKey(oldRealm))
            {
                RemoveRealmInternal(oldRealm);
            }
        }

        var allMappings = new List<string>();
        foreach (var (realm, cfg) in desiredByRealm)
        {
            var desiredMappings = RoutingMatcher.ToKerberosSpnMappings(cfg.HostPatterns, cfg.DnsDomain);
            MergeMultiStringWithState(
                $@"{HostToRealmBase}\{realm}",
                "SpnMappings",
                $@"{StateBase}\Realms\{realm}",
                "SpnMappings",
                desiredMappings,
                deleteSubKeyIfEmpty: true);

            allMappings.AddRange(desiredMappings.Select(m => $"{m} -> {realm}"));

            var cleanKdcs = cfg.KdcAddresses
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Select(k => k.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            MergeMultiStringWithState(
                $@"{DomainsBase}\{realm}",
                "KdcNames",
                $@"{StateBase}\Realms\{realm}",
                "KdcNames",
                cleanKdcs,
                deleteSubKeyIfEmpty: true);

            if (!string.IsNullOrWhiteSpace(cfg.KdcProxyUrl))
            {
                MergeMultiStringWithState(
                    $@"{DomainsBase}\{realm}",
                    "KdcProxyServer",
                    $@"{StateBase}\Realms\{realm}",
                    "KdcProxyServer",
                    [cfg.KdcProxyUrl.Trim()],
                    deleteSubKeyIfEmpty: true);
            }
            else
            {
                MergeMultiStringWithState(
                    $@"{DomainsBase}\{realm}",
                    "KdcProxyServer",
                    $@"{StateBase}\Realms\{realm}",
                    "KdcProxyServer",
                    [],
                    deleteSubKeyIfEmpty: true);
            }
        }

        var managedRealms = desiredByRealm.Keys.OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToArray();
        _registry.SetMultiString(StateBase, "ManagedRealms", managedRealms);

        return (managedRealms.ToList(), allMappings);
    }

    public void RemoveRealm(string realm)
    {
        var safeRealm = NormalizeSafeRealm(realm);
        RemoveRealmInternal(safeRealm);

        var remaining = _registry.GetMultiString(StateBase, "ManagedRealms")
            .Where(r => !r.Equals(safeRealm, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        _registry.SetMultiString(StateBase, "ManagedRealms", remaining);
    }

    public void ClearAllManaged()
    {
        var previousRealms = _registry.GetMultiString(StateBase, "ManagedRealms");
        foreach (var realm in previousRealms)
        {
            RemoveRealmInternal(realm);
        }
        _registry.SetMultiString(StateBase, "ManagedRealms", []);
    }

    private void RemoveRealmInternal(string realm)
    {
        MergeMultiStringWithState(
            $@"{HostToRealmBase}\{realm}",
            "SpnMappings",
            $@"{StateBase}\Realms\{realm}",
            "SpnMappings",
            [],
            deleteSubKeyIfEmpty: true);

        MergeMultiStringWithState(
            $@"{DomainsBase}\{realm}",
            "KdcNames",
            $@"{StateBase}\Realms\{realm}",
            "KdcNames",
            [],
            deleteSubKeyIfEmpty: true);

        MergeMultiStringWithState(
            $@"{DomainsBase}\{realm}",
            "KdcProxyServer",
            $@"{StateBase}\Realms\{realm}",
            "KdcProxyServer",
            [],
            deleteSubKeyIfEmpty: true);

        _registry.DeleteSubKeyTree($@"{StateBase}\Realms\{realm}");
    }

    private void MergeMultiStringWithState(
        string targetKeyPath,
        string targetValueName,
        string stateKeyPath,
        string stateValueName,
        IReadOnlyList<string> newManagedValues,
        bool deleteSubKeyIfEmpty)
    {
        var currentValues = _registry.GetMultiString(targetKeyPath, targetValueName);
        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(stateKeyPath, stateValueName),
            StringComparer.OrdinalIgnoreCase);

        // Preserve entries not owned by MultiAdAuth
        var merged = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var v in currentValues)
        {
            if (!string.IsNullOrWhiteSpace(v) && !prevManaged.Contains(v))
                merged.Add(v);
        }

        foreach (var v in newManagedValues)
        {
            if (!string.IsNullOrWhiteSpace(v))
                merged.Add(v.Trim());
        }

        if (merged.Count == 0)
        {
            _registry.DeleteValue(targetKeyPath, targetValueName);
            if (deleteSubKeyIfEmpty && _registry.IsSubKeyEmpty(targetKeyPath))
                _registry.DeleteSubKeyTree(targetKeyPath);
        }
        else
        {
            _registry.SetMultiString(targetKeyPath, targetValueName, merged.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray());
        }

        _registry.SetMultiString(stateKeyPath, stateValueName, newManagedValues.ToArray());
    }

    public static string NormalizeSafeRealm(string realm)
    {
        var trimmed = realm.Trim().ToUpperInvariant();
        if (!SafeRealmRegex().IsMatch(trimmed))
            throw new ArgumentException($"Invalid Kerberos realm name '{realm}'.", nameof(realm));
        return trimmed;
    }

    [GeneratedRegex(@"^[A-Z0-9][A-Z0-9._-]{0,253}$")]
    private static partial Regex SafeRealmRegex();
}
