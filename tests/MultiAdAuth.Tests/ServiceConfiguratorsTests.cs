using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;
using MultiAdAuth.Service.Services;

namespace MultiAdAuth.Tests;

public sealed class ServiceConfiguratorsTests
{
    internal sealed class InMemoryRegistryStore : IRegistryStore
    {
        private readonly Dictionary<string, Dictionary<string, object>> _keys = new(StringComparer.OrdinalIgnoreCase);

        public string[] GetMultiString(string subKeyPath, string valueName)
            => TryGet(subKeyPath, valueName) is string[] arr ? arr : [];

        public void SetMultiString(string subKeyPath, string valueName, string[] values)
            => GetOrCreate(subKeyPath)[valueName] = values.ToArray();

        public string? GetString(string subKeyPath, string valueName)
            => TryGet(subKeyPath, valueName) as string;

        public void SetString(string subKeyPath, string valueName, string value)
            => GetOrCreate(subKeyPath)[valueName] = value;

        public int? GetDword(string subKeyPath, string valueName)
            => TryGet(subKeyPath, valueName) is int i ? i : null;

        public void SetDword(string subKeyPath, string valueName, int value)
            => GetOrCreate(subKeyPath)[valueName] = value;

        public void DeleteValue(string subKeyPath, string valueName)
        {
            if (_keys.TryGetValue(subKeyPath, out var dict))
                dict.Remove(valueName);
        }

        public void DeleteSubKeyTree(string subKeyPath)
        {
            var prefix = subKeyPath + "\\";
            var toRemove = _keys.Keys
                .Where(k => k.Equals(subKeyPath, StringComparison.OrdinalIgnoreCase) ||
                            k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .ToList();
            foreach (var k in toRemove)
                _keys.Remove(k);
        }

        public string[] GetSubKeyNames(string subKeyPath)
        {
            var prefix = subKeyPath + "\\";
            return _keys.Keys
                .Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(k => k[prefix.Length..])
                .Where(rest => !rest.Contains('\\'))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        public string[] GetValueNames(string subKeyPath)
            => _keys.TryGetValue(subKeyPath, out var dict) ? dict.Keys.ToArray() : [];

        public bool IsSubKeyEmpty(string subKeyPath)
        {
            var hasValues = _keys.TryGetValue(subKeyPath, out var dict) && dict.Count > 0;
            var hasSubKeys = GetSubKeyNames(subKeyPath).Length > 0;
            return !hasValues && !hasSubKeys;
        }

        public void EnsureAdminOnlySubKey(string subKeyPath)
        {
            GetOrCreate(subKeyPath);
        }

        private object? TryGet(string path, string name)
            => _keys.TryGetValue(path, out var dict) && dict.TryGetValue(name, out var val) ? val : null;

        private Dictionary<string, object> GetOrCreate(string path)
        {
            if (!_keys.TryGetValue(path, out var dict))
            {
                dict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                _keys[path] = dict;
            }
            return dict;
        }
    }

    [Fact]
    public void KerberosRegistryConfigurator_PreservesCorporateMappingsAndCleansManagedOnRemoval()
    {
        var reg = new InMemoryRegistryStore();
        reg.SetMultiString(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm\CORP-B.LOCAL", "SpnMappings", ["legacy-gpo.corp-b.local"]);

        var cfg = new KerberosRegistryConfigurator(reg);
        cfg.SyncRealms([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*.corp-b.local"],
                KdcAddresses = ["dc01.corp-b.local"],
                Enabled = true
            }
        ]);

        var mappings = reg.GetMultiString(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm\CORP-B.LOCAL", "SpnMappings");
        Assert.Contains("legacy-gpo.corp-b.local", mappings);
        Assert.Contains(".corp-b.local", mappings);

        var kdcs = reg.GetMultiString(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains\CORP-B.LOCAL", "KdcNames");
        Assert.Equal(["dc01.corp-b.local"], kdcs);

        cfg.ClearAllManaged();

        var afterClear = reg.GetMultiString(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm\CORP-B.LOCAL", "SpnMappings");
        Assert.Equal(["legacy-gpo.corp-b.local"], afterClear);
        Assert.Empty(reg.GetMultiString(@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains\CORP-B.LOCAL", "KdcNames"));
    }

    [Fact]
    public void KerberosRegistryConfigurator_RejectsUnsafeRealmNames()
    {
        var reg = new InMemoryRegistryStore();
        var cfg = new KerberosRegistryConfigurator(reg);

        Assert.Throws<ArgumentException>(() => cfg.RemoveRealm(@"..\..\Evil"));
    }

    [Fact]
    public void BrowserPolicyConfigurator_MergesWithoutOverwritingPreExistingPolicies()
    {
        var reg = new InMemoryRegistryStore();
        reg.SetString(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist", "*.primary-corp.local");

        var browser = new BrowserPolicyConfigurator(reg);
        browser.SyncAllowlist([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*.corp-b.local"],
                EnableBrowserAllowlist = true,
                Enabled = true
            }
        ]);

        var edgeList = reg.GetString(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist");
        Assert.Contains("*.primary-corp.local", edgeList);
        Assert.Contains("*.corp-b.local", edgeList);

        browser.ClearAllManaged();
        var afterClear = reg.GetString(@"SOFTWARE\Policies\Microsoft\Edge", "AuthServerAllowlist");
        Assert.Equal("*.primary-corp.local", afterClear);
    }

    [Fact]
    public void NrptConfigurator_CreatesAndCleansSplitDnsRules()
    {
        var reg = new InMemoryRegistryStore();
        var flushed = 0;
        var nrpt = new NrptConfigurator(reg, () => flushed++);

        var rules = nrpt.SyncNrptRules([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*.corp-b.local"],
                DnsServers = ["10.20.0.10", "invalid-ip"],
                EnableNrpt = true,
                Enabled = true
            }
        ]);

        Assert.Single(rules);
        Assert.Equal(1, flushed);
        Assert.Equal(2, reg.GetDword(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MultiAdAuth_CORP-B.LOCAL", "Version"));
        Assert.Equal("10.20.0.10", reg.GetString(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MultiAdAuth_CORP-B.LOCAL", "GenericDNSServers"));

        nrpt.ClearAllManaged();
        Assert.Empty(reg.GetSubKeyNames(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"));
        Assert.Equal(2, flushed);
    }

    [Fact]
    public void WorkgroupProtocolConfigurator_ManagesZoneMapWinRmAndCredSspSafely()
    {
        var reg = new InMemoryRegistryStore();
        reg.SetString(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client", "trusted_hosts", "existing-host.local");

        var wg = new WorkgroupProtocolConfigurator(reg);
        var (zones, winRm) = wg.SyncWorkgroupProtocols([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*.corp-b.local"],
                EnableZoneMap = true,
                EnableWinRmTrustedHosts = true,
                EnableCredSspDelegation = true,
                Enabled = true
            }
        ]);

        Assert.Contains("corp-b.local", zones);
        Assert.Contains("*.corp-b.local", winRm);
        Assert.Equal(1, reg.GetDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\corp-b.local", "*"));

        var trustedHosts = reg.GetString(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client", "trusted_hosts");
        Assert.Contains("existing-host.local", trustedHosts);
        Assert.Contains("*.corp-b.local", trustedHosts);

        Assert.Equal(1, reg.GetDword(@"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation", "AllowFreshCredentialsWhenNTLMOnly"));
        Assert.Equal("TERMSRV/*.corp-b.local", reg.GetString(@"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\AllowFreshCredentialsWhenNTLMOnly", "1"));

        wg.ClearAllManaged();
        Assert.Null(reg.GetDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\corp-b.local", "*"));
        Assert.Equal("existing-host.local", reg.GetString(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client", "trusted_hosts"));
        Assert.Null(reg.GetString(@"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\AllowFreshCredentialsWhenNTLMOnly", "1"));
    }

    [Fact]
    public void MachineJoinInfo_Detect_ReturnsValidStatus()
    {
        var info = MachineJoinInfo.Detect();
        Assert.NotEqual(MachineJoinKind.Unknown, info.Kind);
    }

    [Fact]
    public void Configurators_SanitizeUnsafeWildcardsAndCleanStaleLockscreenDomains()
    {
        var reg = new InMemoryRegistryStore();
        var lockscreen = new LockscreenRegistryConfigurator(reg);
        lockscreen.SyncConfiguredDomains([
            new RealmSystemConfig { Realm = "CORP-B.LOCAL", DnsDomain = "corp-b.local", Enabled = true }
        ]);
        Assert.Contains("corp-b.local", reg.GetMultiString(@"SOFTWARE\MultiAdAuth\Lockscreen", "Domains"));

        lockscreen.ClearAllManaged();
        Assert.DoesNotContain("corp-b.local", reg.GetMultiString(@"SOFTWARE\MultiAdAuth\Lockscreen", "Domains"));

        var browser = new BrowserPolicyConfigurator(reg);
        var allowed = browser.SyncAllowlist([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*", "evil.com,injected.com", "*.corp-b.local"],
                EnableBrowserAllowlist = true,
                Enabled = true
            }
        ]);
        Assert.DoesNotContain("*", allowed);
        Assert.DoesNotContain("evil.com,injected.com", allowed);
        Assert.Contains("*.corp-b.local", allowed);

        var flushes = 0;
        var nrpt = new NrptConfigurator(reg, () => flushes++);
        nrpt.SyncNrptRules([
            new RealmSystemConfig
            {
                Realm = "CORP-B.LOCAL",
                DnsDomain = "corp-b.local",
                HostPatterns = ["*.", "app.corp-b.local"],
                DnsServers = ["10", "172.28.0.11"],
                EnableNrpt = true,
                Enabled = true
            }
        ]);
        var names = reg.GetMultiString(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MultiAdAuth_CORP-B.LOCAL", "Name");
        Assert.DoesNotContain(".", names);
        Assert.Contains(".corp-b.local", names);
        Assert.Equal("172.28.0.11", reg.GetString(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MultiAdAuth_CORP-B.LOCAL", "GenericDNSServers"));
        Assert.Equal(1, flushes);
        nrpt.ClearAllManaged();
        Assert.Equal(2, flushes);
        nrpt.ClearAllManaged(); // No-op second clear should not flush again
        Assert.Equal(2, flushes);
    }
}
