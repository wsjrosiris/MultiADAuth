using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Maintains HKLM\SOFTWARE\MultiAdAuth\Lockscreen configuration read by the native Credential Provider DLL.
/// </summary>
public sealed class LockscreenRegistryConfigurator
{
    private const string LockscreenBase = @"SOFTWARE\MultiAdAuth\Lockscreen";

    private readonly IRegistryStore _registry;

    public LockscreenRegistryConfigurator(IRegistryStore registry)
    {
        _registry = registry;
    }

    public void SyncConfiguredDomains(IEnumerable<RealmSystemConfig> realms)
    {
        var domains = realms
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DnsDomain))
            .Select(r => r.DnsDomain.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (domains.Length > 0)
        {
            MergeDomains(domains);
        }
    }

    public void SetLockscreenDomains(IReadOnlyList<string> domains)
    {
        var clean = domains
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        _registry.SetMultiString(LockscreenBase, "Domains", clean);
        _registry.SetDword(LockscreenBase, "Enabled", 1);
    }

    private void MergeDomains(string[] newDomains)
    {
        var existing = _registry.GetMultiString(LockscreenBase, "Domains");
        var merged = existing
            .Concat(newDomains)
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        _registry.SetMultiString(LockscreenBase, "Domains", merged);
        if (_registry.GetDword(LockscreenBase, "Enabled") is null)
            _registry.SetDword(LockscreenBase, "Enabled", 1);
    }
}
