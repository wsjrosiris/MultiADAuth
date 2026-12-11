using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

/// <summary>
/// Maintains HKLM\SOFTWARE\MultiAdAuth\Lockscreen configuration read by the native Credential Provider DLL.
/// </summary>
public sealed class LockscreenRegistryConfigurator
{
    private const string LockscreenBase = @"SOFTWARE\MultiAdAuth\Lockscreen";
    private const string StateBase = @"SOFTWARE\MultiAdAuth\ManagedState\Lockscreen";

    private readonly IRegistryStore _registry;

    public LockscreenRegistryConfigurator(IRegistryStore registry)
    {
        _registry = registry;
    }

    public void SyncConfiguredDomains(IEnumerable<RealmSystemConfig> realms)
    {
        var desiredManaged = realms
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DnsDomain))
            .Select(r => r.DnsDomain.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => !d.Contains('\\') && !d.Contains('/') && !d.Contains('*'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var prevManaged = new HashSet<string>(
            _registry.GetMultiString(StateBase, "ManagedDomains"),
            StringComparer.OrdinalIgnoreCase);

        var existing = _registry.GetMultiString(LockscreenBase, "Domains");
        var merged = existing
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().ToLowerInvariant())
            .Where(d => !prevManaged.Contains(d))
            .Concat(desiredManaged)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        _registry.SetMultiString(LockscreenBase, "Domains", merged);
        _registry.SetMultiString(StateBase, "ManagedDomains", desiredManaged);
        if (merged.Length > 0 && _registry.GetDword(LockscreenBase, "Enabled") is null)
            _registry.SetDword(LockscreenBase, "Enabled", 1);
    }

    public void SetLockscreenDomains(IReadOnlyList<string> domains)
    {
        var clean = domains
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => !d.Contains('\\') && !d.Contains('/') && !d.Contains('*'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        _registry.SetMultiString(LockscreenBase, "Domains", clean);
        _registry.SetMultiString(StateBase, "ManagedDomains", []);
        _registry.SetDword(LockscreenBase, "Enabled", 1);
    }

    public void ClearAllManaged()
    {
        SyncConfiguredDomains([]);
    }
}
