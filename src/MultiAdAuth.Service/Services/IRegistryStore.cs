using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace MultiAdAuth.Service.Services;

public interface IRegistryStore
{
    string[] GetMultiString(string subKeyPath, string valueName);
    void SetMultiString(string subKeyPath, string valueName, string[] values);
    string? GetString(string subKeyPath, string valueName);
    void SetString(string subKeyPath, string valueName, string value);
    int? GetDword(string subKeyPath, string valueName);
    void SetDword(string subKeyPath, string valueName, int value);
    void DeleteValue(string subKeyPath, string valueName);
    void DeleteSubKeyTree(string subKeyPath);
    string[] GetSubKeyNames(string subKeyPath);
    string[] GetValueNames(string subKeyPath);
    bool IsSubKeyEmpty(string subKeyPath);
    void EnsureAdminOnlySubKey(string subKeyPath);
}

public sealed class WindowsRegistryStore : IRegistryStore
{
    public string[] GetMultiString(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        if (key?.GetValue(valueName) is string[] arr)
            return arr;
        return [];
    }

    public void SetMultiString(string subKeyPath, string valueName, string[] values)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(subKeyPath, writable: true);
        key.SetValue(valueName, values, RegistryValueKind.MultiString);
    }

    public string? GetString(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        return key?.GetValue(valueName) as string;
    }

    public void SetString(string subKeyPath, string valueName, string value)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(subKeyPath, writable: true);
        key.SetValue(valueName, value, RegistryValueKind.String);
    }

    public int? GetDword(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        var val = key?.GetValue(valueName);
        return val is int i ? i : null;
    }

    public void SetDword(string subKeyPath, string valueName, int value)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(subKeyPath, writable: true);
        key.SetValue(valueName, value, RegistryValueKind.DWord);
    }

    public void DeleteValue(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: true);
        key?.DeleteValue(valueName, throwOnMissingValue: false);
    }

    public void DeleteSubKeyTree(string subKeyPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        baseKey.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
    }

    public string[] GetSubKeyNames(string subKeyPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        return key?.GetSubKeyNames() ?? [];
    }

    public string[] GetValueNames(string subKeyPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        return key?.GetValueNames() ?? [];
    }

    public bool IsSubKeyEmpty(string subKeyPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
        return key is null || (key.ValueCount == 0 && key.SubKeyCount == 0);
    }

    public void EnsureAdminOnlySubKey(string subKeyPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.CreateSubKey(subKeyPath, writable: true);
        var sec = new RegistrySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new RegistryAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        sec.AddAccessRule(new RegistryAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        key.SetAccessControl(sec);
    }
}
