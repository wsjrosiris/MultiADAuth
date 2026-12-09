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
}
