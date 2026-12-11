using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Core.Services;

public sealed class VaultEntry
{
    public AdProfile Profile { get; set; } = new();
    public string? EncryptedPasswordBase64 { get; set; }
}

internal sealed class VaultDocument
{
    public int Version { get; set; } = 1;
    public List<VaultEntry> Entries { get; set; } = [];
}

/// <summary>
/// Persists configured AD profiles and DPAPI-encrypted credentials in the current user's AppData.
/// </summary>
public sealed class DpapiVault
{
    private static readonly byte[] Entropy = "MultiAdAuth.DPAPI.Vault.v1"u8.ToArray();
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly string _vaultFilePath;
    private readonly string _crossProcessMutexName;
    private readonly Lock _syncLock = new();

    public DpapiVault(string? customVaultFilePath = null)
    {
        if (!string.IsNullOrWhiteSpace(customVaultFilePath))
        {
            _vaultFilePath = Path.GetFullPath(customVaultFilePath);
        }
        else
        {
            var baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "MultiAdAuth");
            _vaultFilePath = Path.Combine(baseDir, "vault.json");
        }

        var pathHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_vaultFilePath.ToUpperInvariant())));
        _crossProcessMutexName = $@"Local\MultiAdAuth.Vault.{pathHash[..24]}";
    }

    public string VaultFilePath => _vaultFilePath;

    public IReadOnlyList<AdProfile> GetAllProfiles()
        => WithVaultLock(() => LoadDocument().Entries.Select(e => e.Profile).ToList());

    public AdProfile? GetProfile(Guid id)
        => WithVaultLock(() => LoadDocument().Entries.FirstOrDefault(e => e.Profile.Id == id)?.Profile);

    public AdProfile? FindProfileByUpnOrRealm(string upnOrRealm)
    {
        if (string.IsNullOrWhiteSpace(upnOrRealm))
            return null;

        var key = upnOrRealm.Trim();
        return WithVaultLock(() =>
        {
            var doc = LoadDocument();
            return doc.Entries.Select(e => e.Profile).FirstOrDefault(p =>
                p.Upn.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                p.Realm.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                p.DnsDomain.Equals(key, StringComparison.OrdinalIgnoreCase));
        });
    }

    public void SaveProfile(AdProfile profile, string? plainTextPassword)
    {
        ArgumentNullException.ThrowIfNull(profile);

        WithVaultLock(() =>
        {
            var doc = LoadDocument();
            var existing = doc.Entries.FirstOrDefault(e =>
                e.Profile.Id == profile.Id ||
                e.Profile.Upn.Equals(profile.Upn, StringComparison.OrdinalIgnoreCase));

            profile.UpdatedAtUtc = DateTimeOffset.UtcNow;

            if (existing is not null)
            {
                profile.Id = existing.Profile.Id;
                profile.CreatedAtUtc = existing.Profile.CreatedAtUtc;
                existing.Profile = profile;
                if (plainTextPassword is not null)
                {
                    existing.EncryptedPasswordBase64 = ProtectSecret(plainTextPassword);
                }
            }
            else
            {
                doc.Entries.Add(new VaultEntry
                {
                    Profile = profile,
                    EncryptedPasswordBase64 = plainTextPassword is not null
                        ? ProtectSecret(plainTextPassword)
                        : null
                });
            }

            SaveDocument(doc);
            return true;
        });
    }

    public bool RemoveProfile(Guid id)
        => WithVaultLock(() =>
        {
            var doc = LoadDocument();
            var removed = doc.Entries.RemoveAll(e => e.Profile.Id == id);
            if (removed > 0)
            {
                SaveDocument(doc);
                return true;
            }
            return false;
        });

    public string? GetDecryptedPassword(Guid profileId)
        => WithVaultLock(() =>
        {
            var doc = LoadDocument();
            var entry = doc.Entries.FirstOrDefault(e => e.Profile.Id == profileId);
            if (entry is null || string.IsNullOrEmpty(entry.EncryptedPasswordBase64))
                return null;

            return UnprotectSecret(entry.EncryptedPasswordBase64);
        });

    public static string ProtectSecret(string plainText)
    {
        var bytes = Encoding.UTF8.GetBytes(plainText);
        try
        {
            var protectedBytes = ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string UnprotectSecret(string base64Cipher)
    {
        var protectedBytes = Convert.FromBase64String(base64Cipher);
        var plainBytes = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private T WithVaultLock<T>(Func<T> action)
    {
        lock (_syncLock)
        {
            using var mutex = new Mutex(false, _crossProcessMutexName);
            var acquired = false;
            try
            {
                try
                {
                    acquired = mutex.WaitOne(TimeSpan.FromSeconds(10));
                }
                catch (AbandonedMutexException)
                {
                    acquired = true;
                }

                if (!acquired)
                    throw new TimeoutException($"Timed out waiting for vault lock '{_vaultFilePath}'.");

                return action();
            }
            finally
            {
                if (acquired)
                    mutex.ReleaseMutex();
            }
        }
    }

    private VaultDocument LoadDocument()
    {
        if (!File.Exists(_vaultFilePath))
            return new VaultDocument();

        var json = File.ReadAllText(_vaultFilePath, Encoding.UTF8);
        if (string.IsNullOrWhiteSpace(json))
            return new VaultDocument();

        return JsonSerializer.Deserialize<VaultDocument>(json, JsonOptions) ?? new VaultDocument();
    }

    private void SaveDocument(VaultDocument doc)
    {
        var dir = Path.GetDirectoryName(_vaultFilePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var tempFile = $"{_vaultFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            var json = JsonSerializer.Serialize(doc, JsonOptions);
            File.WriteAllText(tempFile, json, Encoding.UTF8);
            TryRestrictToCurrentUser(tempFile);
            File.Move(tempFile, _vaultFilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                try { File.Delete(tempFile); } catch { /* ignore */ }
            }
        }
    }

    private static void TryRestrictToCurrentUser(string filePath)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null)
                return;

            var fi = new FileInfo(filePath);
            var sec = new FileSecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            sec.AddAccessRule(new FileSystemAccessRule(
                identity.User,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fi.SetAccessControl(sec);
        }
        catch
        {
            // Non-critical on restricted filesystems
        }
    }
}
