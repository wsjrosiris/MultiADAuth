using System.Security.Cryptography;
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
    private readonly Lock _syncLock = new();

    public DpapiVault(string? customVaultFilePath = null)
    {
        if (!string.IsNullOrWhiteSpace(customVaultFilePath))
        {
            _vaultFilePath = customVaultFilePath;
        }
        else
        {
            var baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "MultiAdAuth");
            _vaultFilePath = Path.Combine(baseDir, "vault.json");
        }
    }

    public string VaultFilePath => _vaultFilePath;

    public IReadOnlyList<AdProfile> GetAllProfiles()
    {
        lock (_syncLock)
        {
            var doc = LoadDocument();
            return doc.Entries.Select(e => e.Profile).ToList();
        }
    }

    public AdProfile? GetProfile(Guid id)
    {
        lock (_syncLock)
        {
            var doc = LoadDocument();
            return doc.Entries.FirstOrDefault(e => e.Profile.Id == id)?.Profile;
        }
    }

    public AdProfile? FindProfileByUpnOrRealm(string upnOrRealm)
    {
        if (string.IsNullOrWhiteSpace(upnOrRealm))
            return null;

        var key = upnOrRealm.Trim();
        lock (_syncLock)
        {
            var doc = LoadDocument();
            return doc.Entries.Select(e => e.Profile).FirstOrDefault(p =>
                p.Upn.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                p.Realm.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                p.DnsDomain.Equals(key, StringComparison.OrdinalIgnoreCase));
        }
    }

    public void SaveProfile(AdProfile profile, string? plainTextPassword)
    {
        ArgumentNullException.ThrowIfNull(profile);

        lock (_syncLock)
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
        }
    }

    public bool RemoveProfile(Guid id)
    {
        lock (_syncLock)
        {
            var doc = LoadDocument();
            var removed = doc.Entries.RemoveAll(e => e.Profile.Id == id);
            if (removed > 0)
            {
                SaveDocument(doc);
                return true;
            }
            return false;
        }
    }

    public string? GetDecryptedPassword(Guid profileId)
    {
        lock (_syncLock)
        {
            var doc = LoadDocument();
            var entry = doc.Entries.FirstOrDefault(e => e.Profile.Id == profileId);
            if (entry is null || string.IsNullOrEmpty(entry.EncryptedPasswordBase64))
                return null;

            return UnprotectSecret(entry.EncryptedPasswordBase64);
        }
    }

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

        var tempFile = _vaultFilePath + ".tmp";
        var json = JsonSerializer.Serialize(doc, JsonOptions);
        File.WriteAllText(tempFile, json, Encoding.UTF8);
        File.Move(tempFile, _vaultFilePath, overwrite: true);
    }
}
