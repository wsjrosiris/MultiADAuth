using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Tests;

public sealed class DpapiVaultTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;

    public DpapiVaultTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "MultiAdAuthTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.json");
    }

    [Fact]
    public void SaveAndRetrieve_EncryptsPasswordWithDpapiAndRoundtrips()
    {
        var vault = new DpapiVault(_vaultPath);
        var profile = new AdProfile
        {
            DisplayName = "Kunde B",
            Upn = "max@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local",
            HostPatterns = ["*.corp-b.local"]
        };

        vault.SaveProfile(profile, "S3cur3P@ssw0rd!");

        var rawJson = File.ReadAllText(_vaultPath);
        Assert.DoesNotContain("S3cur3P@ssw0rd!", rawJson);

        var loaded = vault.GetAllProfiles();
        Assert.Single(loaded);
        Assert.Equal("max@corp-b.local", loaded[0].Upn);

        var decrypted = vault.GetDecryptedPassword(loaded[0].Id);
        Assert.Equal("S3cur3P@ssw0rd!", decrypted);

        Assert.True(vault.RemoveProfile(loaded[0].Id));
        Assert.Empty(vault.GetAllProfiles());
    }

    [Fact]
    public void SaveProfile_PreservesPasswordWhenNullAndSupportsConcurrentWrites()
    {
        var vault = new DpapiVault(_vaultPath);
        var profile = new AdProfile
        {
            DisplayName = "Partner B",
            Upn = "max@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local"
        };

        vault.SaveProfile(profile, "InitialP@ss!");

        profile.DisplayName = "Partner B Updated";
        vault.SaveProfile(profile, plainTextPassword: null);

        Assert.Equal("InitialP@ss!", vault.GetDecryptedPassword(profile.Id));
        Assert.Equal("Partner B Updated", vault.FindProfileByUpnOrRealm("CORP-B.LOCAL")?.DisplayName);

        Parallel.For(0, 8, i =>
        {
            var p = new AdProfile
            {
                DisplayName = $"Concurrent {i}",
                Upn = $"user{i}@corp-{i}.local",
                Realm = $"CORP-{i}.LOCAL",
                DnsDomain = $"corp-{i}.local"
            };
            vault.SaveProfile(p, $"Pass{i}!");
        });

        Assert.Equal(9, vault.GetAllProfiles().Count);
    }

    [Fact]
    public void ProfileSyncResult_OverallSuccessRequiresBothKerberosAndCredMan()
    {
        var okBoth = new ProfileSyncResult { LsaKerberosOk = true, CredManOk = true };
        var failKerb = new ProfileSyncResult { LsaKerberosOk = false, CredManOk = true };
        Assert.True(okBoth.OverallSuccess);
        Assert.False(failKerb.OverallSuccess);
    }

    [Fact]
    public void CredManTargets_IncludesSmbRdpAndDomainPatterns()
    {
        var profile = new AdProfile
        {
            Upn = "max@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local",
            HostPatterns = ["*.corp-b.local", "app.partner.de"]
        };

        var targets = CredentialManagerSync.BuildTargetNames(profile);
        Assert.Contains("*.corp-b.local", targets);
        Assert.DoesNotContain("TERMSRV/*.corp-b.local", targets);
        Assert.Contains("app.partner.de", targets);
        Assert.Contains("TERMSRV/app.partner.de", targets);
        Assert.DoesNotContain("cifs/app.partner.de", targets);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
