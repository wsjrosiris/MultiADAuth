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
