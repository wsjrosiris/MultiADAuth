using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Tests;

public sealed class LocalizationTests : IDisposable
{
    private readonly string _tempDir;

    public LocalizationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "MultiAdLangTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void TryParse_RecognizesGermanAndEnglishVariants()
    {
        Assert.True(AppLanguage.TryParse("de", out var de1) && de1 == AppLanguageKind.German);
        Assert.True(AppLanguage.TryParse("de-DE", out var de2) && de2 == AppLanguageKind.German);
        Assert.True(AppLanguage.TryParse("Deutsch", out var de3) && de3 == AppLanguageKind.German);

        Assert.True(AppLanguage.TryParse("en", out var en1) && en1 == AppLanguageKind.English);
        Assert.True(AppLanguage.TryParse("en-US", out var en2) && en2 == AppLanguageKind.English);
        Assert.True(AppLanguage.TryParse("English", out var en3) && en3 == AppLanguageKind.English);

        Assert.False(AppLanguage.TryParse("fr", out _));
    }

    [Fact]
    public void SaveAndLoadPersistedLanguage_RoundtripsCleanly()
    {
        var path = Path.Combine(_tempDir, "settings.json");

        AppLanguage.SavePersistedLanguage(AppLanguageKind.English, path);
        Assert.Equal(AppLanguageKind.English, AppLanguage.LoadPersistedLanguage(path));

        AppLanguage.SavePersistedLanguage(AppLanguageKind.German, path);
        Assert.Equal(AppLanguageKind.German, AppLanguage.LoadPersistedLanguage(path));
    }

    [Fact]
    public void MachineJoinInfo_ReturnsBothGermanAndEnglishLabels()
    {
        var wg = new MachineJoinInfo(MachineJoinKind.Workgroup, "WORKGROUP");
        Assert.Contains("Workgroup", wg.GetDisplayLabel(AppLanguageKind.German));
        Assert.Contains("Non-domain", wg.GetDisplayLabel(AppLanguageKind.English));

        var dom = new MachineJoinInfo(MachineJoinKind.Domain, "AD1");
        Assert.Contains("Domäne", dom.GetDisplayLabel(AppLanguageKind.German));
        Assert.Contains("AD Domain", dom.GetDisplayLabel(AppLanguageKind.English));
    }

    public void Dispose()
    {
        AppLanguage.SetSessionOverride(null);
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
