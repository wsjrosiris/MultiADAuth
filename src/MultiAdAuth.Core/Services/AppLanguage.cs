using System.Globalization;
using System.Text.Json;

namespace MultiAdAuth.Core.Services;

public enum AppLanguageKind
{
    English,
    German
}

internal sealed class UserUiSettings
{
    public string? Language { get; set; }
}

/// <summary>
/// Manages bilingual (German / English) UI language selection with OS culture auto-detection
/// and per-user persistence in %LocalAppData%\MultiAdAuth\settings.json.
/// </summary>
public static class AppLanguage
{
    private static readonly Lock SyncLock = new();
    private static AppLanguageKind? _override;
    private static bool _checkedPersisted;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static string DefaultSettingsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "MultiAdAuth",
        "settings.json");

    public static AppLanguageKind Current
    {
        get
        {
            lock (SyncLock)
            {
                if (_override.HasValue)
                    return _override.Value;

                var envLang = Environment.GetEnvironmentVariable("MULTIAD_LANG");
                if (TryParse(envLang, out var envKind))
                    return envKind;

                if (!_checkedPersisted)
                {
                    _checkedPersisted = true;
                    var persisted = LoadPersistedLanguage(DefaultSettingsPath);
                    if (persisted.HasValue)
                    {
                        _override = persisted;
                        return persisted.Value;
                    }
                }

                return DetectOsLanguage();
            }
        }
    }

    public static bool IsGerman => Current == AppLanguageKind.German;

    public static string L(string de, string en) => IsGerman ? de : en;

    public static void SetLanguage(AppLanguageKind language, string? settingsPath = null)
    {
        lock (SyncLock)
        {
            _override = language;
            SavePersistedLanguage(language, settingsPath ?? DefaultSettingsPath);
        }
    }

    public static void SetSessionOverride(AppLanguageKind? language)
    {
        lock (SyncLock)
        {
            _override = language;
            _checkedPersisted = language.HasValue;
        }
    }

    public static AppLanguageKind DetectOsLanguage()
    {
        var ui = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        return ui.Equals("de", StringComparison.OrdinalIgnoreCase)
            ? AppLanguageKind.German
            : AppLanguageKind.English;
    }

    public static bool TryParse(string? value, out AppLanguageKind kind)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            var v = value.Trim().ToLowerInvariant();
            if (v is "de" or "de-de" or "de-at" or "de-ch" or "german" or "deutsch")
            {
                kind = AppLanguageKind.German;
                return true;
            }
            if (v is "en" or "en-us" or "en-gb" or "english" or "englisch")
            {
                kind = AppLanguageKind.English;
                return true;
            }
        }
        kind = AppLanguageKind.English;
        return false;
    }

    public static AppLanguageKind? LoadPersistedLanguage(string settingsPath)
    {
        try
        {
            if (!File.Exists(settingsPath))
                return null;

            var doc = JsonSerializer.Deserialize<UserUiSettings>(File.ReadAllText(settingsPath));
            return TryParse(doc?.Language, out var kind) ? kind : null;
        }
        catch
        {
            return null;
        }
    }

    public static void SavePersistedLanguage(AppLanguageKind language, string settingsPath)
    {
        var dir = Path.GetDirectoryName(settingsPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var code = language == AppLanguageKind.German ? "de" : "en";
        var json = JsonSerializer.Serialize(new UserUiSettings { Language = code }, JsonOptions);
        var tempPath = $"{settingsPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, settingsPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore */ }
            }
        }
    }
}
