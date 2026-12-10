using System.Text.Json;
using System.Text.Json.Serialization;
using Arcon.App.Localization;

namespace Arcon.App.Services;

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AppSettings))]
internal sealed partial class AppJsonContext : JsonSerializerContext;

/// <summary>Loads and saves <see cref="AppSettings"/>. A corrupt settings file falls back to safe defaults.</summary>
public sealed class SettingsStore
{
    private readonly AppPaths _paths;

    public SettingsStore(AppPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
        Current = Load();
    }

    public AppSettings Current { get; private set; }

    public void Save()
    {
        try
        {
            var directory = Path.GetDirectoryName(_paths.SettingsFile);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            File.WriteAllBytes(_paths.SettingsFile, JsonSerializer.SerializeToUtf8Bytes(Current, AppJsonContext.Default.AppSettings));
        }
        catch (IOException)
        {
            // Settings are cosmetic; failing to persist them must never block or crash the app.
        }
        catch (UnauthorizedAccessException)
        {
            // Same as above.
        }
    }

    private AppSettings Load()
    {
        try
        {
            if (!File.Exists(_paths.SettingsFile)) return new AppSettings();
            var bytes = File.ReadAllBytes(_paths.SettingsFile);
            var settings = JsonSerializer.Deserialize(bytes, AppJsonContext.Default.AppSettings) ?? new AppSettings();
            if (settings.AutoLockMinutes < 0) settings.AutoLockMinutes = 1;
            settings.ClipboardClearSeconds = Math.Clamp(settings.ClipboardClearSeconds, 5, 300);
            settings.BackupCount = Math.Clamp(settings.BackupCount, 1, 20);
            if (!Localizer.IsSupported(settings.Culture)) settings.Culture = null;
            return settings;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new AppSettings();
        }
    }
}
