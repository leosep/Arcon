using System.Collections.Concurrent;
using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Arcon.App.Localization;

/// <summary>Source-generated JSON context for the embedded language files (trim/AOT safe, no reflection).</summary>
[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(Dictionary<string, string>))]
internal sealed partial class LocalizationJsonContext : JsonSerializerContext;

/// <summary>
/// The one source of user-visible text (docs/05: localized en/es). Views read <see cref="Locale"/> through the
/// <see cref="TrExtension"/> markup extension; view models call <see cref="Format"/>.
/// <para>
/// Reads are lock-free: the dictionary snapshot is swapped atomically on a culture change and every binding that
/// used the indexer is invalidated with the <c>"Item[]"</c> change notification. A missing key never throws: it
/// returns <c>[Key]</c> and is recorded in <see cref="MissingKeys"/> so a test (or a bug report) can find it.
/// </para>
/// </summary>
public sealed class Localizer : INotifyPropertyChanged
{
    public const string English = "en";
    public const string Spanish = "es";

    private static readonly string[] Cultures = { English, Spanish };
    private static readonly IReadOnlyDictionary<string, string> Empty =
        new Dictionary<string, string>(StringComparer.Ordinal);

    private readonly ConcurrentDictionary<string, byte> _missing = new(StringComparer.Ordinal);
    private readonly IReadOnlyList<string> _supportedCultures;
    private IReadOnlyDictionary<string, string> _strings = Empty;
    private string _culture = English;

    private Localizer()
    {
        _supportedCultures = Cultures;
        Volatile.Write(ref _strings, LocalizationResources.Load(English));
    }

    /// <summary>Singleton used by XAML bindings; it holds no secrets, only UI strings.</summary>
    public static Localizer Instance { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Two-letter code of the active language (<c>en</c> or <c>es</c>).</summary>
    public string Culture => Volatile.Read(ref _culture);

    public IReadOnlyList<string> SupportedCultures => _supportedCultures;

    /// <summary>Keys requested since the last culture change that do not exist in the active language file.</summary>
    public IReadOnlyList<string> MissingKeys => _missing.Keys.Order(StringComparer.Ordinal).ToArray();

    /// <summary>Localized text for <paramref name="key"/>; never throws, returns <c>[key]</c> when unknown.</summary>
    public string this[string key]
    {
        get
        {
            if (string.IsNullOrEmpty(key)) return string.Empty;

            var strings = Volatile.Read(ref _strings);
            if (strings.TryGetValue(key, out var value)) return value;

            _missing.TryAdd(key, 0);
            return "[" + key + "]";
        }
    }

    /// <summary>Localized, formatted text for <paramref name="key"/> (e.g. <c>Unlock_VaultHint</c>).</summary>
    public string Format(string key, params object?[] args) =>
        string.Format(CultureInfo.CurrentCulture, this[key], args);

    public static bool IsSupported(string? culture) =>
        !string.IsNullOrEmpty(culture) && Array.IndexOf(Cultures, culture) >= 0;

    /// <summary>Spanish when the OS UI language starts with <c>es</c>, English otherwise.</summary>
    public static string DetectDefaultCulture() =>
        CultureInfo.CurrentUICulture.Name.StartsWith("es", StringComparison.OrdinalIgnoreCase) ? Spanish : English;

    /// <summary>
    /// Switches the active language. Idempotent and cheap: asking for the current culture does nothing.
    /// Raises <c>PropertyChanged</c> for <c>Item[]</c> (the indexer every XAML binding uses) and <c>Culture</c>
    /// (view models that cache localized strings), so the whole UI re-reads its text.
    /// </summary>
    public void SetCulture(string culture)
    {
        var normalized = IsSupported(culture) ? culture : English;
        if (string.Equals(normalized, Volatile.Read(ref _culture), StringComparison.Ordinal)) return;

        Volatile.Write(ref _strings, LocalizationResources.Load(normalized));
        Volatile.Write(ref _culture, normalized);
        _missing.Clear();

        var info = CultureInfo.GetCultureInfo(normalized);
        CultureInfo.CurrentUICulture = info;

        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Culture)));
    }
}

/// <summary>Loads the embedded <c>Arcon.App.Localization.{culture}.json</c> maps.</summary>
internal static class LocalizationResources
{
    public static string ResourceName(string culture) => "Arcon.App.Localization." + culture + ".json";

    public static IReadOnlyDictionary<string, string> Load(string culture)
    {
        var assembly = typeof(Localizer).Assembly;
        using var stream = assembly.GetManifestResourceStream(ResourceName(culture));
        if (stream is null)
        {
            // A packaging mistake must degrade to "[Key]" text, never crash the UI thread.
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        try
        {
            var map = JsonSerializer.Deserialize(stream, LocalizationJsonContext.Default.DictionaryStringString);
            return map is null
                ? new Dictionary<string, string>(StringComparer.Ordinal)
                : new Dictionary<string, string>(map, StringComparer.Ordinal);
        }
        catch (JsonException)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }
    }
}
