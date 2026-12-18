using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.App.Views;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using Arcon.Core.Merge;
using Arcon.Storage;
using Avalonia.Headless.XUnit;
using FluentAssertions;
using Xunit;

// The active UI culture is process-wide state owned by Localizer; parallel tests would race on it.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Arcon.App.Tests;

/// <summary>
/// Guards the localization contract: both language files are complete, every key used from C# or XAML exists,
/// no view keeps hardcoded English, and switching language really re-reads the text.
/// </summary>
public sealed class LocalizationTests : IDisposable
{
    private static readonly string[] Languages = { Localizer.English, Localizer.Spanish };

    /// <summary>Literals that are deliberately identical in every language.</summary>
    private static readonly string[] AllowedLiterals =
    {
        "Arcon",                                        // brand
        "A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX",           // Secret Key format sample
        "A–Z", "a–z", "0–9", "-",                       // character classes and separator sample
    };

    private static readonly Regex KeyLine = new(
        "\\\"([A-Za-z0-9_]+)\\\"\\s*:",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex TrUsage = new(
        "\\{loc:Tr\\s+([A-Za-z0-9_]+)\\s*\\}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex LiteralAttribute = new(
        "\\s(?:Text|Content|Watermark)=\"([^\"]*)\"",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public LocalizationTests() => Localizer.Instance.SetCulture(Localizer.English);

    public void Dispose() => Localizer.Instance.SetCulture(Localizer.English);

    [Fact]
    public void LanguageFiles_HaveExactlyTheSameKeys()
    {
        var english = LoadStrings(Localizer.English).Keys.ToArray();
        var spanish = LoadStrings(Localizer.Spanish).Keys.ToArray();

        spanish.Should().BeEquivalentTo(english, "a key missing in one language shows up as [Key] to the user");
    }

    [Fact]
    public void LanguageFiles_HaveNoEmptyValuesAndNoDuplicateKeys()
    {
        foreach (var language in Languages)
        {
            var raw = File.ReadAllText(Path.Combine(LocalizationDirectory, language + ".json"));

            LoadStrings(language).Should().NotContain(
                pair => string.IsNullOrWhiteSpace(pair.Value),
                $"{language}.json must never leave a label empty");

            KeyLine.Matches(raw)
                .Select(match => match.Groups[1].Value)
                .GroupBy(key => key, StringComparer.Ordinal)
                .Where(group => group.Count() > 1)
                .Should().BeEmpty($"{language}.json must not define a key twice");
        }
    }

    [Fact]
    public void EveryLocalizationKeyConstantExistsInEveryLanguage()
    {
        var constants = typeof(LocalizationKeys)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field is { IsLiteral: true, IsInitOnly: false })
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToArray();

        constants.Should().NotBeEmpty();

        foreach (var language in Languages)
        {
            var strings = LoadStrings(language);
            constants.Where(key => !strings.ContainsKey(key))
                .Should().BeEmpty($"{language}.json is missing keys used from C#");
        }
    }

    [Fact]
    public void EveryKeyUsedInXamlExistsInEveryLanguage()
    {
        var keys = XamlFiles()
            .SelectMany(file => TrUsage.Matches(File.ReadAllText(file)).Select(match => match.Groups[1].Value))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        keys.Should().NotBeEmpty();

        foreach (var language in Languages)
        {
            var strings = LoadStrings(language);
            keys.Where(key => !strings.ContainsKey(key))
                .Should().BeEmpty($"{language}.json is missing keys used from XAML");
        }
    }

    [Fact]
    public void ViewsContainNoHardcodedUserVisibleText()
    {
        var offenders = new List<string>();

        foreach (var file in XamlFiles())
        {
            var text = File.ReadAllText(file);
            foreach (Match match in LiteralAttribute.Matches(text))
            {
                var value = match.Groups[1].Value;
                if (value.Length == 0 || value[0] == '{') continue;
                if (AllowedLiterals.Contains(value, StringComparer.Ordinal)) continue;
                if (value.All(c => !char.IsLetterOrDigit(c))) continue;

                offenders.Add($"{Path.GetFileName(file)}: {value}");
            }
        }

        offenders.Should().BeEmpty("every user-visible string must come from {loc:Tr Key}");
    }

    [Fact]
    public void SpanishFileHasNoLeftoverEnglish()
    {
        // Keys whose value is intentionally identical in both languages: brand-neutral abbreviations and units.
        string[] identicalByDesign =
        {
            "ItemType_Wifi", "Vault_FilterWifi", "Vault_StrengthBits", "Vault_ExpiryMonth", "Vault_Cvv",
            "Vault_WifiSecurity", "Generator_Entropy",
        };

        var english = LoadStrings(Localizer.English);
        var spanish = LoadStrings(Localizer.Spanish);

        spanish
            .Where(pair => !identicalByDesign.Contains(pair.Key, StringComparer.Ordinal))
            .Where(pair => string.Equals(pair.Value, english[pair.Key], StringComparison.Ordinal))
            .Select(pair => pair.Key)
            .Should().BeEmpty("a Spanish label identical to the English one means it was never translated");
    }

    [Fact]
    public void SwitchingCultureRaisesTheIndexerNotificationAndChangesTheText()
    {
        var raised = new List<string?>();
        PropertyChangedEventHandler handler = (_, args) => raised.Add(args.PropertyName);
        Localizer.Instance.PropertyChanged += handler;

        try
        {
            var before = Localizer.Instance[LocalizationKeys.Vault_StatusSaved];

            Localizer.Instance.SetCulture(Localizer.Spanish);

            raised.Should().Contain("Item[]").And.Contain(nameof(Localizer.Culture));
            Localizer.Instance.Culture.Should().Be(Localizer.Spanish);
            Localizer.Instance[LocalizationKeys.Vault_StatusSaved].Should().NotBe(before);
            Localizer.Instance[LocalizationKeys.Vault_StatusSaved].Should().Be("Guardado.");

            raised.Clear();
            Localizer.Instance.SetCulture(Localizer.Spanish);
            raised.Should().BeEmpty("asking for the active language must be a no-op");
        }
        finally
        {
            Localizer.Instance.PropertyChanged -= handler;
            Localizer.Instance.SetCulture(Localizer.English);
        }
    }

    [Fact]
    public void UnknownKeyReturnsBracketTextInsteadOfThrowing()
    {
        Localizer.Instance["No_Such_Key_Here"].Should().Be("[No_Such_Key_Here]");
        Localizer.Instance.MissingKeys.Should().Contain("No_Such_Key_Here");
    }

    [Fact]
    public void UnsupportedCultureFallsBackToEnglish()
    {
        Localizer.Instance.SetCulture("de");

        Localizer.Instance.Culture.Should().Be(Localizer.English);
        Localizer.IsSupported("de").Should().BeFalse();
        Localizer.IsSupported(null).Should().BeFalse();
    }

    [Fact]
    public void FormattedTextUsesTheCurrentCulture()
    {
        Localizer.Instance.SetCulture(Localizer.Spanish);

        Localizer.Instance.Format(LocalizationKeys.Vault_TotpSeconds, 7).Should().Be("7 s");
        Localizer.Instance.Format(LocalizationKeys.Main_Version, "1.2.3")
            .Should().Contain("1.2.3").And.Contain("Arcon");
    }

    [Fact]
    public void CoreExceptionsAreMappedByTypeNotByMessage()
    {
        Localizer.Instance.SetCulture(Localizer.Spanish);

        ErrorText.Describe(new AuthenticationFailedException("english core text"))
            .Should().Be("No se pudo desbloquear la bóveda: la contraseña maestra o la clave secreta no son correctas.");
        ErrorText.Describe(new VaultCorruptException("english core text")).Should().Contain("dañado");
        ErrorText.Describe(new RollbackDetectedException("english core text")).Should().Contain("versión anterior");
        ErrorText.Describe(new UnsupportedFormatVersionException("english core text")).Should().Contain("formato");
        ErrorText.Describe(new InvalidOperationException("fallback message")).Should().Be("fallback message");
    }

    [Fact]
    public void StrengthLabelsAndMasterPasswordIssuesAreLocalized()
    {
        Localizer.Instance.SetCulture(Localizer.Spanish);

        ErrorText.Strength(PasswordStrengthLevel.VeryWeak).Should().Be("Muy débil");
        ErrorText.Strength(PasswordStrengthLevel.Excellent).Should().Be("Excelente");
        ErrorText.MasterPassword(MasterPasswordIssue.TooShort).Should().Be("Usa al menos 12 caracteres.");
    }

    [AvaloniaFact]
    public void SpanishCultureLocalizesSetupAndUnlockScreens()
    {
        using var shell = new FakeShell();
        Localizer.Instance.SetCulture(Localizer.Spanish);

        var setup = new SetupViewModel(shell);
        setup.Title.Should().Be("Crea tu bóveda");
        setup.Subtitle.Should().Contain("contraseña maestra");
        setup.Rules.Should().HaveCount(3).And.OnlyContain(rule => !rule.Contains("master password", StringComparison.Ordinal));

        var unlock = new UnlockViewModel(shell, new VaultProbe(Exists: false, Header: null));
        unlock.Title.Should().Be("No se encontró ninguna bóveda");

        // The view models must re-read their text when the user switches language, not keep the old one.
        var raised = new List<string?>();
        setup.PropertyChanged += (_, args) => raised.Add(args.PropertyName);
        Localizer.Instance.SetCulture(Localizer.English);
        setup.Title.Should().Be("Create your vault");
        raised.Should().Contain(nameof(SetupViewModel.Title)).And.Contain(nameof(SetupViewModel.Subtitle));

        setup.Dispose();
        unlock.Dispose();
    }

    [AvaloniaFact]
    public void SpanishCultureLoadsEveryViewFromXaml()
    {
        Localizer.Instance.SetCulture(Localizer.Spanish);

        var views = new Avalonia.Controls.Control[]
        {
            new SetupView(),
            new UnlockView(),
            new VaultView(),
            new SettingsView(),
            new GeneratorView(),
            new StartupErrorView(),
        };

        views.Should().AllSatisfy(view => view.Should().NotBeNull());
        Localizer.Instance["Settings_Title"].Should().Be("Ajustes");
    }

    [Fact]
    public void EmergencyKitIsGeneratedInTheActiveLanguageAndEncoded()
    {
        Localizer.Instance.SetCulture(Localizer.Spanish);
        var spanish = EmergencyKit.BuildHtml(
            "0123456789abcdef0123456789abcdef",
            "A3-AAAAAA-BBBBBB-CCCCC-DDDDD",
            DateTimeOffset.UnixEpoch,
            "nota & <aviso>");

        spanish.Should().Contain("Kit de emergencia de Arcon")
            .And.Contain("Clave secreta")
            .And.Contain("lang=\"es\"")
            .And.Contain("nota &amp; &lt;aviso&gt;");

        Localizer.Instance.SetCulture(Localizer.English);
        var english = EmergencyKit.BuildHtml(
            "0123456789abcdef0123456789abcdef",
            "A3-AAAAAA-BBBBBB-CCCCC-DDDDD",
            DateTimeOffset.UnixEpoch,
            "note");

        english.Should().Contain("Arcon Emergency Kit").And.Contain("Secret Key").And.Contain("lang=\"en\"");
    }

    private static string LocalizationDirectory => Path.Combine(RepoRoot, "src", "Arcon.App", "Localization");

    private static string RepoRoot =>
        typeof(LocalizationTests).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .First(attribute => attribute.Key == "RepoRoot")
            .Value!;

    private static Dictionary<string, string> LoadStrings(string language)
    {
        var path = Path.Combine(LocalizationDirectory, language + ".json");
        File.Exists(path).Should().BeTrue($"{path} is part of the source");

        var map = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path));
        map.Should().NotBeNull();
        return map!;
    }

    private static IEnumerable<string> XamlFiles() =>
        Directory
            .EnumerateFiles(Path.Combine(RepoRoot, "src", "Arcon.App"), "*.axaml", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    /// <summary>A shell backed by a throw-away vault folder; only the localization behaviour is under test.</summary>
    private sealed class FakeShell : IShell, IDisposable
    {
        private readonly string _root;

        public FakeShell()
        {
            _root = Path.Combine(Path.GetTempPath(), "arcon-i18n-test-" + Guid.NewGuid().ToString("N"));
            var paths = new AppPaths(_root);
            paths.EnsureCreated();

            Settings = new SettingsStore(paths);
            QuickUnlock = new QuickUnlockService(
                paths.QuickUnlockFile,
                new NullKeystore(),
                new NullBiometricAuth(),
                SystemClock.Instance,
                new NullBootSession());
            Vault = new VaultService(
                new VaultRepository(
                    paths.VaultDirectory,
                    new BclCryptoProvider(),
                    new LocalFileStore(),
                    new NullLocalSecretProtector(),
                    SystemClock.Instance,
                    backupCount: 1),
                new BclCryptoProvider());
        }

        public VaultService Vault { get; }

        public SettingsStore Settings { get; }

        public QuickUnlockService QuickUnlock { get; }

        public IClipboardService Clipboard { get; } = new NullClipboard();

        public IFileDialogService Dialogs { get; } = new NullDialogs();

        public string? Status { get; private set; }

        public void Navigate(object viewModel) => throw new NotSupportedException("Not used by this test.");

        public void Lock(string? notice = null) => throw new NotSupportedException("Not used by this test.");

        public void NoteActivity()
        {
        }

        public void SetStatus(string message) => Status = message;

        public Task ApplyAsync(
            Action<Arcon.Core.Session.UnlockedVault> change,
            CancellationToken cancellationToken = default) => Vault.ApplyAsync(change, cancellationToken);

        public Task SaveAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public void Dispose()
        {
            Vault.Dispose();
            try
            {
                if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
            }
            catch (IOException)
            {
                // Test cleanup only.
            }
        }
    }

    private sealed class NullClipboard : IClipboardService
    {
        public Task CopyAsync(string text, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task ClearAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class NullDialogs : IFileDialogService
    {
        public Task<bool> SaveTextFileAsync(
            string title,
            string suggestedFileName,
            string extension,
            string content,
            CancellationToken cancellationToken = default) => Task.FromResult(false);

        public Task<bool> SaveBytesFileAsync(
            string title,
            string suggestedFileName,
            string extension,
            ReadOnlyMemory<byte> content,
            CancellationToken cancellationToken = default) => Task.FromResult(false);

        public Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(
            string title,
            string[] extensions,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<(string FileName, string Extension, string Content)?>(null);
    }
}
