using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core.Generator;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>Password and passphrase generator UI (docs/00 §3.1). CSPRNG only, never <c>Random</c>.</summary>
public sealed partial class GeneratorViewModel : LocalizedObservableObject, IDisposable
{
    private readonly IShell _shell;
    private readonly Action<string>? _apply;
    private EntropyKind _entropyKind;
    private double _entropyBits;

    public GeneratorViewModel(IShell shell, Action<string>? apply = null)
    {
        ArgumentNullException.ThrowIfNull(shell);
        _shell = shell;
        _apply = apply;
        Generate();
    }

    private enum EntropyKind
    {
        None,
        Bits,
        Passphrase,
        NoCharacterClass,
    }

    [ObservableProperty]
    private bool _isPassphrase;

    [ObservableProperty]
    private double _length = 20;

    [ObservableProperty]
    private bool _useUppercase = true;

    [ObservableProperty]
    private bool _useLowercase = true;

    [ObservableProperty]
    private bool _useDigits = true;

    [ObservableProperty]
    private bool _useSymbols = true;

    [ObservableProperty]
    private bool _avoidAmbiguous;

    [ObservableProperty]
    private double _wordCount = 5;

    [ObservableProperty]
    private string _separator = "-";

    [ObservableProperty]
    private bool _capitalizeWords;

    [ObservableProperty]
    private bool _includeNumber = true;

    [ObservableProperty]
    private string _result = string.Empty;

    [ObservableProperty]
    private string _entropyText = string.Empty;

    public bool CanApply => _apply is not null;

    public bool HasResult => Result.Length > 0;

    partial void OnResultChanged(string value) => OnPropertyChanged(nameof(HasResult));

    partial void OnIsPassphraseChanged(bool value)
    {
        Generate();
    }

    partial void OnLengthChanged(double value) => Generate();

    partial void OnUseUppercaseChanged(bool value) => Generate();

    partial void OnUseLowercaseChanged(bool value) => Generate();

    partial void OnUseDigitsChanged(bool value) => Generate();

    partial void OnUseSymbolsChanged(bool value) => Generate();

    partial void OnAvoidAmbiguousChanged(bool value) => Generate();

    partial void OnWordCountChanged(double value) => Generate();

    partial void OnSeparatorChanged(string value) => Generate();

    partial void OnCapitalizeWordsChanged(bool value) => Generate();

    partial void OnIncludeNumberChanged(bool value) => Generate();

    protected override void OnCultureChanged() => UpdateEntropyText();

    [RelayCommand]
    private void Generate()
    {
        try
        {
            if (IsPassphrase)
            {
                var words = (int)Math.Clamp(Math.Round(WordCount), 3, 12);
                Result = PassphraseGenerator.Generate(
                    _shell.Vault.Crypto,
                    words,
                    string.IsNullOrEmpty(Separator) ? "-" : Separator,
                    CapitalizeWords,
                    IncludeNumber);
                _entropyKind = EntropyKind.Passphrase;
                _entropyBits = PassphraseGenerator.EntropyBits(words);
                UpdateEntropyText();
                return;
            }

            var options = new PasswordGeneratorOptions
            {
                Length = (int)Math.Clamp(Math.Round(Length), PasswordGeneratorOptions.MinimumLength, PasswordGeneratorOptions.MaximumLength),
                UseUppercase = UseUppercase,
                UseLowercase = UseLowercase,
                UseDigits = UseDigits,
                UseSymbols = UseSymbols,
                AvoidAmbiguous = AvoidAmbiguous,
            };

            if (!options.IsValid)
            {
                Result = string.Empty;
                _entropyKind = EntropyKind.NoCharacterClass;
                UpdateEntropyText();
                return;
            }

            Result = PasswordGenerator.Generate(_shell.Vault.Crypto, options);
            _entropyKind = EntropyKind.Bits;
            _entropyBits = PasswordStrength.Evaluate(Result).EntropyBits;
            UpdateEntropyText();
        }
        catch (ArgumentException ex)
        {
            Result = string.Empty;
            _entropyKind = EntropyKind.None;
            EntropyText = ex.Message;
        }
    }

    [RelayCommand]
    private async Task CopyAsync()
    {
        if (string.IsNullOrEmpty(Result)) return;
        try
        {
            await _shell.Clipboard
                .CopySensitiveAsync(Result, TimeSpan.FromSeconds(_shell.Settings.Current.ClipboardClearSeconds))
                .ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.ExternalException or TimeoutException)
        {
            _shell.SetStatus(Loc[LocalizationKeys.Vault_ErrorClipboard]);
            return;
        }

        _shell.SetStatus(Loc[LocalizationKeys.Generator_StatusCopied]);
    }

    [RelayCommand]
    private void Apply()
    {
        if (_apply is null || string.IsNullOrEmpty(Result)) return;
        _apply(Result);
        _shell.SetStatus(Loc[LocalizationKeys.Generator_StatusApplied]);
    }

    public void Dispose() => StopListeningForCultureChanges();

    private void UpdateEntropyText()
    {
        switch (_entropyKind)
        {
            case EntropyKind.Passphrase:
                EntropyText = Loc.Format(LocalizationKeys.Generator_EntropyPassphrase, _entropyBits);
                break;
            case EntropyKind.Bits:
                EntropyText = Loc.Format(LocalizationKeys.Generator_Entropy, _entropyBits);
                break;
            case EntropyKind.NoCharacterClass:
                EntropyText = Loc[LocalizationKeys.Generator_NoCharClass];
                break;
            default:
                break;
        }
    }
}
