using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>
/// First run: create the vault, show the Secret Key exactly once and offer the Emergency Kit
/// (docs/00 §3.1, §3.4; docs/03 §7).
/// </summary>
public sealed partial class SetupViewModel : LocalizedObservableObject, IDisposable
{
    private readonly IShell _shell;
    private SecretKey? _secretKey;
    private PasswordStrengthLevel _strengthLevel;
    private double _strengthBits;
    private int _kdfMemoryMib;
    private int _kdfIterations;
    private int _kdfParallelism;

    public SetupViewModel(IShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        _shell = shell;
    }

    [ObservableProperty]
    private string _masterPassword = string.Empty;

    [ObservableProperty]
    private string _confirmPassword = string.Empty;

    [ObservableProperty]
    private bool _useSecretKey = true;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _errorMessage = string.Empty;

    [ObservableProperty]
    private string _strengthText = string.Empty;

    [ObservableProperty]
    private bool _showSecretKey;

    [ObservableProperty]
    private string _secretKeyDisplay = string.Empty;

    [ObservableProperty]
    private string _vaultId = string.Empty;

    [ObservableProperty]
    private string _kdfSummary = string.Empty;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string Title => Loc[LocalizationKeys.Setup_Title];

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string Subtitle => Loc[LocalizationKeys.Setup_Subtitle];

    public bool CanCreate => !IsBusy && !ShowSecretKey;

    public bool HasError => ErrorMessage.Length > 0;

    public bool HasStrength => StrengthText.Length > 0;

    public bool ShowCreateForm => !ShowSecretKey;

    public IReadOnlyList<string> Rules { get; private set; } = BuildRules();

    partial void OnMasterPasswordChanged(string value)
    {
        var report = PasswordStrength.Evaluate(value);
        _strengthLevel = report.Level;
        _strengthBits = report.EntropyBits;
        StrengthText = string.IsNullOrEmpty(value) ? string.Empty : BuildStrengthText();
        OnPropertyChanged(nameof(CanCreate));
        OnPropertyChanged(nameof(HasStrength));
    }

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanCreate));

    partial void OnShowSecretKeyChanged(bool value)
    {
        OnPropertyChanged(nameof(CanCreate));
        OnPropertyChanged(nameof(ShowCreateForm));
    }

    protected override void OnCultureChanged()
    {
        // Worded in the previous language: drop it rather than leaving English on a Spanish screen.
        ErrorMessage = string.Empty;

        Rules = BuildRules();
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(Rules));
        OnPropertyChanged(nameof(StrengthText));
        OnPropertyChanged(nameof(KdfSummary));
        if (StrengthText.Length > 0) StrengthText = BuildStrengthText();
        if (KdfSummary.Length > 0) KdfSummary = BuildKdfSummary();
    }

    [RelayCommand]
    private void SuggestPassphrase()
    {
        MasterPassword = PassphraseGenerator.Generate(
            _shell.Vault.Crypto,
            wordCount: 6,
            separator: "-",
            capitalize: false,
            includeNumber: true);
        ConfirmPassword = MasterPassword;
        _shell.Clipboard.CopySensitiveAsync(MasterPassword, TimeSpan.FromSeconds(_shell.Settings.Current.ClipboardClearSeconds));
        _shell.SetStatus(Loc[LocalizationKeys.Setup_StatusPassphraseCopied]);
    }

    [RelayCommand]
    private async Task CreateAsync()
    {
        if (IsBusy) return;
        ErrorMessage = string.Empty;

        var errors = MasterPasswordPolicy.ValidateIssues(MasterPassword)
            .Select(ErrorText.MasterPassword)
            .ToList();
        if (!string.Equals(MasterPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            errors.Add(Loc[LocalizationKeys.Setup_ErrorPasswordsDoNotMatch]);
        }

        if (errors.Count > 0)
        {
            ErrorMessage = string.Join(Environment.NewLine, errors);
            return;
        }

        IsBusy = true;
        try
        {
            var parameters = await KdfCalibrator
                .CalibrateAsync(_shell.Vault.Crypto, Argon2Parameters.DesktopDefault)
                .ConfigureAwait(true);

            var (secretKey, vaultId) = await _shell.Vault
                .CreateAsync(MasterPassword, UseSecretKey, parameters)
                .ConfigureAwait(true);

            _secretKey = secretKey;
            VaultId = vaultId;
            _kdfMemoryMib = (int)(parameters.MemoryKib / 1024);
            _kdfIterations = (int)parameters.Iterations;
            _kdfParallelism = parameters.Parallelism;
            KdfSummary = BuildKdfSummary();

            MasterPassword = string.Empty;
            ConfirmPassword = string.Empty;

            if (_secretKey is null)
            {
                _shell.Navigate(new VaultViewModel(_shell));
                _shell.SetStatus(Loc[LocalizationKeys.Setup_StatusCreatedWithoutKey]);
                return;
            }

            SecretKeyDisplay = _secretKey.ToDisplayString();
            ShowSecretKey = true;
            _shell.SetStatus(Loc[LocalizationKeys.Setup_StatusCreatedSaveKey]);
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Setup_ErrorVaultWrite, ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task SaveEmergencyKitAsync()
    {
        var html = EmergencyKit.BuildHtml(
            VaultId,
            SecretKeyDisplay,
            DateTimeOffset.UtcNow,
            Loc[LocalizationKeys.Setup_KitPlatformNote]);

        bool saved;
        try
        {
            saved = await _shell.Dialogs
                .SaveTextFileAsync(
                    Loc[LocalizationKeys.Setup_KitDialogTitle],
                    "arcon-emergency-kit.html",
                    "html",
                    html)
                .ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _shell.SetStatus(Loc.Format(LocalizationKeys.Common_ErrorFileWrite, ex.Message));
            return;
        }

        _shell.SetStatus(Loc[saved
            ? LocalizationKeys.Setup_StatusKitSaved
            : LocalizationKeys.Setup_StatusKitNotSaved]);
    }

    [RelayCommand]
    private void ContinueToVault()
    {
        ShowSecretKey = false;
        SecretKeyDisplay = string.Empty;
        _secretKey?.Dispose();
        _secretKey = null;
        _shell.Navigate(new VaultViewModel(_shell));
        _shell.SetStatus(Loc[LocalizationKeys.Setup_StatusReady]);
    }

    private static string[] BuildRules() => new[]
    {
        Loc[LocalizationKeys.Setup_RuleLength],
        Loc[LocalizationKeys.Setup_RuleNoRecovery],
        Loc[LocalizationKeys.Setup_RuleSecretKeyStaysLocal],
    };

    private string BuildStrengthText() => Loc.Format(
        LocalizationKeys.Setup_StrengthText,
        ErrorText.Strength(_strengthLevel),
        _strengthBits);

    private string BuildKdfSummary() => Loc.Format(
        LocalizationKeys.Setup_KdfSummary,
        _kdfMemoryMib,
        _kdfIterations,
        _kdfParallelism);

    public void Dispose()
    {
        StopListeningForCultureChanges();
        _secretKey?.Dispose();
        _secretKey = null;
        MasterPassword = string.Empty;
        ConfirmPassword = string.Empty;
        SecretKeyDisplay = string.Empty;
    }
}
