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
public sealed partial class SetupViewModel : ObservableObject, IDisposable
{
    private readonly IShell _shell;
    private SecretKey? _secretKey;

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
    public string Title => "Create your vault";

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string Subtitle =>
        "Arcon encrypts everything on this device. There is no account and no server: your master password never leaves this machine.";

    public bool CanCreate => !IsBusy && !ShowSecretKey;

    public bool HasError => ErrorMessage.Length > 0;

    public bool HasStrength => StrengthText.Length > 0;

    public bool ShowCreateForm => !ShowSecretKey;

    public IReadOnlyList<string> Rules { get; } = new[]
    {
        "At least 12 characters, ideally a long passphrase of several words.",
        "Nobody can reset it. Store it and the Secret Key in separate, safe places.",
        "The Secret Key is generated here and is never uploaded anywhere.",
    };

    partial void OnMasterPasswordChanged(string value)
    {
        var report = PasswordStrength.Evaluate(value);
        StrengthText = string.IsNullOrEmpty(value) ? string.Empty : $"{report.Label} — {report.EntropyBits:0} bits of entropy";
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
        _shell.SetStatus("Suggested passphrase copied to the clipboard; it will be cleared automatically.");
    }

    [RelayCommand]
    private async Task CreateAsync()
    {
        if (IsBusy) return;
        ErrorMessage = string.Empty;

        var errors = MasterPasswordPolicy.Validate(MasterPassword).ToList();
        if (!string.Equals(MasterPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            errors.Add("The two master passwords do not match.");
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
            KdfSummary = string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"Argon2id · {parameters.MemoryKib / 1024} MiB · {parameters.Iterations} iterations · {parameters.Parallelism} lanes");

            MasterPassword = string.Empty;
            ConfirmPassword = string.Empty;

            if (_secretKey is null)
            {
                _shell.Navigate(new VaultViewModel(_shell));
                _shell.SetStatus("Vault created without a Secret Key. You can add one later by changing the master password.");
                return;
            }

            SecretKeyDisplay = _secretKey.ToDisplayString();
            ShowSecretKey = true;
            _shell.SetStatus("Vault created. Save the Secret Key now — it is shown only once.");
        }
        catch (ArconException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (IOException ex)
        {
            ErrorMessage = "The vault file could not be written: " + ex.Message;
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
            "Printed from Arcon on this device.");

        var saved = await _shell.Dialogs
            .SaveTextFileAsync(
                "Save the Emergency Kit",
                "arcon-emergency-kit.html",
                "html",
                html)
            .ConfigureAwait(true);

        _shell.SetStatus(saved
            ? "Emergency Kit saved. Print it or store it offline, then delete the file if you printed it."
            : "Emergency Kit not saved.");
    }

    [RelayCommand]
    private void ContinueToVault()
    {
        ShowSecretKey = false;
        SecretKeyDisplay = string.Empty;
        _secretKey?.Dispose();
        _secretKey = null;
        _shell.Navigate(new VaultViewModel(_shell));
        _shell.SetStatus("Vault ready. Add your first item.");
    }

    public void Dispose()
    {
        _secretKey?.Dispose();
        _secretKey = null;
        MasterPassword = string.Empty;
        ConfirmPassword = string.Empty;
        SecretKeyDisplay = string.Empty;
    }
}
