using System.Collections.ObjectModel;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using Arcon.Core.Import;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>Settings, master password change, backups and the Emergency Kit (docs/00 §3.2–3.4).</summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly IShell _shell;
    private readonly VaultViewModel _vault;

    public SettingsViewModel(IShell shell, VaultViewModel vault)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(vault);
        _shell = shell;
        _vault = vault;

        foreach (var backup in shell.Vault.ListBackups())
        {
            Backups.Add(Path.GetFileName(backup));
        }

        BackupCountText = Backups.Count == 0
            ? "No rotating backups yet. One is created on every save."
            : $"{Backups.Count} encrypted backup(s) in the vault folder.";

        VaultId = shell.Vault.VaultIdHex ?? string.Empty;
        RequiresSecretKey = shell.Vault.RequiresSecretKey;
        SecuritySummary = vault.SecuritySummary;
    }

    public ObservableCollection<string> Backups { get; } = new();

    public string VaultDirectory => _shell.Vault.VaultDirectory;

    public string VaultId { get; }

    public bool RequiresSecretKey { get; }

    public string SecuritySummary { get; }

    public string BackupCountText { get; }

    public bool HasError => ErrorMessage.Length > 0;

    public bool HasWarning => WarningMessage.Length > 0;

    public bool HasSuccess => SuccessMessage.Length > 0;

    public bool HasNewPasswordStrength => NewPasswordStrength.Length > 0;

    public bool HasBackups => Backups.Count > 0;

    public int AutoLockMinutes
    {
        get => _shell.Settings.Current.AutoLockMinutes;
        set
        {
            var clamped = Math.Clamp(value, 0, 240);
            if (clamped == _shell.Settings.Current.AutoLockMinutes) return;
            _shell.Settings.Current.AutoLockMinutes = clamped;
            _shell.Settings.Save();
            OnPropertyChanged();
        }
    }

    public int ClipboardClearSeconds
    {
        get => _shell.Settings.Current.ClipboardClearSeconds;
        set
        {
            var clamped = Math.Clamp(value, 5, 300);
            if (clamped == _shell.Settings.Current.ClipboardClearSeconds) return;
            _shell.Settings.Current.ClipboardClearSeconds = clamped;
            _shell.Settings.Save();
            OnPropertyChanged();
        }
    }

    [ObservableProperty]
    private string _currentPassword = string.Empty;

    [ObservableProperty]
    private string _currentSecretKey = string.Empty;

    [ObservableProperty]
    private string _newPassword = string.Empty;

    [ObservableProperty]
    private string _confirmPassword = string.Empty;

    [ObservableProperty]
    private bool _keepSecretKey = true;

    [ObservableProperty]
    private string _errorMessage = string.Empty;

    [ObservableProperty]
    private string _successMessage = string.Empty;

    [ObservableProperty]
    private string _warningMessage = string.Empty;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _kitSecretKey = string.Empty;

    [ObservableProperty]
    private string _newPasswordStrength = string.Empty;

    partial void OnNewPasswordChanged(string value)
    {
        var report = PasswordStrength.Evaluate(value);
        NewPasswordStrength = string.IsNullOrEmpty(value) ? string.Empty : report.Label;
    }

    partial void OnNewPasswordStrengthChanged(string value) => OnPropertyChanged(nameof(HasNewPasswordStrength));

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnSuccessMessageChanged(string value) => OnPropertyChanged(nameof(HasSuccess));

    partial void OnWarningMessageChanged(string value) => OnPropertyChanged(nameof(HasWarning));

    [RelayCommand]
    private async Task ChangeMasterPasswordAsync()
    {
        if (IsBusy) return;
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;

        var errors = MasterPasswordPolicy.Validate(NewPassword).ToList();
        if (!string.Equals(NewPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            errors.Add("The two new passwords do not match.");
        }

        if (RequiresSecretKey && string.IsNullOrWhiteSpace(CurrentSecretKey))
        {
            errors.Add("Enter the current Secret Key to authorise this change.");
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

            await _shell.Vault.ChangeMasterPasswordAsync(
                CurrentPassword,
                CurrentSecretKey,
                NewPassword,
                KeepSecretKey,
                parameters).ConfigureAwait(true);

            CurrentPassword = string.Empty;
            CurrentSecretKey = string.Empty;
            NewPassword = string.Empty;
            ConfirmPassword = string.Empty;
            SuccessMessage = KeepSecretKey
                ? "Master password changed. The vault key was re-wrapped; items were not re-encrypted."
                : "Master password changed and the Secret Key was removed. Only the master password now protects the vault.";
            _vault.Refresh();
            _shell.SetStatus("Master password changed.");
        }
        catch (AuthenticationFailedException)
        {
            ErrorMessage = "The current master password or Secret Key is incorrect.";
        }
        catch (ArconException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (IOException ex)
        {
            ErrorMessage = "The vault could not be written: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task ExportEmergencyKitAsync()
    {
        ErrorMessage = string.Empty;
        var keyText = KitSecretKey.Trim();
        if (RequiresSecretKey)
        {
            try
            {
                using var parsed = SecretKey.Parse(keyText);
            }
            catch (FormatException)
            {
                ErrorMessage = "Enter the full Secret Key of this vault to regenerate the kit.";
                return;
            }
        }

        var html = EmergencyKit.BuildHtml(
            VaultId,
            keyText,
            DateTimeOffset.UtcNow,
            "Regenerated from Arcon settings.");

        var saved = await _shell.Dialogs
            .SaveTextFileAsync("Save the Emergency Kit", "arcon-emergency-kit.html", "html", html)
            .ConfigureAwait(true);

        if (saved)
        {
            KitSecretKey = string.Empty;
            _shell.SetStatus("Emergency Kit saved. Keep it offline.");
        }
    }

    [RelayCommand]
    private async Task ImportAsync()
    {
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;
        WarningMessage = string.Empty;

        var picked = await _shell.Dialogs
            .OpenTextFileAsync("Import passwords", ImportExtensions)
            .ConfigureAwait(true);
        if (picked is null) return;

        var (fileName, extension, content) = picked.Value;
        try
        {
            ImportResult result;
            if (extension == "json")
            {
                result = BitwardenJsonImporter.Parse(content);
            }
            else if (extension == "csv")
            {
                result = CsvImporter.Parse(content);
            }
            else
            {
                result = LooksLikeJson(content) ? BitwardenJsonImporter.Parse(content) : CsvImporter.Parse(content);
            }

            foreach (var item in result.Items)
            {
                _shell.Vault.AddItem(item);
            }

            await _shell.SaveAsync().ConfigureAwait(true);
            _vault.Refresh();

            var summary = $"Imported {result.Items.Count} item(s) from {fileName}.";
            if (result.Skipped > 0) summary += $" Skipped {result.Skipped} row(s).";
            SuccessMessage = summary + " Delete the plaintext import file now: it is not protected by Arcon.";
            if (result.Warnings.Count > 0)
            {
                WarningMessage = string.Join(Environment.NewLine, result.Warnings);
                if (result.SuppressedWarnings > 0)
                {
                    WarningMessage += Environment.NewLine +
                        $"…and {result.SuppressedWarnings} more warning(s).";
                }
            }

            _shell.SetStatus(summary);
        }
        catch (FormatException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (IOException ex)
        {
            ErrorMessage = "The import file could not be read: " + ex.Message;
        }
    }

    [RelayCommand]
    private async Task ExportEncryptedCopyAsync()
    {
        ErrorMessage = string.Empty;
        try
        {
            var bytes = await File.ReadAllBytesAsync(_shell.Vault.VaultFilePath).ConfigureAwait(true);
            var name = $"arcon-backup-{(VaultId.Length >= 8 ? VaultId[..8] : VaultId)}-{DateTime.UtcNow:yyyyMMdd}.arc";
            var saved = await _shell.Dialogs
                .SaveBytesFileAsync("Save an encrypted vault copy", name, "arc", bytes)
                .ConfigureAwait(true);

            _shell.SetStatus(saved
                ? "Encrypted copy saved. It is only openable with this vault's master password and Secret Key."
                : "Export cancelled.");
        }
        catch (IOException ex)
        {
            ErrorMessage = "The vault file could not be read: " + ex.Message;
        }
    }

    private static readonly string[] ImportExtensions = { "json", "csv" };

    private static bool LooksLikeJson(string content)
    {
        var trimmed = content.AsSpan().TrimStart();
        return trimmed.Length > 0 && trimmed[0] == '{';
    }

    [RelayCommand]
    private void Back()
    {
        _shell.NoteActivity();
        _shell.Navigate(_vault);
    }

    [RelayCommand]
    private void LockVault() => _shell.Lock();
}
