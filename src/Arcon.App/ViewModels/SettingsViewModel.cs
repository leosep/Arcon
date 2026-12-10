using System.Collections.ObjectModel;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using Arcon.Core.Import;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>
/// One entry of the language selector. <c>System</c> follows the OS UI language, so its label is translated;
/// English and Español always stay in their own language.
/// </summary>
public sealed class LanguageOption : ObservableObject
{
    private readonly string? _name;

    public LanguageOption(string code, string? name = null)
    {
        Code = code;
        _name = name;
    }

    /// <summary><c>system</c> or a two-letter culture code.</summary>
    public string Code { get; }

    public string DisplayName => _name ?? Localizer.Instance[LocalizationKeys.Settings_LanguageSystem];

    /// <summary>Re-reads a translated label after the language changed; the item itself stays selected.</summary>
    internal void RefreshDisplayName() => OnPropertyChanged(nameof(DisplayName));
}

/// <summary>Settings, master password change, backups and the Emergency Kit (docs/00 §3.2–3.4).</summary>
public sealed partial class SettingsViewModel : LocalizedObservableObject, IDisposable
{
    private const string SystemCultureCode = "system";

    private static readonly string[] ImportExtensions = { "json", "csv" };

    private readonly IShell _shell;
    private readonly VaultViewModel _vault;
    private PasswordStrengthLevel? _newPasswordLevel;
    private readonly LanguageOption[] _languages = BuildLanguages();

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

        VaultId = shell.Vault.VaultIdHex ?? string.Empty;
        RequiresSecretKey = shell.Vault.RequiresSecretKey;
    }

    public ObservableCollection<string> Backups { get; } = new();

    public string VaultDirectory => _shell.Vault.VaultDirectory;

    public string VaultId { get; }

    public bool RequiresSecretKey { get; }

    public string SecuritySummary => _vault.SecuritySummary;

    public string BackupCountText => Backups.Count == 0
        ? Loc[LocalizationKeys.Settings_BackupsNone]
        : Loc.Format(LocalizationKeys.Settings_BackupsCount, Backups.Count);

    /// <summary>
    /// The selector's items are created once and kept for the lifetime of the screen: rebuilding them would drop the
    /// user's selection every time the language changes.
    /// </summary>
    public IReadOnlyList<LanguageOption> Languages => _languages;

    /// <summary>Applies the choice immediately, then persists it; <c>null</c> in settings means "follow the OS".</summary>
    public LanguageOption SelectedLanguage
    {
        get
        {
            var code = _shell.Settings.Current.Culture ?? SystemCultureCode;
            return Languages.FirstOrDefault(option => string.Equals(option.Code, code, StringComparison.Ordinal))
                ?? Languages[0];
        }

        set
        {
            if (value is null) return;

            var current = _shell.Settings.Current.Culture ?? SystemCultureCode;
            if (string.Equals(value.Code, current, StringComparison.Ordinal)) return;

            _shell.Settings.Current.Culture = value.Code == SystemCultureCode ? null : value.Code;
            _shell.Settings.Save();

            Localizer.Instance.SetCulture(value.Code == SystemCultureCode
                ? Localizer.DetectDefaultCulture()
                : value.Code);

            SuccessMessage = Loc[LocalizationKeys.Settings_LanguageChanged];
            _shell.SetStatus(SuccessMessage);
        }
    }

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
        _newPasswordLevel = string.IsNullOrEmpty(value) ? null : report.Level;
        UpdateNewPasswordStrength();
    }

    partial void OnNewPasswordStrengthChanged(string value) => OnPropertyChanged(nameof(HasNewPasswordStrength));

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnSuccessMessageChanged(string value) => OnPropertyChanged(nameof(HasSuccess));

    partial void OnWarningMessageChanged(string value) => OnPropertyChanged(nameof(HasWarning));

    protected override void OnCultureChanged()
    {
        UpdateNewPasswordStrength();
        foreach (var option in _languages) option.RefreshDisplayName();

        // Messages and errors were worded in the previous language; drop them instead of leaving them behind.
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;
        WarningMessage = string.Empty;

        OnPropertyChanged(nameof(SecuritySummary));
        OnPropertyChanged(nameof(BackupCountText));
    }

    [RelayCommand]
    private async Task ChangeMasterPasswordAsync()
    {
        if (IsBusy) return;
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;

        var errors = MasterPasswordPolicy.ValidateIssues(NewPassword)
            .Select(ErrorText.MasterPassword)
            .ToList();
        if (!string.Equals(NewPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            errors.Add(Loc[LocalizationKeys.Settings_ErrorNoMatch]);
        }

        if (RequiresSecretKey && string.IsNullOrWhiteSpace(CurrentSecretKey))
        {
            errors.Add(Loc[LocalizationKeys.Settings_ErrorNeedCurrentSecretKey]);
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
            SuccessMessage = Loc[KeepSecretKey
                ? LocalizationKeys.Settings_SuccessChanged
                : LocalizationKeys.Settings_SuccessChangedNoKey];
            _vault.Refresh();
            _shell.SetStatus(Loc[LocalizationKeys.Settings_StatusChanged]);
        }
        catch (AuthenticationFailedException)
        {
            ErrorMessage = Loc[LocalizationKeys.Settings_ErrorWrongCurrent];
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (IOException ex)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Settings_ErrorWrite, ex.Message);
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
                ErrorMessage = Loc[LocalizationKeys.Settings_ErrorKitKey];
                return;
            }
        }

        var html = EmergencyKit.BuildHtml(
            VaultId,
            keyText,
            DateTimeOffset.UtcNow,
            Loc[LocalizationKeys.Settings_KitPlatformNote]);

        var saved = await _shell.Dialogs
            .SaveTextFileAsync(
                Loc[LocalizationKeys.Settings_KitDialogTitle],
                "arcon-emergency-kit.html",
                "html",
                html)
            .ConfigureAwait(true);

        if (saved)
        {
            KitSecretKey = string.Empty;
            _shell.SetStatus(Loc[LocalizationKeys.Settings_StatusKitSaved]);
        }
    }

    [RelayCommand]
    private async Task ImportAsync()
    {
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;
        WarningMessage = string.Empty;

        var picked = await _shell.Dialogs
            .OpenTextFileAsync(Loc[LocalizationKeys.Settings_ImportDialogTitle], ImportExtensions)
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

            var summary = Loc.Format(LocalizationKeys.Settings_ImportSummary, result.Items.Count, fileName);
            if (result.Skipped > 0) summary += Loc.Format(LocalizationKeys.Settings_ImportSkipped, result.Skipped);
            SuccessMessage = summary + Loc[LocalizationKeys.Settings_ImportDeleteFile];
            if (result.Warnings.Count > 0)
            {
                WarningMessage = string.Join(Environment.NewLine, result.Warnings);
                if (result.SuppressedWarnings > 0)
                {
                    WarningMessage += Environment.NewLine +
                        Loc.Format(LocalizationKeys.Settings_ImportMoreWarnings, result.SuppressedWarnings);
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
            ErrorMessage = Loc.Format(LocalizationKeys.Settings_ErrorImportRead, ex.Message);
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
                .SaveBytesFileAsync(
                    Loc[LocalizationKeys.Settings_ExportDialogTitle],
                    name,
                    "arc",
                    bytes)
                .ConfigureAwait(true);

            _shell.SetStatus(Loc[saved
                ? LocalizationKeys.Settings_StatusExportSaved
                : LocalizationKeys.Settings_StatusExportCancelled]);
        }
        catch (IOException ex)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Settings_ErrorRead, ex.Message);
        }
    }

    [RelayCommand]
    private void Back()
    {
        _shell.NoteActivity();

        // Returning to the same instance would show text cached before the language switch (and the shell disposed it
        // when this screen opened). A new view model rebuilds the list in the active language from the unlocked document.
        _shell.Navigate(new VaultViewModel(_shell));
    }

    [RelayCommand]
    private void LockVault() => _shell.Lock();

    public void Dispose() => StopListeningForCultureChanges();

    private void UpdateNewPasswordStrength() =>
        NewPasswordStrength = _newPasswordLevel is { } level ? ErrorText.Strength(level) : string.Empty;

    private static LanguageOption[] BuildLanguages() => new[]
    {
        new LanguageOption(SystemCultureCode),
        new LanguageOption(Localizer.English, "English"),
        new LanguageOption(Localizer.Spanish, "Español"),
    };

    private static bool LooksLikeJson(string content)
    {
        var trimmed = content.AsSpan().TrimStart();
        return trimmed.Length > 0 && trimmed[0] == '{';
    }
}
