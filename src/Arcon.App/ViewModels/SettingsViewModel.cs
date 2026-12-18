using System.Collections.ObjectModel;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using Arcon.Core.Import;
using Arcon.Core.Merge;
using Arcon.Core.Security;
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
    private readonly IClock _clock;
    private PasswordStrengthLevel? _newPasswordLevel;
    private readonly LanguageOption[] _languages = BuildLanguages();
    private int _auditedItems;
    private string _auditOldWindowText = string.Empty;
    private string _auditBreachedText = string.Empty;

    public SettingsViewModel(IShell shell, VaultViewModel vault, IClock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(vault);
        _shell = shell;
        _vault = vault;
        _clock = clock ?? new SystemClock();

        foreach (var backup in shell.Vault.ListBackups())
        {
            Backups.Add(Path.GetFileName(backup));
        }

        VaultId = shell.Vault.VaultIdHex ?? string.Empty;

        QuickUnlockLoad = LoadQuickUnlockAsync();

        // docs/00 §3.4: computed when this screen opens, over the decrypted vault only, and never stored.
        LoadSecurityAudit();
    }

    public ObservableCollection<string> Backups { get; } = new();

    public string VaultDirectory => _shell.Vault.VaultDirectory;

    public string VaultId { get; }

    /// <summary>Read live: changing the master password can remove the Secret Key while this screen is open.</summary>
    public bool RequiresSecretKey => _shell.Vault.RequiresSecretKey;

    public string SecuritySummary => _vault.SecuritySummary;

    // ---- Security dashboard (docs/00 §3.4) -------------------------------------------------------------------
    // Computed from the decrypted document when this screen opens and dropped when it closes. Nothing here is
    // persisted, logged or sent anywhere, and no row ever carries a password.

    public ObservableCollection<SecurityFindingRowViewModel> WeakFindings { get; } = new();

    public ObservableCollection<SecurityFindingRowViewModel> ReusedFindings { get; } = new();

    public ObservableCollection<SecurityFindingRowViewModel> OldFindings { get; } = new();

    public bool HasWeakFindings => WeakFindings.Count > 0;

    public bool HasReusedFindings => ReusedFindings.Count > 0;

    public bool HasOldFindings => OldFindings.Count > 0;

    public bool HasFindings => HasWeakFindings || HasReusedFindings || HasOldFindings;

    /// <summary>The vault has no passwords at all (secure notes only): there is nothing to audit, which is not "clean".</summary>
    public bool HasNoPasswords => _auditedItems == 0;

    /// <summary>Positive state: passwords were audited and none of them has a problem.</summary>
    public bool ShowAuditClean => !HasFindings && !HasNoPasswords;

    public string WeakCountText => Loc.Format(LocalizationKeys.Settings_AuditCountWeak, WeakFindings.Count);

    public string ReusedCountText => Loc.Format(LocalizationKeys.Settings_AuditCountReused, ReusedFindings.Count);

    public string OldCountText => Loc.Format(LocalizationKeys.Settings_AuditCountOld, OldFindings.Count);

    public string AuditSummaryText => HasFindings
        ? Loc.Format(LocalizationKeys.Settings_AuditSummary, WeakFindings.Count, ReusedFindings.Count, OldFindings.Count)
        : Loc[LocalizationKeys.Settings_AuditClean];

    public string AuditCoverageText => Loc.Format(LocalizationKeys.Settings_AuditCoverage, _auditedItems);

    /// <summary>"Not changed in over 365 days".</summary>
    public string AuditOldWindowText
    {
        get => _auditOldWindowText;
        private set => SetProperty(ref _auditOldWindowText, value);
    }

    /// <summary>Breached passwords need a network call that is not implemented: say so instead of implying "zero".</summary>
    public string AuditBreachedText
    {
        get => _auditBreachedText;
        private set => SetProperty(ref _auditBreachedText, value);
    }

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

    [ObservableProperty]
    private bool _isQuickUnlockSupported;

    [ObservableProperty]
    private bool _isQuickUnlockEnabled;

    [ObservableProperty]
    private string _quickUnlockStatusText = string.Empty;

    [ObservableProperty]
    private string _quickUnlockPassword = string.Empty;

    [ObservableProperty]
    private string _quickUnlockSecretKey = string.Empty;

    /// <summary>The availability probe; tests await it instead of polling the UI.</summary>
    internal Task QuickUnlockLoad { get; }

    public bool ShowQuickUnlockSection => IsQuickUnlockSupported || IsQuickUnlockEnabled;

    public bool CanEnableQuickUnlock => IsQuickUnlockSupported && !IsQuickUnlockEnabled;

    partial void OnIsQuickUnlockSupportedChanged(bool value) => OnPropertyChanged(nameof(ShowQuickUnlockSection));

    partial void OnIsQuickUnlockEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowQuickUnlockSection));
        OnPropertyChanged(nameof(CanEnableQuickUnlock));
    }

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

        foreach (var row in WeakFindings.Concat(ReusedFindings).Concat(OldFindings)) row.RefreshText();

        // Messages and errors were worded in the previous language; drop them instead of leaving them behind.
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;
        WarningMessage = string.Empty;

        OnPropertyChanged(nameof(SecuritySummary));
        OnPropertyChanged(nameof(BackupCountText));
        NotifyAuditTextChanged();
        UpdateQuickUnlockStatusText();
    }

    /// <summary>Opens the item a finding points at: the dashboard must be able to act, not just report.</summary>
    [RelayCommand]
    private void OpenFinding(SecurityFindingRowViewModel? row)
    {
        if (row is null) return;

        _shell.NoteActivity();
        var vault = new VaultViewModel(_shell);
        _shell.Navigate(vault);
        vault.Refresh(row.ItemId);
    }

    /// <summary>Recomputes the audit after an edit, an import or a delete made from this screen.</summary>
    [RelayCommand]
    private void RefreshSecurityAudit() => LoadSecurityAudit();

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
            OnPropertyChanged(nameof(RequiresSecretKey));

            CurrentPassword = string.Empty;
            CurrentSecretKey = string.Empty;
            NewPassword = string.Empty;
            ConfirmPassword = string.Empty;

            // The wrapped Vault Key is bound to the vault epoch and to this KEK; a password/Secret Key change makes it
            // invalid, so the device-held bypass is destroyed instead of being left to expire (docs/03 §6).
            if (_shell.QuickUnlock.IsConfigured)
            {
                await _shell.QuickUnlock.DisableAsync().ConfigureAwait(true);
                IsQuickUnlockEnabled = false;
                UpdateQuickUnlockStatusText();
            }

            SuccessMessage = Loc[KeepSecretKey
                ? LocalizationKeys.Settings_SuccessChanged
                : LocalizationKeys.Settings_SuccessChangedNoKey];
            _vault.Refresh();
            _shell.SetStatus(Loc[LocalizationKeys.Settings_StatusChanged]);
        }
        catch (AuthenticationFailedException)
        {
            // ADR 0013: a rejected password is cleared, so a wrong attempt does not linger in a bound field.
            CurrentPassword = string.Empty;
            ErrorMessage = Loc[LocalizationKeys.Settings_ErrorWrongCurrent];
        }
        catch (FormatException)
        {
            ErrorMessage = Loc[LocalizationKeys.Unlock_ErrorSecretKeyFormat];
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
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

        bool saved;
        try
        {
            saved = await _shell.Dialogs
                .SaveTextFileAsync(
                    Loc[LocalizationKeys.Settings_KitDialogTitle],
                    "arcon-emergency-kit.html",
                    "html",
                    html)
                .ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Common_ErrorFileWrite, ex.Message);
            return;
        }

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

        try
        {
            // Inside the try: the file may be locked (a CSV still open in Excel) or too large.
            var picked = await _shell.Dialogs
                .OpenTextFileAsync(Loc[LocalizationKeys.Settings_ImportDialogTitle], ImportExtensions)
                .ConfigureAwait(true);
            if (picked is null) return;

            var (fileName, extension, content) = picked.Value;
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

            await _shell.ApplyAsync(vault =>
            {
                foreach (var item in result.Items) vault.AddItem(item);
            }).ConfigureAwait(true);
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
        catch (ArconException ex)
        {
            // A vault-write failure while saving the imported items (disk full, corrupt container) must be shown, not
            // thrown out of the command: nothing was silently half-imported, the vault file is the previous one.
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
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

    /// <summary>
    /// Turns quick unlock on. The master password is re-authenticated first (docs/00 §3.2): the keystore wrap is only
    /// created after the user proved they still know the credential that protects the vault.
    /// </summary>
    [RelayCommand]
    private async Task EnableQuickUnlockAsync()
    {
        if (IsBusy) return;
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;

        if (string.IsNullOrEmpty(QuickUnlockPassword))
        {
            ErrorMessage = Loc[LocalizationKeys.Settings_QuickUnlockNeedPassword];
            return;
        }

        if (RequiresSecretKey && string.IsNullOrWhiteSpace(QuickUnlockSecretKey))
        {
            ErrorMessage = Loc[LocalizationKeys.Settings_ErrorNeedCurrentSecretKey];
            return;
        }

        IsBusy = true;
        try
        {
            await _shell.Vault.VerifyMasterPasswordAsync(QuickUnlockPassword, QuickUnlockSecretKey).ConfigureAwait(true);

            var unlocked = _shell.Vault.Current ?? throw new InvalidOperationException("The vault is locked.");
            await _shell.QuickUnlock.EnableAsync(unlocked.Header, unlocked.Keys.VaultKey).ConfigureAwait(true);

            QuickUnlockPassword = string.Empty;
            QuickUnlockSecretKey = string.Empty;
            IsQuickUnlockEnabled = true;
            UpdateQuickUnlockStatusText();
            SuccessMessage = Loc[LocalizationKeys.Settings_QuickUnlockEnabled];
            _shell.SetStatus(SuccessMessage);
        }
        catch (AuthenticationFailedException)
        {
            QuickUnlockPassword = string.Empty;
            ErrorMessage = Loc[LocalizationKeys.Settings_ErrorWrongCurrent];
        }
        catch (FormatException)
        {
            ErrorMessage = Loc[LocalizationKeys.Unlock_ErrorSecretKeyFormat];
        }
        catch (QuickUnlockException ex)
        {
            ErrorMessage = ErrorText.QuickUnlock(ex.Reason);
        }
        catch (KeystoreException)
        {
            ErrorMessage = ErrorText.QuickUnlock(QuickUnlockBlockReason.KeystoreUnavailable);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Settings_ErrorWrite, ex.Message);
        }
        catch (InvalidOperationException) when (!_shell.Vault.IsUnlocked)
        {
            // Auto-lock won the race; the unlock screen is already showing.
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task DisableQuickUnlockAsync()
    {
        ErrorMessage = string.Empty;
        SuccessMessage = string.Empty;
        try
        {
            await _shell.QuickUnlock.DisableAsync().ConfigureAwait(true);
            IsQuickUnlockEnabled = false;
            UpdateQuickUnlockStatusText();
            SuccessMessage = Loc[LocalizationKeys.Settings_QuickUnlockDisabled];
            _shell.SetStatus(SuccessMessage);
        }
        catch (KeystoreException)
        {
            ErrorMessage = ErrorText.QuickUnlock(QuickUnlockBlockReason.KeystoreUnavailable);
        }
    }

    public void Dispose() => StopListeningForCultureChanges();

    /// <summary>
    /// Audits the decrypted vault on this thread. Deliberately synchronous: the document is the live in-memory vault,
    /// and handing it to a worker thread while the UI can still edit it would be a race for no useful gain.
    /// </summary>
    private void LoadSecurityAudit()
    {
        WeakFindings.Clear();
        ReusedFindings.Clear();
        OldFindings.Clear();

        var document = _shell.Vault.Current?.Document;
        if (document is null)
        {
            _auditedItems = 0;
            NotifyAuditTextChanged();
            return;
        }

        var report = PasswordAudit.Evaluate(document, _clock.UtcNow);

        foreach (var finding in report.Weak.OrderBy(f => f.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            WeakFindings.Add(new SecurityFindingRowViewModel(finding));
        }

        foreach (var finding in report.Reused.OrderBy(f => f.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            ReusedFindings.Add(new SecurityFindingRowViewModel(finding));
        }

        foreach (var finding in report.Old.OrderBy(f => f.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            OldFindings.Add(new SecurityFindingRowViewModel(finding));
        }

        _auditedItems = report.AuditedItems;
        NotifyAuditTextChanged();
    }

    private void NotifyAuditTextChanged()
    {
        OnPropertyChanged(nameof(HasWeakFindings));
        OnPropertyChanged(nameof(HasReusedFindings));
        OnPropertyChanged(nameof(HasOldFindings));
        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasNoPasswords));
        OnPropertyChanged(nameof(ShowAuditClean));
        OnPropertyChanged(nameof(WeakCountText));
        OnPropertyChanged(nameof(ReusedCountText));
        OnPropertyChanged(nameof(OldCountText));
        OnPropertyChanged(nameof(AuditSummaryText));
        OnPropertyChanged(nameof(AuditCoverageText));
        AuditOldWindowText = Loc.Format(LocalizationKeys.Settings_AuditOldWindow, PasswordAudit.OldPasswordDays);
        AuditBreachedText = Loc[LocalizationKeys.Settings_AuditBreachedNotChecked];
    }

    private async Task LoadQuickUnlockAsync()
    {
        try
        {
            IsQuickUnlockSupported = await _shell.QuickUnlock.IsSupportedAsync().ConfigureAwait(true);
            IsQuickUnlockEnabled = _shell.QuickUnlock.IsConfigured;
        }
        catch (Exception ex) when (ex is KeystoreException or InvalidOperationException)
        {
            IsQuickUnlockSupported = false;
            IsQuickUnlockEnabled = false;
        }

        UpdateQuickUnlockStatusText();
    }

    private void UpdateQuickUnlockStatusText()
    {
        if (IsQuickUnlockEnabled)
        {
            QuickUnlockStatusText = Loc.Format(
                LocalizationKeys.Settings_QuickUnlockOn,
                _shell.QuickUnlock.LifetimeDays);
        }
        else
        {
            QuickUnlockStatusText = Loc[IsQuickUnlockSupported
                ? LocalizationKeys.Settings_QuickUnlockOff
                : LocalizationKeys.Settings_QuickUnlockUnsupported];
        }
    }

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
