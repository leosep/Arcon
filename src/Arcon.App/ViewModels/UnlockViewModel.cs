using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Storage;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>Unlock screen: master password plus, when enabled, the device-held Secret Key or Windows Hello quick unlock.</summary>
public sealed partial class UnlockViewModel : LocalizedObservableObject, IDisposable
{
    private const int MaxDelaySeconds = 5;

    private readonly IShell _shell;
    private readonly VaultProbe _probe;
    private int _failedAttempts;
    private readonly string _vaultIdPrefix = string.Empty;
    private readonly uint _vaultEpoch;
    private readonly uint _vaultMemoryMib;
    private readonly bool _hasHeader;

    public UnlockViewModel(IShell shell, VaultProbe probe, string? notice = null)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(probe);
        _shell = shell;
        _probe = probe;
        VaultExists = probe.Exists;
        ShowSecretKeyField = probe.Header?.SecretKeyEnabled ?? true;
        Notice = notice ?? string.Empty;
        _hasHeader = probe.Header is not null;
        if (probe.Header is { } header)
        {
            _vaultIdPrefix = header.VaultIdHex[..8];
            _vaultEpoch = header.Epoch;
            _vaultMemoryMib = header.Kdf.MemoryKib / 1024;
        }

        QuickUnlockAvailability = LoadQuickUnlockAsync();
    }

    public bool VaultExists { get; }

    public bool ShowSecretKeyField { get; }

    public string Title => Loc[VaultExists ? LocalizationKeys.Unlock_Title : LocalizationKeys.Unlock_TitleNoVault];

    public string Subtitle => Loc[VaultExists ? LocalizationKeys.Unlock_Subtitle : LocalizationKeys.Unlock_SubtitleNoVault];

    public string VaultHint => _hasHeader
        ? Loc.Format(LocalizationKeys.Unlock_VaultHint, _vaultIdPrefix, _vaultEpoch, _vaultMemoryMib)
        : string.Empty;

    [ObservableProperty]
    private string _masterPassword = string.Empty;

    [ObservableProperty]
    private string _secretKeyText = string.Empty;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _errorMessage = string.Empty;

    [ObservableProperty]
    private string _notice = string.Empty;

    [ObservableProperty]
    private bool _isRevealed;

    /// <summary>True only when the device key, the biometrics, the user's choice and the policy all still allow it.</summary>
    [ObservableProperty]
    private bool _showQuickUnlock;

    [ObservableProperty]
    private string _quickUnlockHint = string.Empty;

    /// <summary>The availability probe, exposed so tests can await it instead of polling the UI.</summary>
    internal Task QuickUnlockAvailability { get; }

    public char MaskChar => IsRevealed ? '\0' : '●';

    public bool CanUnlock => VaultExists && !IsBusy;

    public bool CanQuickUnlock => ShowQuickUnlock && !IsBusy;

    public bool HasError => ErrorMessage.Length > 0;

    public bool HasNotice => Notice.Length > 0;

    public bool HasQuickUnlockHint => QuickUnlockHint.Length > 0;

    partial void OnIsRevealedChanged(bool value) => OnPropertyChanged(nameof(MaskChar));

    partial void OnIsBusyChanged(bool value)
    {
        OnPropertyChanged(nameof(CanUnlock));
        OnPropertyChanged(nameof(CanQuickUnlock));
    }

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnNoticeChanged(string value) => OnPropertyChanged(nameof(HasNotice));

    partial void OnQuickUnlockHintChanged(string value) => OnPropertyChanged(nameof(HasQuickUnlockHint));

    partial void OnShowQuickUnlockChanged(bool value)
    {
        OnPropertyChanged(nameof(CanQuickUnlock));
    }

    protected override void OnCultureChanged()
    {
        // An error raised in the previous language would sit on screen untranslated.
        ErrorMessage = string.Empty;

        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(VaultHint));

        // The hint must re-read through the localizer, but the probe itself must not run again on a language switch.
        QuickUnlockHint = ShowQuickUnlock ? Loc[LocalizationKeys.Unlock_QuickUnlockHint] : string.Empty;
    }

    [RelayCommand]
    public async Task UnlockAsync()
    {
        if (IsBusy || !VaultExists) return;

        IsBusy = true;
        ErrorMessage = string.Empty;
        try
        {
            if (string.IsNullOrEmpty(MasterPassword))
            {
                ErrorMessage = Loc[LocalizationKeys.Unlock_ErrorEmptyPassword];
                return;
            }

            if (ShowSecretKeyField && string.IsNullOrWhiteSpace(SecretKeyText))
            {
                ErrorMessage = Loc[LocalizationKeys.Unlock_ErrorNeedSecretKey];
                return;
            }

            await _shell.Vault.UnlockAsync(MasterPassword, SecretKeyText).ConfigureAwait(true);

            MasterPassword = string.Empty;
            SecretKeyText = string.Empty;
            _failedAttempts = 0;
            _shell.Navigate(new VaultViewModel(_shell));
            _shell.SetStatus(Loc[LocalizationKeys.Unlock_StatusUnlocked]);
        }
        catch (AuthenticationFailedException)
        {
            // ADR 0013: a rejected password must not stay in the view model (and in the bound TextBox) while the app
            // sits on the unlock screen. The Secret Key stays so the user only retypes the part that was wrong.
            MasterPassword = string.Empty;
            await RegisterFailureAsync(Loc[LocalizationKeys.Unlock_ErrorWrongCredentials]).ConfigureAwait(true);
        }
        catch (FormatException)
        {
            // A typo in the Secret Key; the password was not even tried, so nothing counts as a failed attempt.
            ErrorMessage = Loc[LocalizationKeys.Unlock_ErrorSecretKeyFormat];
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Unlock_ErrorVaultRead, ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Quick unlock: OS presence check, then the keystore unwraps the Vault Key. Every failure leaves the vault locked
    /// and says why; there is no "open anyway" path (docs/02 §5 fail closed).
    /// </summary>
    [RelayCommand]
    public async Task QuickUnlockAsync()
    {
        if (IsBusy || !ShowQuickUnlock) return;
        if (_probe.Header is not { } header)
        {
            ErrorMessage = Loc[LocalizationKeys.Unlock_QuickUnlockUnavailable];
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        SecureBuffer? vaultKey = null;
        try
        {
            vaultKey = await _shell.QuickUnlock
                .UnlockAsync(Loc[LocalizationKeys.Unlock_QuickUnlockReason], header)
                .ConfigureAwait(true);

            await _shell.Vault.UnlockWithVaultKeyAsync(vaultKey).ConfigureAwait(true);
            _failedAttempts = 0;
            _shell.Navigate(new VaultViewModel(_shell));
            _shell.SetStatus(Loc[LocalizationKeys.Unlock_StatusUnlocked]);
        }
        catch (QuickUnlockException ex)
        {
            ErrorMessage = ErrorText.QuickUnlock(ex.Reason);
            RefreshQuickUnlock();
        }
        catch (AuthenticationFailedException)
        {
            // The VK unwrapped but the container did not authenticate: fail closed and keep the vault locked.
            ErrorMessage = Loc[LocalizationKeys.Unlock_QuickUnlockFailed];
            RefreshQuickUnlock();
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Unlock_ErrorVaultRead, ex.Message);
        }
        finally
        {
            vaultKey?.Dispose();
            IsBusy = false;
        }
    }

    private async Task LoadQuickUnlockAsync()
    {
        try
        {
            var supported = await _shell.QuickUnlock.IsSupportedAsync().ConfigureAwait(true);
            var status = _shell.QuickUnlock.GetStatus();
            var available = supported && status.IsConfigured && status.BlockReason == QuickUnlockBlockReason.None;

            ShowQuickUnlock = available;
            QuickUnlockHint = available ? Loc[LocalizationKeys.Unlock_QuickUnlockHint] : string.Empty;

            if (!available && status.IsConfigured && status.BlockReason != QuickUnlockBlockReason.None)
            {
                // Tells the user why the button they expect is missing instead of silently dropping it.
                Notice = ErrorText.QuickUnlock(status.BlockReason);
            }
        }
        catch (Exception ex) when (ex is KeystoreException or InvalidOperationException)
        {
            ShowQuickUnlock = false;
            QuickUnlockHint = string.Empty;
        }
    }

    private void RefreshQuickUnlock()
    {
        var status = _shell.QuickUnlock.GetStatus();
        if (status.CanUnlock) return;

        ShowQuickUnlock = false;
        QuickUnlockHint = string.Empty;
        if (status.IsConfigured || status.BlockReason is QuickUnlockBlockReason.Expired
            or QuickUnlockBlockReason.TooManyAttempts
            or QuickUnlockBlockReason.DeviceChanged
            or QuickUnlockBlockReason.VaultChanged
            or QuickUnlockBlockReason.Tampered)
        {
            Notice = ErrorText.QuickUnlock(status.BlockReason);
        }
    }

    private async Task RegisterFailureAsync(string message)
    {
        _failedAttempts++;
        var delay = Math.Min(_failedAttempts, MaxDelaySeconds);
        ErrorMessage = delay > 1
            ? Loc.Format(LocalizationKeys.Unlock_ErrorWrongWithDelay, message, delay)
            : message;
        await Task.Delay(TimeSpan.FromSeconds(delay)).ConfigureAwait(true);
    }

    public void Dispose()
    {
        StopListeningForCultureChanges();
        MasterPassword = string.Empty;
        SecretKeyText = string.Empty;
    }
}
