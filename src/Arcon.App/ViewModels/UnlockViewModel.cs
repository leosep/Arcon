using Arcon.App.Localization;
using Arcon.Core;
using Arcon.Storage;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>Unlock screen: master password plus, when enabled, the device-held Secret Key.</summary>
public sealed partial class UnlockViewModel : LocalizedObservableObject, IDisposable
{
    private const int MaxDelaySeconds = 5;

    private readonly IShell _shell;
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

    public char MaskChar => IsRevealed ? '\0' : '●';

    public bool CanUnlock => VaultExists && !IsBusy;

    public bool HasError => ErrorMessage.Length > 0;

    public bool HasNotice => Notice.Length > 0;

    partial void OnIsRevealedChanged(bool value) => OnPropertyChanged(nameof(MaskChar));

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanUnlock));

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnNoticeChanged(string value) => OnPropertyChanged(nameof(HasNotice));

    protected override void OnCultureChanged()
    {
        // An error raised in the previous language would sit on screen untranslated.
        ErrorMessage = string.Empty;

        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(VaultHint));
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
            await RegisterFailureAsync(Loc[LocalizationKeys.Unlock_ErrorWrongCredentials]).ConfigureAwait(true);
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (IOException ex)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Unlock_ErrorVaultRead, ex.Message);
        }
        finally
        {
            IsBusy = false;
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
