using Arcon.Core;
using Arcon.Storage;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>Unlock screen: master password plus, when enabled, the device-held Secret Key.</summary>
public sealed partial class UnlockViewModel : ObservableObject, IDisposable
{
    private const int MaxDelaySeconds = 5;

    private readonly IShell _shell;
    private int _failedAttempts;

    public UnlockViewModel(IShell shell, VaultProbe probe, string? notice = null)
    {
        ArgumentNullException.ThrowIfNull(shell);
        ArgumentNullException.ThrowIfNull(probe);
        _shell = shell;
        VaultExists = probe.Exists;
        ShowSecretKeyField = probe.Header?.SecretKeyEnabled ?? true;
        Notice = notice ?? string.Empty;
        VaultHint = probe.Header is null
            ? string.Empty
            : $"Vault {probe.Header.VaultIdHex[..8]}… · epoch {probe.Header.Epoch} · {probe.Header.Kdf.MemoryKib / 1024} MiB Argon2id";
    }

    public bool VaultExists { get; }

    public bool ShowSecretKeyField { get; }

    public string Title => VaultExists ? "Unlock Arcon" : "No vault found";

    public string Subtitle => VaultExists
        ? "Enter your master password. Everything is decrypted locally."
        : "There is no vault file in this folder yet.";

    public string VaultHint { get; }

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
                ErrorMessage = "Enter your master password.";
                return;
            }

            if (ShowSecretKeyField && string.IsNullOrWhiteSpace(SecretKeyText))
            {
                ErrorMessage = "This vault needs its Secret Key as well as the master password.";
                return;
            }

            await _shell.Vault.UnlockAsync(MasterPassword, SecretKeyText).ConfigureAwait(true);

            MasterPassword = string.Empty;
            SecretKeyText = string.Empty;
            _failedAttempts = 0;
            _shell.Navigate(new VaultViewModel(_shell));
            _shell.SetStatus("Vault unlocked.");
        }
        catch (AuthenticationFailedException)
        {
            await RegisterFailureAsync("The master password or Secret Key is incorrect.").ConfigureAwait(true);
        }
        catch (RollbackDetectedException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (ArconException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (IOException ex)
        {
            ErrorMessage = "The vault file could not be read: " + ex.Message;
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
            ? $"{message} Waiting {delay} seconds before the next attempt."
            : message;
        await Task.Delay(TimeSpan.FromSeconds(delay)).ConfigureAwait(true);
    }

    public void Dispose()
    {
        MasterPassword = string.Empty;
        SecretKeyText = string.Empty;
    }
}
