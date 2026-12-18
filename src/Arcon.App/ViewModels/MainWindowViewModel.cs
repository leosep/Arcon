using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Session;
using Arcon.Storage;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

/// <summary>
/// Application shell: owns the current screen, the auto-lock timer and the session lifecycle
/// (docs/00 §3.2). Locking always drops the decrypted document and zeroes the derived keys.
/// </summary>
public sealed partial class MainWindowViewModel : LocalizedObservableObject, IShell, IDisposable
{
    private readonly VaultService _vault;
    private readonly SettingsStore _settings;
    private readonly IClipboardService _clipboard;
    private readonly IFileDialogService _dialogs;
    private readonly QuickUnlockService _quickUnlock;
    private readonly DispatcherTimer _autoLockTimer;
    private DateTimeOffset _lastActivity = DateTimeOffset.UtcNow;
    private bool _initialized;
    private bool _disposed;

    public MainWindowViewModel(
        VaultService vault,
        SettingsStore settings,
        IClipboardService clipboard,
        IFileDialogService dialogs,
        QuickUnlockService quickUnlock)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(clipboard);
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(quickUnlock);

        _vault = vault;
        _settings = settings;
        _clipboard = clipboard;
        _dialogs = dialogs;
        _quickUnlock = quickUnlock;

        _autoLockTimer = new DispatcherTimer(TimeSpan.FromSeconds(5), DispatcherPriority.Background, OnAutoLockTick);
        _autoLockTimer.Start();
    }

    [ObservableProperty]
    private object? _current;

    [ObservableProperty]
    private string _statusMessage = string.Empty;

    [ObservableProperty]
    private bool _isBusy;

    public VaultService Vault => _vault;

    public SettingsStore Settings => _settings;

    public QuickUnlockService QuickUnlock => _quickUnlock;

    public IClipboardService Clipboard => _clipboard;

    public IFileDialogService Dialogs => _dialogs;

    public string VaultDirectory => _vault.VaultDirectory;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string VersionText => Loc.Format(
        LocalizationKeys.Main_Version,
        typeof(MainWindowViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.0");

    protected override void OnCultureChanged() => OnPropertyChanged(nameof(VersionText));

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        if (_initialized) return;
        _initialized = true;

        try
        {
            var probe = await _vault.ProbeAsync(cancellationToken).ConfigureAwait(true);

            // A wrap that this device can already prove invalid (reboot, expiry, other epoch) never survives a start.
            await _quickUnlock.PruneInvalidAsync(probe.Header, cancellationToken).ConfigureAwait(true);

            Navigate(probe.Exists ? new UnlockViewModel(this, probe) : new SetupViewModel(this));
        }
        catch (ArconException ex)
        {
            SetStatus(ErrorText.Describe(ex));
            Navigate(new UnlockViewModel(this, new VaultProbe(true, null)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetStatus(Loc.Format(LocalizationKeys.Main_StatusReadFolderError, ex.Message));
            Navigate(new UnlockViewModel(this, new VaultProbe(true, null)));
        }
    }

    public void Navigate(object viewModel)
    {
        (Current as IDisposable)?.Dispose();
        Current = viewModel;
    }

    public void Lock(string? notice = null)
    {
        // Already locked (or no vault yet): there is nothing to drop, and rebuilding the screen without a header would
        // tell the user that they have no vault.
        if (!_vault.IsUnlocked) return;

        // The new Secret Key is on screen and exists nowhere else. The vault is still empty, so leaving it open protects
        // the user more than locking them out of it forever.
        if (Current is SetupViewModel) return;

        var header = _vault.Current?.Header;
        _vault.Lock();
        Navigate(new UnlockViewModel(this, new VaultProbe(header is not null, header), notice));
        SetStatus(notice ?? Loc[LocalizationKeys.Main_StatusLocked]);
    }

    public void NoteActivity() => _lastActivity = DateTimeOffset.UtcNow;

    public void SetStatus(string message) => StatusMessage = message;

    public async Task ApplyAsync(Action<UnlockedVault> change, CancellationToken cancellationToken = default)
    {
        await _vault.ApplyAsync(change, cancellationToken).ConfigureAwait(true);
        NoteActivity();
    }

    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        await _vault.SaveAsync(cancellationToken).ConfigureAwait(true);
        NoteActivity();
    }

    [RelayCommand]
    private void LockNow() => Lock();

    [RelayCommand]
    private void TrackActivity() => NoteActivity();

    private void OnAutoLockTick(object? sender, EventArgs e)
    {
        if (!_vault.IsUnlocked) return;

        var timeoutMinutes = _settings.Current.AutoLockMinutes;
        if (timeoutMinutes <= 0) return;

        var idle = DateTimeOffset.UtcNow - _lastActivity;
        if (idle < TimeSpan.FromMinutes(timeoutMinutes)) return;

        Lock(Loc[LocalizationKeys.Main_StatusLockedAuto]);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopListeningForCultureChanges();
        _autoLockTimer.Stop();

        // The clear timer dies with the process; a copied password must not outlive the app. Best effort on shutdown.
        _ = _clipboard.ClearAsync();
        _vault.Dispose();
        (Current as IDisposable)?.Dispose();
    }
}
