using System.Collections.ObjectModel;
using System.ComponentModel;
using Arcon.App.Services;
using Arcon.Core.Abstractions;

namespace Arcon.App.ViewModels;

/// <summary>
/// Everything a screen needs from the app shell. Screens never touch the repository, settings or platform
/// services directly; they go through the shell so locking and zeroization stay in one place.
/// </summary>
public interface IShell
{
    VaultService Vault { get; }

    SettingsStore Settings { get; }

    /// <summary>Device-held quick unlock (docs/03 §6). Presentation-neutral: the screens word every reason.</summary>
    QuickUnlockService QuickUnlock { get; }

    IClipboardService Clipboard { get; }

    IFileDialogService Dialogs { get; }

    /// <summary>Replaces the whole screen (setup, unlock, vault).</summary>
    void Navigate(object viewModel);

    /// <summary>Locks the vault, zeroes the session and shows the unlock screen.</summary>
    void Lock(string? notice = null);

    /// <summary>Tells the auto-lock timer the user is still there.</summary>
    void NoteActivity();

    /// <summary>Short, non-secret status line at the bottom of the window.</summary>
    void SetStatus(string message);

    /// <summary>Applies a change to the open vault and saves it; a failed save undoes the change.</summary>
    Task ApplyAsync(Action<Arcon.Core.Session.UnlockedVault> change, CancellationToken cancellationToken = default);

    Task SaveAsync(CancellationToken cancellationToken = default);
}
