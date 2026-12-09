namespace Arcon.App.Services;

/// <summary>Non-secret, user-editable settings persisted as JSON (docs/01 §7).</summary>
public sealed class AppSettings
{
    public int Version { get; set; } = 1;

    /// <summary>Idle minutes before the vault locks itself. 0 disables the idle timer (lock on close still applies).</summary>
    public int AutoLockMinutes { get; set; } = 1;

    /// <summary>Seconds before a copied secret is cleared from the clipboard.</summary>
    public int ClipboardClearSeconds { get; set; } = 20;

    public bool RequireSecretKey { get; set; } = true;

    public int BackupCount { get; set; } = 5;
}
