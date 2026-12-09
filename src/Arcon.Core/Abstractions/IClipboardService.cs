namespace Arcon.Core.Abstractions;

/// <summary>Clipboard access with mandatory expiry for sensitive values (docs/00 §3.2).</summary>
public interface IClipboardService
{
    Task CopyAsync(string text, CancellationToken cancellationToken = default);

    /// <summary>Copies a secret and clears the clipboard after <paramref name="clearAfter"/>, if it still holds that value.</summary>
    Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default);

    Task ClearAsync(CancellationToken cancellationToken = default);
}
