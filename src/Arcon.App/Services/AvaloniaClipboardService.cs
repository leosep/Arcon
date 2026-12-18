using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Arcon.Core.Abstractions;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Threading;

namespace Arcon.App.Services;

/// <summary>
/// Avalonia clipboard with automatic clearing for sensitive values. Only a value this app put there is cleared: whatever
/// the user copied afterwards, in any app, is theirs.
/// </summary>
public sealed class AvaloniaClipboardService : IClipboardService
{
    private const int ClearAttempts = 5;
    private static readonly TimeSpan ClearRetryDelay = TimeSpan.FromMilliseconds(250);

    private readonly Func<TopLevel?> _topLevel;
    private readonly object _gate = new();
    private CancellationTokenSource? _clearTimer;

    /// <summary>SHA-256 of the last sensitive value, so the service does not keep the secret itself alive.</summary>
    private byte[]? _sensitiveHash;

    public AvaloniaClipboardService(Func<TopLevel?> topLevel) => _topLevel = topLevel;

    public async Task CopyAsync(string text, CancellationToken cancellationToken = default)
    {
        var clipboard = _topLevel()?.Clipboard;
        if (clipboard is null) return;
        await clipboard.SetTextAsync(text).ConfigureAwait(false);
    }

    public async Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default)
    {
        await CopyAsync(text, cancellationToken).ConfigureAwait(false);

        CancellationTokenSource tokenSource;
        lock (_gate)
        {
            StopTimer();
            tokenSource = new CancellationTokenSource();
            _clearTimer = tokenSource;
            _sensitiveHash = Hash(text);
        }

        _ = ClearLaterAsync(clearAfter, tokenSource.Token);
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate) StopTimer();

        // On shutdown a queued operation might never run, so start right away when already on the UI thread.
        if (Dispatcher.UIThread.CheckAccess()) await ClearIfOursAsync();
        else await Dispatcher.UIThread.InvokeAsync(ClearIfOursAsync);
    }

    private async Task ClearLaterAsync(TimeSpan delay, CancellationToken token)
    {
        try
        {
            await Task.Delay(delay, token).ConfigureAwait(false);
            for (var attempt = 1; attempt <= ClearAttempts; attempt++)
            {
                if (await Dispatcher.UIThread.InvokeAsync(ClearIfOursAsync)) return;
                await Task.Delay(ClearRetryDelay, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Replaced by a newer copy or cleared explicitly.
        }
    }

    /// <summary>Returns false when another app holds the clipboard and clearing should be tried again.</summary>
    private async Task<bool> ClearIfOursAsync()
    {
        byte[]? expected;
        lock (_gate) expected = _sensitiveHash;
        if (expected is null) return true;

        var clipboard = _topLevel()?.Clipboard;
        if (clipboard is null) return true;

        try
        {
            var current = await clipboard.TryGetTextAsync();
            if (current is not null && CryptographicOperations.FixedTimeEquals(Hash(current), expected))
            {
                await clipboard.ClearAsync();
            }
        }
        catch (Exception ex) when (ex is ExternalException or TimeoutException)
        {
            return false;
        }

        lock (_gate)
        {
            if (ReferenceEquals(_sensitiveHash, expected)) _sensitiveHash = null;
        }

        return true;
    }

    private void StopTimer()
    {
        _clearTimer?.Cancel();
        _clearTimer?.Dispose();
        _clearTimer = null;
    }

    private static byte[] Hash(string text) => SHA256.HashData(MemoryMarshal.AsBytes(text.AsSpan()));
}
