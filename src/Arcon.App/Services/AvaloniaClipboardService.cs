using Arcon.Core.Abstractions;
using Avalonia.Controls;
using Avalonia.Threading;

namespace Arcon.App.Services;

/// <summary>Avalonia clipboard with automatic clearing for sensitive values.</summary>
public sealed class AvaloniaClipboardService : IClipboardService
{
    private readonly Func<TopLevel?> _topLevel;
    private CancellationTokenSource? _clearTimer;
    private readonly object _gate = new();

    public AvaloniaClipboardService(Func<TopLevel?> topLevel) => _topLevel = topLevel;

    public async Task CopyAsync(string text, CancellationToken cancellationToken = default)
    {
        var topLevel = _topLevel();
        var clipboard = topLevel?.Clipboard;
        if (clipboard is null) return;
        await clipboard.SetTextAsync(text).ConfigureAwait(false);
    }

    public async Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default)
    {
        await CopyAsync(text, cancellationToken).ConfigureAwait(false);

        CancellationTokenSource tokenSource;
        lock (_gate)
        {
            _clearTimer?.Cancel();
            _clearTimer?.Dispose();
            tokenSource = new CancellationTokenSource();
            _clearTimer = tokenSource;
        }

        _ = ClearLaterAsync(clearAfter, tokenSource.Token);
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            _clearTimer?.Cancel();
            _clearTimer?.Dispose();
            _clearTimer = null;
        }

        await Dispatcher.UIThread.InvokeAsync(async () =>
        {
            var clipboard = _topLevel()?.Clipboard;
            if (clipboard is not null) await clipboard.ClearAsync();
        });
    }

    private async Task ClearLaterAsync(TimeSpan delay, CancellationToken token)
    {
        try
        {
            await Task.Delay(delay, token).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(async () =>
            {
                var clipboard = _topLevel()?.Clipboard;
                if (clipboard is not null) await clipboard.ClearAsync();
            });
        }
        catch (OperationCanceledException)
        {
            // Replaced by a newer copy or cleared explicitly.
        }
    }
}
