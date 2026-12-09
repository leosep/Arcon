using Arcon.App.Services;
using Arcon.Core.Abstractions;

namespace Arcon.Screenshots;

/// <summary>Clipboard stand-in: the capture run never copies anything, and a real clipboard is not available headless.</summary>
internal sealed class NoopClipboard : IClipboardService
{
    public Task CopyAsync(string text, CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default) =>
        Task.CompletedTask;

    public Task ClearAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}

/// <summary>File dialogs stand-in: a capture run must never block on a native dialog.</summary>
internal sealed class NoopDialogs : IFileDialogService
{
    public Task<bool> SaveTextFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        string content,
        CancellationToken cancellationToken = default) => Task.FromResult(false);

    public Task<bool> SaveBytesFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken = default) => Task.FromResult(false);

    public Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(
        string title,
        string[] extensions,
        CancellationToken cancellationToken = default) => Task.FromResult<(string, string, string)?>(null);
}
