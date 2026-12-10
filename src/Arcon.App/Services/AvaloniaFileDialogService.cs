using Arcon.App.Localization;
using Avalonia.Controls;
using Avalonia.Platform.Storage;

namespace Arcon.App.Services;

public interface IFileDialogService
{
    /// <summary>Asks the user where to save a text file. Returns false when cancelled.</summary>
    Task<bool> SaveTextFileAsync(string title, string suggestedFileName, string extension, string content, CancellationToken cancellationToken = default);

    /// <summary>Asks the user where to save binary content (for example an encrypted vault copy).</summary>
    Task<bool> SaveBytesFileAsync(string title, string suggestedFileName, string extension, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default);

    /// <summary>Asks the user to pick a text file. Returns null when cancelled; also returns the extension.</summary>
    Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(string title, string[] extensions, CancellationToken cancellationToken = default);
}

public sealed class AvaloniaFileDialogService : IFileDialogService
{
    public Func<TopLevel?>? TopLevelProvider { get; set; }

    public async Task<bool> SaveTextFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        string content,
        CancellationToken cancellationToken = default)
    {
        var file = await PickSaveFileAsync(title, suggestedFileName, extension).ConfigureAwait(true);
        if (file is null) return false;

        await using var stream = await file.OpenWriteAsync().ConfigureAwait(true);
        await using var writer = new StreamWriter(stream);
        await writer.WriteAsync(content.AsMemory(), cancellationToken).ConfigureAwait(true);
        return true;
    }

    public async Task<bool> SaveBytesFileAsync(
        string title,
        string suggestedFileName,
        string extension,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken = default)
    {
        var file = await PickSaveFileAsync(title, suggestedFileName, extension).ConfigureAwait(true);
        if (file is null) return false;

        await using var stream = await file.OpenWriteAsync().ConfigureAwait(true);
        await stream.WriteAsync(content, cancellationToken).ConfigureAwait(true);
        return true;
    }

    public async Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(
        string title,
        string[] extensions,
        CancellationToken cancellationToken = default)
    {
        var topLevel = TopLevelProvider?.Invoke();
        if (topLevel is null) return null;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType(Localizer.Instance[LocalizationKeys.Common_SupportedFiles])
                {
                    Patterns = extensions.Select(e => "*." + e).ToArray(),
                },
            },
        }).ConfigureAwait(true);

        if (files.Count == 0) return null;

        var file = files[0];
        await using var stream = await file.OpenReadAsync().ConfigureAwait(true);
        using var reader = new StreamReader(stream);
        var content = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(true);
        var extension = Path.GetExtension(file.Name).TrimStart('.').ToLowerInvariant();
        return (file.Name, extension, content);
    }

    private async Task<IStorageFile?> PickSaveFileAsync(string title, string suggestedFileName, string extension)
    {
        var topLevel = TopLevelProvider?.Invoke();
        if (topLevel is null) return null;

        return await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title,
            SuggestedFileName = suggestedFileName,
            DefaultExtension = extension,
            FileTypeChoices = new[]
            {
                new FilePickerFileType(extension.ToUpperInvariant()) { Patterns = new[] { "*." + extension } },
            },
        }).ConfigureAwait(true);
    }
}
