using Arcon.Core.Abstractions;

namespace Arcon.Storage;

/// <summary>Real file system implementation of <see cref="ISecureFileStore"/> with atomic, flushed writes.</summary>
public sealed class LocalFileStore : ISecureFileStore
{
    public Task<bool> ExistsAsync(string path, CancellationToken cancellationToken = default) =>
        Task.FromResult(File.Exists(path));

    public async Task<byte[]?> ReadAsync(string path, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(path)) return null;
        return await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
    }

    public async Task WriteAtomicAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        var temporaryPath = fullPath + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                             temporaryPath,
                             FileMode.Create,
                             FileAccess.Write,
                             FileShare.None,
                             bufferSize: 16 * 1024,
                             FileOptions.WriteThrough | FileOptions.Asynchronous))
            {
                await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, fullPath, overwrite: true);
        }
        catch
        {
            TryDelete(temporaryPath);
            throw;
        }
    }

    public Task MoveAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default)
    {
        File.Move(sourcePath, destinationPath, overwrite);
        return Task.CompletedTask;
    }

    public Task CopyAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default)
    {
        File.Copy(sourcePath, destinationPath, overwrite);
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        TryDelete(path);
        return Task.CompletedTask;
    }

    public async Task SecureDeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        try
        {
            if (File.Exists(path))
            {
                var length = new FileInfo(path).Length;
                if (length > 0)
                {
                    await using var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                    var zeros = new byte[Math.Min(length, 64 * 1024)];
                    var remaining = length;
                    while (remaining > 0)
                    {
                        var chunk = (int)Math.Min(zeros.Length, remaining);
                        await stream.WriteAsync(zeros.AsMemory(0, chunk), cancellationToken).ConfigureAwait(false);
                        remaining -= chunk;
                    }

                    stream.Flush(flushToDisk: true);
                }
            }
        }
        catch (IOException)
        {
            // Best effort: deletion below still happens.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort.
        }
        finally
        {
            TryDelete(path);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException)
        {
            // Ignored: callers only use this for cleanup paths.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignored.
        }
    }
}
