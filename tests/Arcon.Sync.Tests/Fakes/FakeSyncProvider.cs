using Arcon.Sync;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>
/// In-memory provider used to exercise the engine contract without any network: ETags with If-Match semantics,
/// injectable 412 conflicts, network drops, revoked tokens, truncated/tampered/replayed bodies and a "competing
/// device" callback that writes concurrently between GetInfo and Upload.
/// </summary>
internal sealed class FakeSyncProvider : ISyncProvider
{
    private sealed class Entry
    {
        public byte[] Content = Array.Empty<byte>();
        public string ETag = string.Empty;
        public DateTimeOffset Modified;
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _files = new(StringComparer.Ordinal);
    private int _etagCounter;

    public string Id { get; init; } = "fake";

    public bool Revoked { get; private set; }

    /// <summary>Revokes the token right after serving a download, i.e. in the middle of a sync.</summary>
    public bool RevokeAfterNextDownload { get; set; }

    /// <summary>Number of upcoming uploads that fail with a precondition conflict.</summary>
    public int ConflictInjections { get; set; }

    /// <summary>Number of upcoming provider operations that fail with a transient network error.</summary>
    public int NetworkFailures { get; set; }

    public bool TruncateDownloads { get; set; }

    /// <summary>Swaps the two halves of the container body, as a malicious store could reorder records.</summary>
    public bool ReorderDownloads { get; set; }

    /// <summary>Byte offset flipped in every downloaded body; -1 disables.</summary>
    public int TamperDownloadOffset { get; set; } = -1;

    /// <summary>When set, every download serves these bytes instead (replay attack).</summary>
    public byte[]? ReplayDownload { get; set; }

    /// <summary>Invoked when a conflict is injected, so a test can simulate a competing writer.</summary>
    public Action<FakeSyncProvider>? OnConflict { get; set; }

    /// <summary>Invoked after a download is served, so a test can simulate a local save racing the sync.</summary>
    public Action<FakeSyncProvider>? OnDownload { get; set; }

    /// <summary>Invoked when an upload arrives, before its body is read.</summary>
    public Action<FakeSyncProvider>? OnUpload { get; set; }

    /// <summary>Number of upcoming downloads whose body fails after the first bytes, like a dropped connection.</summary>
    public int BrokenDownloads { get; set; }

    public int GetInfoCalls { get; private set; }

    public int DownloadCalls { get; private set; }

    public int UploadCalls { get; private set; }

    public int ListCalls { get; private set; }

    public int DeleteCalls { get; private set; }

    public int AuthenticationCalls { get; private set; }

    /// <summary>Simulates another device (or the test) writing a blob; the ETag always changes.</summary>
    public void Put(string path, byte[] content)
    {
        lock (_gate)
        {
            _files[path] = new Entry { Content = content.ToArray(), ETag = NextETagLocked(), Modified = DateTimeOffset.UtcNow };
        }
    }

    public byte[]? ContentOf(string path)
    {
        lock (_gate)
        {
            return _files.TryGetValue(path, out var entry) ? entry.Content.ToArray() : null;
        }
    }

    public string? ETagOf(string path)
    {
        lock (_gate)
        {
            return _files.TryGetValue(path, out var entry) ? entry.ETag : null;
        }
    }

    public void Revoke() => Revoked = true;

    public Task<AuthState> AuthenticateAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationCalls++;
        ThrowIfRevoked();
        return Task.FromResult(AuthState.Authenticated);
    }

    public Task SignOutAsync(CancellationToken cancellationToken = default)
    {
        Revoked = true;
        return Task.CompletedTask;
    }

    public Task<RemoteFileInfo?> GetInfoAsync(string path, CancellationToken cancellationToken = default)
    {
        GetInfoCalls++;
        ThrowIfRevoked();
        ThrowIfNetworkFailure();
        lock (_gate)
        {
            var info = _files.TryGetValue(path, out var entry)
                ? new RemoteFileInfo(path, entry.ETag, entry.Content.Length, entry.Modified)
                : null;
            return Task.FromResult(info);
        }
    }

    public Task<Stream> DownloadAsync(string path, CancellationToken cancellationToken = default)
    {
        DownloadCalls++;
        ThrowIfRevoked();
        ThrowIfNetworkFailure();

        byte[] bytes;
        lock (_gate)
        {
            if (!_files.TryGetValue(path, out var entry))
            {
                throw new SyncNetworkException("The remote file disappeared while syncing.");
            }

            bytes = entry.Content.ToArray();
        }

        if (ReplayDownload is not null) bytes = ReplayDownload.ToArray();
        if (TruncateDownloads) bytes = bytes.AsSpan(0, Math.Min(bytes.Length, 256)).ToArray();
        if (ReorderDownloads)
        {
            var headerLength = Math.Min(Arcon.Core.Vault.VaultHeader.HeaderLength, bytes.Length);
            var body = bytes.AsSpan(headerLength);
            var half = body.Length / 2;
            var reordered = new byte[bytes.Length];
            bytes.AsSpan(0, headerLength).CopyTo(reordered);
            body[half..].CopyTo(reordered.AsSpan(headerLength));
            body[..half].CopyTo(reordered.AsSpan(headerLength + body.Length - half));
            bytes = reordered;
        }

        if (TamperDownloadOffset >= 0)
        {
            if (TamperDownloadOffset >= bytes.Length)
            {
                throw new InvalidOperationException("The test asked to tamper beyond the end of the remote file.");
            }

            bytes[TamperDownloadOffset] ^= 0x01;
        }

        if (RevokeAfterNextDownload)
        {
            Revoked = true;
            RevokeAfterNextDownload = false;
        }

        if (BrokenDownloads > 0)
        {
            BrokenDownloads--;
            return Task.FromResult<Stream>(new BrokenStream(bytes));
        }

        OnDownload?.Invoke(this);
        return Task.FromResult<Stream>(new MemoryStream(bytes, writable: false));
    }

    public async Task<UploadResult> UploadAsync(
        string path,
        Stream data,
        string? ifMatchEtag,
        CancellationToken cancellationToken = default)
    {
        UploadCalls++;
        ThrowIfRevoked();
        ThrowIfNetworkFailure();

        OnUpload?.Invoke(this);
        cancellationToken.ThrowIfCancellationRequested();
        using var buffer = new MemoryStream();
        await data.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        var bytes = buffer.ToArray();

        bool injectConflict;
        lock (_gate)
        {
            injectConflict = ConflictInjections > 0;
            if (injectConflict) ConflictInjections--;
        }

        if (injectConflict)
        {
            OnConflict?.Invoke(this);
            lock (_gate)
            {
                // Even without a competing write, the ETag moves so the retry must re-download.
                if (_files.TryGetValue(path, out var current)) current.ETag = NextETagLocked();
            }

            return UploadResult.Conflict();
        }

        lock (_gate)
        {
            if (_files.TryGetValue(path, out var existing))
            {
                if (!string.Equals(existing.ETag, ifMatchEtag, StringComparison.Ordinal))
                {
                    return UploadResult.Conflict();
                }

                existing.Content = bytes;
                existing.ETag = NextETagLocked();
                existing.Modified = DateTimeOffset.UtcNow;
                return UploadResult.Ok(existing.ETag);
            }

            if (ifMatchEtag is not null) return UploadResult.Conflict();

            var entry = new Entry { Content = bytes, ETag = NextETagLocked(), Modified = DateTimeOffset.UtcNow };
            _files[path] = entry;
            return UploadResult.Ok(entry.ETag);
        }
    }

    public Task DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        DeleteCalls++;
        ThrowIfRevoked();
        ThrowIfNetworkFailure();
        lock (_gate)
        {
            _files.Remove(path);
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<RemoteFileInfo>> ListAsync(string prefix, CancellationToken cancellationToken = default)
    {
        ListCalls++;
        ThrowIfRevoked();
        ThrowIfNetworkFailure();
        lock (_gate)
        {
            IReadOnlyList<RemoteFileInfo> files = _files
                .Where(pair => pair.Key.StartsWith(prefix, StringComparison.Ordinal))
                .Select(pair => new RemoteFileInfo(pair.Key, pair.Value.ETag, pair.Value.Content.Length, pair.Value.Modified))
                .ToList();
            return Task.FromResult(files);
        }
    }

    private sealed class BrokenStream(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position > 0
                ? throw new IOException("Simulated dropped connection.")
                : base.ReadAsync(buffer[..Math.Min(buffer.Length, 64)], cancellationToken);
    }

    private void ThrowIfRevoked()
    {
        if (Revoked) throw new SyncAuthenticationException("The provider token was revoked by the user.");
    }

    private void ThrowIfNetworkFailure()
    {
        lock (_gate)
        {
            if (NetworkFailures > 0)
            {
                NetworkFailures--;
                throw new SyncNetworkException("Simulated network failure.");
            }
        }
    }

    private string NextETagLocked() => "etag-" + (++_etagCounter).ToString(System.Globalization.CultureInfo.InvariantCulture);
}
