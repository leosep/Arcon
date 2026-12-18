using System.Globalization;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Sync;

/// <summary>
/// The MVP single-file sync algorithm of docs/04 §5: read local, compare with the remote ETag, download and authenticate
/// the remote container, merge item-wise on HLC, seal revision+1, write locally atomically, upload with If-Match, and only
/// then persist <see cref="SyncState"/>. Every integrity failure throws a typed exception from <c>Arcon.Core</c> and
/// leaves the local vault exactly as it was.
///
/// The engine borrows <see cref="VaultKeySet"/>: the caller owns it (it belongs to the unlocked session) and must not
/// dispose the session while a sync is running.
/// </summary>
public sealed class SyncEngine : IDisposable
{
    private const int DownloadChunkBytes = 64 * 1024;

    private readonly ISyncProvider _provider;
    private readonly VaultKeySet _keys;
    private readonly ICryptoProvider _crypto;
    private readonly ISyncStateStore _stateStore;
    private readonly SyncOptions _options;
    private readonly ISecureFileStore _fileStore;
    private readonly IAsyncDelay _delay;
    private readonly IClock _clock;
    private readonly HlcClock? _hlcClock;
    private readonly RetryPolicy _retry;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Bytes this attempt wrote locally, so a failure rolls back only our own output (never a user edit).</summary>
    private byte[]? _attemptWrittenBytes;

    public SyncEngine(
        ISyncProvider provider,
        VaultKeySet keys,
        ISyncStateStore stateStore,
        SyncOptions options,
        ISecureFileStore? fileStore = null,
        IAsyncDelay? delay = null,
        IClock? clock = null,
        HlcClock? hlcClock = null)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(stateStore);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.LocalVaultPath);

        _provider = provider;
        _keys = keys;
        _crypto = keys.CryptoProvider;
        _stateStore = stateStore;
        _options = options;
        _fileStore = fileStore ?? new Arcon.Storage.LocalFileStore();
        _delay = delay ?? new TaskAsyncDelay();
        _clock = clock ?? SystemClock.Instance;
        _hlcClock = hlcClock;
        _retry = options.Retry;
        _retry.Validate();
    }

    /// <summary>The remote blob path used for this vault (docs/04 §4).</summary>
    public string RemotePath(string vaultIdHex) =>
        _options.RemotePath ?? string.Create(CultureInfo.InvariantCulture, $"/Arcon/{vaultIdHex}/vault.arc");

    /// <summary>
    /// Runs one full sync. Throws <see cref="RollbackDetectedException"/>, <see cref="VaultCorruptException"/> or
    /// <see cref="AuthenticationFailedException"/> on untrusted remote data, <see cref="SyncAuthenticationException"/>
    /// when the token is dead, and <see cref="SyncConflictException"/> after the retry budget is exhausted.
    /// </summary>
    public async Task<SyncOutcome> SynchronizeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var original = await _fileStore.ReadAsync(_options.LocalVaultPath, cancellationToken).ConfigureAwait(false)
                           ?? throw new VaultCorruptException("There is no local vault file to sync.");

            var localHeader = VaultContainer.ReadHeader(original);
            if (_options.ExpectedVaultId is not null &&
                !string.Equals(_options.ExpectedVaultId, localHeader.VaultIdHex, StringComparison.Ordinal))
            {
                throw new VaultCorruptException("The local vault file is not the vault this sync was started for.");
            }

            var localDocument = VaultContainer.Open(_crypto, original, _keys, localHeader);
            var vaultIdHex = localHeader.VaultIdHex;
            var remotePath = RemotePath(vaultIdHex);

            var state = await _stateStore.LoadAsync(_provider.Id, vaultIdHex, cancellationToken).ConfigureAwait(false);
            if (state is { LastRevision: > 0 } && localDocument.Manifest.Revision < state.LastRevision)
            {
                throw new RollbackDetectedException(
                    "The local vault file is older than the last verified sync. It may have been replaced or replayed; refusing to sync it back to the cloud.");
            }

            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    return await AttemptAsync(localHeader, localDocument, original, remotePath, state, attempt, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    // Roll the local file back to the verified bytes we started with: a failed sync must not leave a
                    // half-pushed revision behind (docs/04 §7). Bytes a concurrent user edit produced are never undone.
                    await TryRestoreAsync(original, _attemptWrittenBytes).ConfigureAwait(false);
                    if (attempt >= _retry.MaxAttempts || !IsRetryable(ex)) throw;
                    await _delay.DelayAsync(_retry.DelayFor(attempt), cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();

    /// <summary>
    /// Explicit, opt-in recovery for a re-keyed vault (<see cref="VaultReKeyedException"/>): uploads this device's
    /// container with <c>If-Match</c>, then resets the rollback marker to it. A UI must only call this after the user
    /// confirmed that its local copy is the one to keep: it overwrites whatever the other device uploaded after the
    /// re-key. Every other sync path stays fail-closed.
    /// </summary>
    public async Task<SyncOutcome> ReplaceRemoteWithLocalAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var local = await _fileStore.ReadAsync(_options.LocalVaultPath, cancellationToken).ConfigureAwait(false)
                        ?? throw new VaultCorruptException("There is no local vault file to upload.");
            var localHeader = VaultContainer.ReadHeader(local);
            if (_options.ExpectedVaultId is not null &&
                !string.Equals(_options.ExpectedVaultId, localHeader.VaultIdHex, StringComparison.Ordinal))
            {
                throw new VaultCorruptException("The local vault file is not the vault this sync was started for.");
            }

            // Authenticate our own file before it becomes the new remote baseline.
            var localDocument = VaultContainer.Open(_crypto, local, _keys, localHeader);
            var remotePath = RemotePath(localHeader.VaultIdHex);
            var remoteInfo = await _provider.GetInfoAsync(remotePath, cancellationToken).ConfigureAwait(false);
            var uploaded = await UploadAsync(remotePath, local, remoteInfo?.ETag, cancellationToken).ConfigureAwait(false);
            await CommitStateAsync(localHeader, localDocument, uploaded.ETag, cancellationToken).ConfigureAwait(false);
            return new SyncOutcome(
                SyncStatus.PushedLocal,
                localDocument.Manifest.Revision,
                localDocument.Manifest.Revision,
                uploaded.ETag,
                1,
                Array.Empty<SyncConflictInfo>());
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool IsRetryable(Exception exception) =>
        exception is SyncConflictException or SyncNetworkException;

    private async Task<SyncOutcome> AttemptAsync(
        VaultHeader localHeader,
        VaultDocument localDocument,
        byte[] original,
        string remotePath,
        SyncState? state,
        int attempt,
        CancellationToken cancellationToken)
    {
        var vaultIdHex = localHeader.VaultIdHex;
        _attemptWrittenBytes = null;
        await EnsureLocalUnchangedAsync(original, cancellationToken).ConfigureAwait(false);

        var remoteInfo = await _provider.GetInfoAsync(remotePath, cancellationToken).ConfigureAwait(false);

        if (remoteInfo is null)
        {
            await EnsureLocalUnchangedAsync(original, cancellationToken).ConfigureAwait(false);
            var uploaded = await UploadAsync(remotePath, original, ifMatchEtag: null, cancellationToken).ConfigureAwait(false);
            await CommitStateAsync(localHeader, localDocument, uploaded.ETag, cancellationToken).ConfigureAwait(false);
            return new SyncOutcome(SyncStatus.PushedLocal, localDocument.Manifest.Revision, localDocument.Manifest.Revision, uploaded.ETag, attempt, Array.Empty<SyncConflictInfo>());
        }

        var localChanged = state is null || !HashesEqual(state.LastManifestHash, localDocument.SealedManifestHash);
        var remoteMaybeChanged = state?.LastETag is null || !string.Equals(state.LastETag, remoteInfo.ETag, StringComparison.Ordinal);

        if (!remoteMaybeChanged && !localChanged)
        {
            // ETag unchanged and nothing local to push: nothing to do (docs/04 §5 step 1).
            return new SyncOutcome(SyncStatus.NoChanges, localDocument.Manifest.Revision, localDocument.Manifest.Revision, remoteInfo.ETag, attempt, Array.Empty<SyncConflictInfo>());
        }

        if (!remoteMaybeChanged)
        {
            await EnsureLocalUnchangedAsync(original, cancellationToken).ConfigureAwait(false);
            var uploaded = await UploadAsync(remotePath, original, remoteInfo.ETag, cancellationToken).ConfigureAwait(false);
            await CommitStateAsync(localHeader, localDocument, uploaded.ETag, cancellationToken).ConfigureAwait(false);
            return new SyncOutcome(SyncStatus.PushedLocal, localDocument.Manifest.Revision, localDocument.Manifest.Revision, uploaded.ETag, attempt, Array.Empty<SyncConflictInfo>());
        }

        var remoteBytes = await DownloadAsync(remotePath, cancellationToken).ConfigureAwait(false);
        var remoteDocument = VerifyRemote(remoteBytes, localHeader, state);

        if (!localChanged)
        {
            // Only the cloud moved. The remote bytes were authenticated above, so adopting them is safe and keeps the
            // local file byte-identical to the remote (no needless re-encryption or upload).
            await EnsureLocalUnchangedAsync(original, cancellationToken).ConfigureAwait(false);
            await _fileStore.WriteAtomicAsync(_options.LocalVaultPath, remoteBytes, cancellationToken).ConfigureAwait(false);
            _attemptWrittenBytes = remoteBytes;
            await CommitStateAsync(localHeader, remoteDocument, remoteInfo.ETag, cancellationToken).ConfigureAwait(false);
            return new SyncOutcome(SyncStatus.PulledRemote, remoteDocument.Manifest.Revision, remoteDocument.Manifest.Revision, remoteInfo.ETag, attempt, Array.Empty<SyncConflictInfo>());
        }

        var merge = MergeEngine.Merge(localDocument, remoteDocument, _hlcClock);

        // The next manifest must chain onto the newest file we are replacing (docs/03 §5). MergeEngine keeps the
        // highest revision but not its sealed hash, so bind the prev-hash here.
        merge.Document.SealedManifestHash = remoteDocument.Manifest.Revision >= localDocument.Manifest.Revision
            ? remoteDocument.SealedManifestHash
            : localDocument.SealedManifestHash;

        var mergedBytes = SealAndVerify(localHeader, merge.Document);
        await EnsureLocalUnchangedAsync(original, cancellationToken).ConfigureAwait(false);
        await _fileStore.WriteAtomicAsync(_options.LocalVaultPath, mergedBytes, cancellationToken).ConfigureAwait(false);
        _attemptWrittenBytes = mergedBytes;

        var upload = await UploadAsync(remotePath, mergedBytes, remoteInfo.ETag, cancellationToken).ConfigureAwait(false);
        await CommitStateAsync(localHeader, merge.Document, upload.ETag, cancellationToken).ConfigureAwait(false);

        return new SyncOutcome(
            SyncStatus.Merged,
            merge.Document.Manifest.Revision,
            merge.Document.Manifest.Revision,
            upload.ETag,
            attempt,
            merge.Conflicts
                .Select(c => new SyncConflictInfo(c.ItemId, c.Title))
                .ToList());
    }

    /// <summary>Everything pulled from the cloud is untrusted until authenticated here (docs/04 §1, §5 step 2).</summary>
    private VaultDocument VerifyRemote(byte[] remoteBytes, VaultHeader localHeader, SyncState? state)
    {
        // Rejects bad magic, unknown versions and Argon2id parameters below the docs/03 floor.
        var remoteHeader = VaultContainer.ReadHeader(remoteBytes);
        if (!_crypto.FixedTimeEquals(remoteHeader.VaultId, localHeader.VaultId))
        {
            throw new VaultCorruptException("The remote file belongs to a different vault (vault id mismatch). Refusing to merge it.");
        }

        if (!_crypto.FixedTimeEquals(remoteHeader.HeaderHash, localHeader.HeaderHash))
        {
            throw new VaultReKeyedException(
                "The remote vault was re-keyed (master password, Secret Key or Vault Key changed) or its header was tampered with. "
                + "This device refuses to merge it; the remote can only be replaced explicitly with local data.");
        }

        var document = VaultContainer.Open(_crypto, remoteBytes, _keys, remoteHeader);

        if (state is not { LastRevision: > 0 }) return document;

        if (document.Manifest.Revision < state.LastRevision)
        {
            throw new RollbackDetectedException(
                "The remote vault is older than the last version verified on this device. It may have been replaced or replayed; refusing to merge it.");
        }

        if (document.Manifest.Revision == state.LastRevision &&
            !HashesEqual(state.LastManifestHash, document.SealedManifestHash))
        {
            throw new VaultCorruptException(
                "Two different remote vaults claim the same revision. This device will not guess which one is correct.");
        }

        if (document.Manifest.Revision == state.LastRevision + 1 &&
            state.LastManifestHash is not null &&
            !HashesEqual(document.Manifest.PreviousManifestHash, state.LastManifestHash))
        {
            throw new VaultCorruptException("The remote manifest does not chain onto the last verified revision (broken hash chain).");
        }

        return document;
    }

    private async Task<byte[]> DownloadAsync(string remotePath, CancellationToken cancellationToken)
    {
        using var remote = await _provider.DownloadAsync(remotePath, cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[DownloadChunkBytes];
        while (true)
        {
            int read;
            try
            {
                read = await remote.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException)
            {
                // The connection dropped halfway: transient, so it goes through the retry policy.
                throw new SyncNetworkException("The download of the remote vault was interrupted.", ex);
            }

            if (read == 0) break;
            if (buffer.Length + read > VaultContainer.MaxContainerBytes)
            {
                throw new VaultCorruptException("The remote vault is implausibly large; refusing to read it.");
            }

            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        if (buffer.Length == 0) throw new VaultCorruptException("The remote vault file is empty.");
        return buffer.ToArray();
    }

    private async Task<UploadResult> UploadAsync(string remotePath, byte[] data, string? ifMatchEtag, CancellationToken cancellationToken)
    {
        using var stream = new MemoryStream(data, writable: false);
        var result = await _provider.UploadAsync(remotePath, stream, ifMatchEtag, cancellationToken).ConfigureAwait(false);
        if (result.PreconditionFailed)
        {
            throw new SyncConflictException("The remote vault changed while syncing; the newer version will be merged and retried.");
        }

        if (!result.Succeeded)
        {
            throw new SyncNetworkException("The provider did not accept the upload.");
        }

        return result;
    }

    private byte[] SealAndVerify(VaultHeader header, VaultDocument document)
    {
        var writtenAt = _hlcClock is not null
            ? _hlcClock.Next()
            : new HlcStamp(_clock.UtcNow.ToUnixTimeMilliseconds(), 0, document.Manifest.DeviceId);

        var bytes = VaultContainer.Write(_crypto, header, _keys, document, writtenAt);

        // Re-read and authenticate our own output before it replaces a good local file (docs/03 §4).
        var verified = VaultContainer.Open(_crypto, bytes, _keys, header);
        if (!HashesEqual(verified.SealedManifestHash, document.SealedManifestHash))
        {
            throw new VaultCorruptException("The freshly merged vault did not verify; the local file was left untouched.");
        }

        return bytes;
    }

    private async Task CommitStateAsync(VaultHeader header, VaultDocument document, string? etag, CancellationToken cancellationToken)
    {
        var state = new SyncState
        {
            VaultId = header.VaultIdHex,
            LastRevision = document.Manifest.Revision,
            LastManifestHash = document.SealedManifestHash,
            LastETag = etag,
            DeviceId = _hlcClock?.DeviceId ?? document.Manifest.DeviceId,
            LastSyncedAt = _clock.UtcNow,
        };

        await _stateStore.SaveAsync(_provider.Id, header.VaultIdHex, state, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Refuses to continue if the local file is no longer the snapshot this attempt opened. Runs right before every write
    /// and before uploading a snapshot, so a save that lands mid-sync can never be thrown away without an error.
    /// </summary>
    private async Task EnsureLocalUnchangedAsync(byte[] original, CancellationToken cancellationToken)
    {
        var current = await _fileStore.ReadAsync(_options.LocalVaultPath, cancellationToken).ConfigureAwait(false);
        if (current is null || !current.AsSpan().SequenceEqual(original))
        {
            throw new LocalVaultChangedException(
                "The vault was edited while syncing. Nothing was overwritten; run the sync again to include that edit.");
        }
    }

    private async Task TryRestoreAsync(byte[] original, byte[]? writtenDuringAttempt)
    {
        // Deliberately not cancellable: cancelling the sync is one of the failures that has to be undone.
        var cancellationToken = CancellationToken.None;
        try
        {
            var current = await _fileStore.ReadAsync(_options.LocalVaultPath, cancellationToken).ConfigureAwait(false);
            if (current is not null && current.AsSpan().SequenceEqual(original)) return;

            // If this attempt never wrote, there is nothing of ours to undo. If the file changed after our write, it is
            // a user edit: keep it. Only our own verified output is rolled back.
            if (writtenDuringAttempt is null) return;
            if (current is not null && !current.AsSpan().SequenceEqual(writtenDuringAttempt)) return;

            await _fileStore.WriteAtomicAsync(_options.LocalVaultPath, original, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Best effort, and it must never replace the original sync error: the bytes we may have written are a verified
            // vault too, so the user still sees valid data.
        }
    }

    /// <summary>Constant-time comparison of two lowercase hex SHA-256 hashes; malformed values never match.</summary>
    private bool HashesEqual(string? left, string? right)
    {
        if (left is null || right is null) return left is null && right is null;
        if (!IsHex64(left) || !IsHex64(right)) return false;

        Span<byte> leftBytes = stackalloc byte[32];
        Span<byte> rightBytes = stackalloc byte[32];
        Convert.FromHexString(left, leftBytes, out _, out var leftWritten);
        Convert.FromHexString(right, rightBytes, out _, out var rightWritten);
        return leftWritten == 32 && rightWritten == 32 && _crypto.FixedTimeEquals(leftBytes, rightBytes);
    }

    private static bool IsHex64(string value) =>
        value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
