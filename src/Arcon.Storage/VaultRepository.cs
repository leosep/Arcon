using System.Security.Cryptography;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Session;
using Arcon.Core.Vault;

namespace Arcon.Storage;

public sealed record VaultProbe(bool Exists, VaultHeader? Header)
{
    public bool RequiresSecretKey => Header?.SecretKeyEnabled == true;
}

/// <summary>
/// The local vault file repository: atomic writes, rolling encrypted backups, revision metadata and rollback
/// detection (docs/03 §4, §5). It never sees plaintext on disk: the container is already ciphertext.
/// </summary>
public sealed class VaultRepository : IDisposable
{
    public const string VaultFileName = "vault.arc";
    public const string MetadataFileName = "vault.meta";
    public const int DefaultBackupCount = 5;

    private readonly ICryptoProvider _crypto;
    private readonly ISecureFileStore _store;
    private readonly ILocalSecretProtector _protector;
    private readonly IClock _clock;
    private readonly int _backupCount;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public VaultRepository(
        string directory,
        ICryptoProvider crypto,
        ISecureFileStore? store = null,
        ILocalSecretProtector? protector = null,
        IClock? clock = null,
        int backupCount = DefaultBackupCount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentOutOfRangeException.ThrowIfNegative(backupCount);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(backupCount, 20);

        Directory = Path.GetFullPath(directory);
        _crypto = crypto;
        _store = store ?? new LocalFileStore();
        _protector = protector ?? new NullLocalSecretProtector();
        _clock = clock ?? SystemClock.Instance;
        _backupCount = backupCount;
    }

    public string Directory { get; }

    public string VaultPath => Path.Combine(Directory, VaultFileName);

    public string MetadataPath => Path.Combine(Directory, MetadataFileName);

    public int BackupCount => _backupCount;

    public string BackupPath(int index)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(index, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(index, _backupCount);
        return Path.Combine(Directory, $"{VaultFileName}.bak-{index}");
    }

    public IReadOnlyList<string> ListBackups() =>
        Enumerable.Range(1, _backupCount)
            .Select(BackupPath)
            .Where(File.Exists)
            .ToArray();

    public async Task<bool> VaultExistsAsync(CancellationToken cancellationToken = default) =>
        await _store.ExistsAsync(VaultPath, cancellationToken).ConfigureAwait(false);

    public async Task<VaultProbe> ProbeAsync(CancellationToken cancellationToken = default)
    {
        var data = await _store.ReadAsync(VaultPath, cancellationToken).ConfigureAwait(false);
        if (data is null) return new VaultProbe(false, null);
        return new VaultProbe(true, VaultContainer.ReadHeader(data));
    }

    /// <summary>Creates a new vault. Returns the Secret Key when one was generated (show it once, then dispose it).</summary>
    public async Task<SecretKey?> CreateAsync(
        ReadOnlyMemory<char> masterPassword,
        Argon2Parameters parameters,
        bool useSecretKey,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (await _store.ExistsAsync(VaultPath, cancellationToken).ConfigureAwait(false))
            {
                throw new InvalidOperationException("A vault already exists in this folder.");
            }

            var deviceId = await ResolveDeviceIdAsync(cancellationToken).ConfigureAwait(false);
            var stamp = new HlcStamp(_clock.UtcNow.ToUnixTimeMilliseconds(), 0, deviceId);

            using var created = VaultFactory.Create(_crypto, masterPassword.Span, parameters, useSecretKey);
            var document = new VaultDocument
            {
                Manifest = new ManifestPayload { Version = 1, DeviceId = deviceId, WrittenAt = stamp },
            };

            var secretKey = created.TakeSecretKey();
            var vaultWritten = false;
            try
            {
                var bytes = WriteAndVerify(created.Header, created.Keys, document, stamp);
                await _store.WriteAtomicAsync(VaultPath, bytes, cancellationToken).ConfigureAwait(false);
                vaultWritten = true;
                await WriteMetadataAsync(created.Header, document, deviceId, cancellationToken).ConfigureAwait(false);
                return secretKey;
            }
            catch
            {
                // The Secret Key was never shown, so a vault left behind could not be opened by anyone and would block
                // creating a new one. It is empty and this call made it.
                if (vaultWritten) await _store.DeleteAsync(VaultPath, CancellationToken.None).ConfigureAwait(false);
                secretKey?.Dispose();
                throw;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Unlocks the vault. Fails closed on wrong credentials, tampering or a rolled-back file.</summary>
    public async Task<UnlockedVault> UnlockAsync(
        ReadOnlyMemory<char> masterPassword,
        ReadOnlyMemory<byte> secretKey,
        CancellationToken cancellationToken = default)
    {
        // Same gate as Save: reading between its two writes would see a new marker next to an old file.
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await UnlockCoreAsync(masterPassword, secretKey, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<UnlockedVault> UnlockCoreAsync(
        ReadOnlyMemory<char> masterPassword,
        ReadOnlyMemory<byte> secretKey,
        CancellationToken cancellationToken)
    {
        var data = await _store.ReadAsync(VaultPath, cancellationToken).ConfigureAwait(false)
                   ?? throw new VaultCorruptException("There is no vault file in this folder.");
        var header = VaultContainer.ReadHeader(data);
        var metadata = await ReadMetadataAsync(cancellationToken).ConfigureAwait(false);
        EnsureSameVault(metadata, header);

        VaultKeySet? keys = null;
        try
        {
            keys = VaultFactory.Unlock(_crypto, header, masterPassword.Span, secretKey.Span);
            var unlocked = await CompleteUnlockAsync(header, data, keys, metadata, cancellationToken).ConfigureAwait(false);
            keys = null;
            return unlocked;
        }
        finally
        {
            keys?.Dispose();
        }
    }

    /// <summary>
    /// Unlocks with an already-unwrapped Vault Key (quick unlock, docs/03 §6). The container's AEAD records still have to
    /// authenticate, so a wrong or tampered key fails closed like any other bad credential.
    /// </summary>
    public async Task<UnlockedVault> UnlockWithVaultKeyAsync(
        ReadOnlyMemory<byte> vaultKey,
        CancellationToken cancellationToken = default)
    {
        if (vaultKey.Length != VaultCrypto.VaultKeyLength)
        {
            throw new ArgumentException("Vault Key must be 32 bytes.", nameof(vaultKey));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await UnlockWithVaultKeyCoreAsync(vaultKey, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<UnlockedVault> UnlockWithVaultKeyCoreAsync(
        ReadOnlyMemory<byte> vaultKey,
        CancellationToken cancellationToken)
    {
        var data = await _store.ReadAsync(VaultPath, cancellationToken).ConfigureAwait(false)
                   ?? throw new VaultCorruptException("There is no vault file in this folder.");
        var header = VaultContainer.ReadHeader(data);
        var metadata = await ReadMetadataAsync(cancellationToken).ConfigureAwait(false);
        EnsureSameVault(metadata, header);

        VaultKeySet? keys = null;
        try
        {
            keys = VaultKeySet.Derive(_crypto, vaultKey.Span);
            var unlocked = await CompleteUnlockAsync(header, data, keys, metadata, cancellationToken).ConfigureAwait(false);
            keys = null;
            return unlocked;
        }
        finally
        {
            keys?.Dispose();
        }
    }

    /// <summary>
    /// Proves a master password (and Secret Key) against an already-known header: Argon2id, KEK derivation and the
    /// Vault-Key unwrap tag. No item is decrypted. Throws <see cref="AuthenticationFailedException"/> when it is wrong.
    /// </summary>
    public void VerifyCredentials(
        VaultHeader header,
        ReadOnlyMemory<char> masterPassword,
        ReadOnlyMemory<byte> secretKey)
    {
        ArgumentNullException.ThrowIfNull(header);
        using var keys = VaultFactory.Unlock(_crypto, header, masterPassword.Span, secretKey.Span);
    }

    /// <summary>Shared tail of every unlock: authenticate the records, enforce the revision chain, refresh metadata.</summary>
    private async Task<UnlockedVault> CompleteUnlockAsync(
        VaultHeader header,
        byte[] data,
        VaultKeySet keys,
        VaultMetadata? metadata,
        CancellationToken cancellationToken)
    {
        var document = VaultContainer.Open(_crypto, data, keys, header);
        EnforceRevision(metadata, document);

        var deviceId = VaultIds.IsValidDeviceId(metadata?.DeviceId) ? metadata!.DeviceId : VaultIds.NewDeviceId(_crypto);
        var clock = new HlcClock(_clock, deviceId);
        clock.Observe(document.LatestStamp());
        await WriteMetadataAsync(header, document, deviceId, cancellationToken).ConfigureAwait(false);

        return new UnlockedVault(header, keys, document, clock);
    }

    private static void EnsureSameVault(VaultMetadata? metadata, VaultHeader header)
    {
        if (metadata?.VaultId is not null &&
            !string.Equals(metadata.VaultId, header.VaultIdHex, StringComparison.Ordinal))
        {
            throw new VaultCorruptException(
                "This vault file is not the one this device last opened (its vault id changed). Refusing to continue.");
        }
    }

    /// <summary>Seals, verifies, backs up and atomically replaces the vault file.</summary>
    public async Task SaveAsync(UnlockedVault vault, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var stamp = vault.Clock.Next();
            var bytes = WriteAndVerify(vault.Header, vault.Keys, vault.Document, stamp);
            await RotateBackupsAsync(cancellationToken).ConfigureAwait(false);
            await _store.WriteAtomicAsync(VaultPath, bytes, cancellationToken).ConfigureAwait(false);

            // The vault file is already replaced: a cancellation must not leave the marker behind it.
            await WriteMetadataAsync(vault.Header, vault.Document, vault.DeviceId, CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Re-wraps the Vault Key under a new master password. Returns the new Secret Key only for
    /// <see cref="SecretKeyChange.Rotate"/>; the caller must show it, because the old one no longer opens the vault.
    /// On failure the file and the open session both keep the old credentials.
    /// </summary>
    public async Task<SecretKey?> ChangeMasterPasswordAsync(
        UnlockedVault vault,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<byte> currentSecretKey,
        ReadOnlyMemory<char> newPassword,
        Argon2Parameters newParameters,
        SecretKeyChange secretKeyChange,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var newKeys = VaultFactory.ChangeMasterPassword(
                _crypto,
                vault.Header,
                currentPassword.Span,
                currentSecretKey.Span,
                newPassword.Span,
                newParameters,
                secretKeyChange,
                out var newHeader,
                out var newSecretKey);

            try
            {
                var stamp = vault.Clock.Next();
                var bytes = WriteAndVerify(newHeader, vault.Keys, vault.Document, stamp);
                await RotateBackupsAsync(cancellationToken).ConfigureAwait(false);
                await _store.WriteAtomicAsync(VaultPath, bytes, cancellationToken).ConfigureAwait(false);

                // From here on only the new credentials open the file, so nothing below may report a failure.
                vault.AcceptHeader(newHeader);
                try
                {
                    await WriteMetadataAsync(newHeader, vault.Document, vault.DeviceId, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // The rollback marker lags one revision until the next save or unlock rewrites it.
                }

                return newSecretKey;
            }
            catch
            {
                newSecretKey?.Dispose();
                throw;
            }
            finally
            {
                newKeys.Dispose();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Verifies a backup file can be decrypted with the current credentials, without touching the live vault.</summary>
    public async Task<VaultDocument> ReadBackupAsync(
        int index,
        ReadOnlyMemory<char> masterPassword,
        ReadOnlyMemory<byte> secretKey,
        CancellationToken cancellationToken = default)
    {
        var path = BackupPath(index);
        var data = await _store.ReadAsync(path, cancellationToken).ConfigureAwait(false)
                   ?? throw new VaultCorruptException($"Backup {index} does not exist.");
        var header = VaultContainer.ReadHeader(data);
        using var keys = VaultFactory.Unlock(_crypto, header, masterPassword.Span, secretKey.Span);
        return VaultContainer.Open(_crypto, data, keys, header);
    }

    public async Task<VaultMetadata?> ReadMetadataAsync(CancellationToken cancellationToken = default)
    {
        var bytes = await _store.ReadAsync(MetadataPath, cancellationToken).ConfigureAwait(false);
        return bytes is null ? null : MetadataCodec.Decode(bytes, _protector);
    }

    private byte[] WriteAndVerify(VaultHeader header, VaultKeySet keys, VaultDocument document, HlcStamp stamp)
    {
        var bytes = VaultContainer.Write(_crypto, header, keys, document, stamp);

        // Re-read and authenticate our own output before it is allowed to replace a good file.
        var verified = VaultContainer.Open(_crypto, bytes, keys, header);
        if (!string.Equals(verified.SealedManifestHash, document.SealedManifestHash, StringComparison.Ordinal))
        {
            throw new VaultCorruptException("The freshly written vault did not verify; the previous file was left untouched.");
        }

        return bytes;
    }

    private async Task RotateBackupsAsync(CancellationToken cancellationToken)
    {
        if (_backupCount == 0) return;
        if (!await _store.ExistsAsync(VaultPath, cancellationToken).ConfigureAwait(false)) return;

        // A retry after a failed write finds its own backup already in place. Rotating again would push out one good older
        // backup per attempt until only copies of the same file were left.
        var current = await _store.ReadAsync(VaultPath, cancellationToken).ConfigureAwait(false);
        var newest = await _store.ReadAsync(BackupPath(1), cancellationToken).ConfigureAwait(false);
        if (current is null || (newest is not null && newest.AsSpan().SequenceEqual(current))) return;

        // Copy first: if the disk is full this fails before any existing backup moved.
        var pending = BackupPath(1) + ".tmp";
        try
        {
            await _store.CopyAsync(VaultPath, pending, overwrite: true, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await _store.DeleteAsync(pending, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        for (var index = _backupCount; index >= 2; index--)
        {
            var older = BackupPath(index - 1);
            if (await _store.ExistsAsync(older, cancellationToken).ConfigureAwait(false))
            {
                await _store.MoveAsync(older, BackupPath(index), overwrite: true, cancellationToken).ConfigureAwait(false);
            }
        }

        await _store.MoveAsync(pending, BackupPath(1), overwrite: true, cancellationToken).ConfigureAwait(false);
    }

    private static void EnforceRevision(VaultMetadata? metadata, VaultDocument document)
    {
        if (metadata is null || metadata.LastRevision == 0) return;

        if (document.Manifest.Revision < metadata.LastRevision)
        {
            throw new RollbackDetectedException(
                "This vault file is older than the last version seen on this device. It may have been replaced or replayed. Refusing to open it.");
        }

        if (document.Manifest.Revision == metadata.LastRevision &&
            metadata.LastManifestHash is { Length: 64 } expected &&
            !string.Equals(expected, document.SealedManifestHash, StringComparison.Ordinal))
        {
            throw new VaultCorruptException(
                "Two different vault files claim the same revision. This device will not guess which one is correct.");
        }
    }

    private async Task<string> ResolveDeviceIdAsync(CancellationToken cancellationToken)
    {
        var metadata = await ReadMetadataAsync(cancellationToken).ConfigureAwait(false);
        return VaultIds.IsValidDeviceId(metadata?.DeviceId) ? metadata!.DeviceId : VaultIds.NewDeviceId(_crypto);
    }

    private async Task WriteMetadataAsync(
        VaultHeader header,
        VaultDocument document,
        string deviceId,
        CancellationToken cancellationToken)
    {
        var metadata = new VaultMetadata
        {
            Version = 1,
            LastRevision = document.Manifest.Revision,
            LastManifestHash = document.SealedManifestHash,
            DeviceId = deviceId,
            VaultId = header.VaultIdHex,
        };

        var bytes = MetadataCodec.Encode(metadata, _protector);
        await _store.WriteAtomicAsync(MetadataPath, bytes, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose() => _gate.Dispose();
}
