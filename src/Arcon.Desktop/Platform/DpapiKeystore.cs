using System.Security.Cryptography;
using Arcon.Core;
using Arcon.Core.Abstractions;

namespace Arcon.Desktop.Platform;

/// <summary>
/// The Windows device-key holder for quick unlock (docs/03 §6). The quick-unlock key (QK, 32 random bytes) is generated
/// once with <see cref="RandomNumberGenerator"/> and kept in an app-private file protected with DPAPI
/// (<see cref="DataProtectionScope.CurrentUser"/>, application entropy). Wrapping and unwrapping use the existing
/// AES-256-GCM primitive from the BCL with a fresh 96-bit nonce and the caller's AAD, never a new KDF or MAC.
/// <para>
/// This is a platform-head service: Core and Storage stay free of DPAPI. On Linux/macOS <see cref="IsAvailable"/> is
/// false and quick unlock simply stays off (docs/KNOWN-UNVERIFIED.md).
/// </para>
/// <para>
/// Residual risk, documented in ADR 0011: DPAPI binds the key to the Windows user account, not to a TPM. Code running
/// as the same user (malware) could unprotect the key without the Windows Hello prompt. The master password remains the
/// real secret; quick unlock is a convenience layer that keeps the Vault Key off disk in the clear.
/// </para>
/// </summary>
public sealed class DpapiKeystore : IKeystore, IDisposable
{
    private const int KeyLength = 32;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MaxKeyFileBytes = 4096;

    /// <summary>Application entropy: a DPAPI blob is only usable by this app for this purpose.</summary>
    private static readonly byte[] Entropy = "arc/quickunlock-key/v1"u8.ToArray();

    private readonly string _keyPath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public DpapiKeystore(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);
        _keyPath = Path.GetFullPath(keyPath);
    }

    public bool IsAvailable => OperatingSystem.IsWindows();

    public async Task<bool> EnsureKeyAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return false;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var existing = await LoadKeyAsync(cancellationToken).ConfigureAwait(false);
            if (existing is not null)
            {
                CryptographicOperations.ZeroMemory(existing);
                return true;
            }

            var key = RandomNumberGenerator.GetBytes(KeyLength);
            try
            {
                var protectedKey = ProtectedData.Protect(key, Entropy, DataProtectionScope.CurrentUser);
                try
                {
                    await WriteAtomicAsync(protectedKey, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(protectedKey);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            return true;
        }
        catch (CryptographicException)
        {
            // DPAPI refused (policy, roaming profile without a key, ...): the feature stays off instead of degrading.
            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<byte[]> WrapAsync(
        ReadOnlyMemory<byte> secret,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default)
    {
        if (secret.Length == 0) throw new ArgumentException("Nothing to wrap.", nameof(secret));

        var key = await LoadKeyAsync(cancellationToken).ConfigureAwait(false)
                  ?? throw new KeystoreUnavailableException("The quick-unlock device key is not available on this device.");

        try
        {
            var wrapped = new byte[NonceLength + secret.Length + TagLength];
            var nonce = wrapped.AsSpan(0, NonceLength);
            RandomNumberGenerator.Fill(nonce);

            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(
                nonce,
                secret.Span,
                wrapped.AsSpan(NonceLength, secret.Length),
                wrapped.AsSpan(NonceLength + secret.Length, TagLength),
                associatedData.Span);

            return wrapped;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task<byte[]> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default)
    {
        if (wrapped.Length <= NonceLength + TagLength)
        {
            throw new KeystoreException("The wrapped quick-unlock data has an invalid length.");
        }

        var key = await LoadKeyAsync(cancellationToken).ConfigureAwait(false)
                  ?? throw new KeystoreUnavailableException("The quick-unlock device key is not available on this device.");

        try
        {
            var nonce = wrapped.Span[..NonceLength];
            var ciphertextLength = wrapped.Length - NonceLength - TagLength;
            var ciphertext = wrapped.Span.Slice(NonceLength, ciphertextLength);
            var tag = wrapped.Span.Slice(NonceLength + ciphertextLength, TagLength);

            var plaintext = new byte[ciphertextLength];
            try
            {
                using var aes = new AesGcm(key, TagLength);
                aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData.Span);
                return plaintext;
            }
            catch (CryptographicException ex)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new KeystoreException("The device key could not authenticate the quick-unlock data.", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public Task DeleteKeyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (File.Exists(_keyPath))
        {
            SecureDelete(_keyPath);
        }

        return Task.CompletedTask;
    }

    private async Task<byte[]?> LoadKeyAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows()) return null;

        byte[] protectedKey;
        try
        {
            if (!File.Exists(_keyPath)) return null;
            if (new FileInfo(_keyPath).Length > MaxKeyFileBytes) return null;
            protectedKey = await File.ReadAllBytesAsync(_keyPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        try
        {
            var key = ProtectedData.Unprotect(protectedKey, Entropy, DataProtectionScope.CurrentUser);
            if (key.Length != KeyLength)
            {
                CryptographicOperations.ZeroMemory(key);
                return null;
            }

            return key;
        }
        catch (CryptographicException)
        {
            // A key from another user/machine, or a tampered file: fail closed, do not guess.
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedKey);
        }
    }

    private async Task WriteAtomicAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_keyPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        var temp = _keyPath + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(temp, data, cancellationToken).ConfigureAwait(false);
            File.Move(temp, _keyPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temp)) File.Delete(temp);
            }
            catch (IOException)
            {
                // The rename above is the operation that matters.
            }
        }
    }

    private static void SecureDelete(string path)
    {
        try
        {
            var length = new FileInfo(path).Length;
            if (length is > 0 and < MaxKeyFileBytes)
            {
                File.WriteAllBytes(path, new byte[length]);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort: deletion below still removes the file.
        }

        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The wrap is unusable once the key file is gone; if the media refuses, the OS ACL is the last barrier.
        }
    }

    public void Dispose() => _gate.Dispose();
}
