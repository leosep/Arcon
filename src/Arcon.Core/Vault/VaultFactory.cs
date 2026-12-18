using System.Security.Cryptography;
using Arcon.Core;
using Arcon.Core.Crypto;

namespace Arcon.Core.Vault;

/// <summary>Result of creating a vault: the header to persist, the live keys, and the Secret Key to show once.</summary>
public sealed class VaultCreationResult : IDisposable
{
    internal VaultCreationResult(VaultHeader header, VaultKeySet keys, SecretKey? secretKey)
    {
        Header = header;
        Keys = keys;
        _secretKey = secretKey;
    }

    public VaultHeader Header { get; }

    public VaultKeySet Keys { get; }

    /// <summary>The Secret Key, only available at creation time. The caller must display/print it and dispose it.</summary>
    public SecretKey? SecretKey => _secretKey;

    private SecretKey? _secretKey;

    /// <summary>Transfers ownership of the Secret Key so it survives disposing this result.</summary>
    public SecretKey? TakeSecretKey()
    {
        var key = _secretKey;
        _secretKey = null;
        return key;
    }

    public void Dispose()
    {
        Keys.Dispose();
        _secretKey?.Dispose();
        _secretKey = null;
    }
}

/// <summary>What happens to the Secret Key when the master password changes.</summary>
public enum SecretKeyChange
{
    /// <summary>Same Secret Key as before (or still none): the user's Emergency Kit stays valid.</summary>
    Keep = 0,

    /// <summary>The vault stops using a Secret Key.</summary>
    Remove = 1,

    /// <summary>A new Secret Key is generated. The caller MUST show it to the user: the old one stops working.</summary>
    Rotate = 2,
}

/// <summary>Creates vaults and performs the key-hierarchy operations of docs/03 §2.</summary>
public static class VaultFactory
{
    public const uint InitialEpoch = 1;

    public static VaultCreationResult Create(
        ICryptoProvider crypto,
        ReadOnlySpan<char> masterPassword,
        Argon2Parameters parameters,
        bool useSecretKey)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (!parameters.MeetsFloor())
        {
            throw new ArgumentOutOfRangeException(nameof(parameters), "Argon2id parameters are below the enforced security floor.");
        }

        var vaultId = new byte[VaultHeader.VaultIdLength];
        var salt = new byte[VaultHeader.KdfSaltLength];
        var vaultKey = new byte[VaultCrypto.VaultKeyLength];
        crypto.FillRandom(vaultId);
        crypto.FillRandom(salt);
        crypto.FillRandom(vaultKey);

        SecretKey? secretKey = null;
        SecureBuffer? passwordKey = null;
        SecureBuffer? secretKeyKey = null;
        SecureBuffer? kek = null;
        try
        {
            if (useSecretKey) secretKey = SecretKey.Generate(crypto);
            passwordKey = VaultCrypto.DerivePasswordKey(crypto, masterPassword, salt, parameters);
            if (secretKey is not null) secretKeyKey = VaultCrypto.DeriveSecretKeyKey(crypto, secretKey.Bytes, salt);
            kek = VaultCrypto.DeriveKek(
                crypto,
                passwordKey.ReadOnlySpan,
                secretKeyKey is not null ? secretKeyKey.ReadOnlySpan : ReadOnlySpan<byte>.Empty,
                salt,
                secretKey is not null);

            var kekInfo = secretKey is not null ? KekInfoId.SecretKey : KekInfoId.NoSecretKey;
            var (prefix, prefixHash) = VaultHeader.BuildPrefix(vaultId, parameters, salt, kekInfo, secretKey is not null, InitialEpoch);
            var wrapped = VaultCrypto.WrapVaultKey(crypto, kek.ReadOnlySpan, vaultKey, prefixHash);
            var headerHash = VaultHeader.ComputeHeaderHash(prefix, wrapped);

            var header = new VaultHeader
            {
                VaultId = vaultId,
                Kdf = parameters,
                KdfSalt = salt,
                KekInfo = kekInfo,
                SecretKeyEnabled = secretKey is not null,
                Epoch = InitialEpoch,
                WrappedVaultKey = wrapped,
                HeaderHash = headerHash,
                WrappedKeyAad = prefixHash,
            };

            return new VaultCreationResult(header, VaultKeySet.Derive(crypto, vaultKey), secretKey);
        }
        catch
        {
            secretKey?.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            passwordKey?.Dispose();
            secretKeyKey?.Dispose();
            kek?.Dispose();
        }
    }

    /// <summary>
    /// Unlocks the key set. Throws <see cref="AuthenticationFailedException"/> if the password/Secret Key do not
    /// match, and <see cref="VaultCorruptException"/> if the header was tampered with.
    /// </summary>
    public static VaultKeySet Unlock(
        ICryptoProvider crypto,
        VaultHeader header,
        ReadOnlySpan<char> masterPassword,
        ReadOnlySpan<byte> secretKey)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(header);

        if (header.SecretKeyEnabled && secretKey.Length != SecretKey.KeyLengthBytes)
        {
            throw new AuthenticationFailedException("This vault requires its Secret Key. Enter the 128-bit Secret Key to unlock.");
        }

        if (!header.SecretKeyEnabled && secretKey.Length != 0)
        {
            throw new AuthenticationFailedException("This vault does not use a Secret Key; leave the Secret Key field empty.");
        }

        SecureBuffer? passwordKey = null;
        SecureBuffer? secretKeyKey = null;
        SecureBuffer? kek = null;
        SecureBuffer? vaultKey = null;
        try
        {
            passwordKey = VaultCrypto.DerivePasswordKey(crypto, masterPassword, header.KdfSalt, header.Kdf);
            if (header.SecretKeyEnabled) secretKeyKey = VaultCrypto.DeriveSecretKeyKey(crypto, secretKey, header.KdfSalt);
            kek = VaultCrypto.DeriveKek(
                crypto,
                passwordKey.ReadOnlySpan,
                secretKeyKey is not null ? secretKeyKey.ReadOnlySpan : ReadOnlySpan<byte>.Empty,
                header.KdfSalt,
                header.SecretKeyEnabled);

            vaultKey = VaultCrypto.UnwrapVaultKey(crypto, kek.ReadOnlySpan, header.WrappedVaultKey, header.WrappedKeyAad);
            return VaultKeySet.Derive(crypto, vaultKey.ReadOnlySpan);
        }
        finally
        {
            passwordKey?.Dispose();
            secretKeyKey?.Dispose();
            kek?.Dispose();
            vaultKey?.Dispose();
        }
    }

    /// <summary>
    /// Re-wraps the same Vault Key under a new master password (and optionally new Argon2id parameters).
    /// No item is re-encrypted. The old password must unlock first, which also proves the caller is authorized.
    /// <paramref name="newSecretKey"/> is only set for <see cref="SecretKeyChange.Rotate"/>.
    /// </summary>
    public static VaultKeySet ChangeMasterPassword(
        ICryptoProvider crypto,
        VaultHeader currentHeader,
        ReadOnlySpan<char> currentPassword,
        ReadOnlySpan<byte> currentSecretKey,
        ReadOnlySpan<char> newPassword,
        Argon2Parameters newParameters,
        SecretKeyChange secretKeyChange,
        out VaultHeader newHeader,
        out SecretKey? newSecretKey)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (!newParameters.MeetsFloor())
        {
            throw new ArgumentOutOfRangeException(nameof(newParameters), "Argon2id parameters are below the enforced security floor.");
        }

        newSecretKey = null;
        SecureBuffer? passwordKey = null;
        SecureBuffer? secretKeyKey = null;
        SecureBuffer? kek = null;
        try
        {
            var currentKeys = Unlock(crypto, currentHeader, currentPassword, currentSecretKey);
            try
            {
                var salt = new byte[VaultHeader.KdfSaltLength];
                crypto.FillRandom(salt);
                if (secretKeyChange == SecretKeyChange.Rotate) newSecretKey = SecretKey.Generate(crypto);

                var secretKeyEnabled = newSecretKey is not null ||
                                       (secretKeyChange == SecretKeyChange.Keep && currentHeader.SecretKeyEnabled);

                passwordKey = VaultCrypto.DerivePasswordKey(crypto, newPassword, salt, newParameters);
                if (secretKeyEnabled)
                {
                    secretKeyKey = VaultCrypto.DeriveSecretKeyKey(
                        crypto, newSecretKey is not null ? newSecretKey.Bytes : currentSecretKey, salt);
                }

                kek = VaultCrypto.DeriveKek(
                    crypto,
                    passwordKey.ReadOnlySpan,
                    secretKeyKey is not null ? secretKeyKey.ReadOnlySpan : ReadOnlySpan<byte>.Empty,
                    salt,
                    secretKeyEnabled);

                var kekInfo = secretKeyEnabled ? KekInfoId.SecretKey : KekInfoId.NoSecretKey;
                var (prefix, prefixHash) = VaultHeader.BuildPrefix(
                    currentHeader.VaultId, newParameters, salt, kekInfo, secretKeyEnabled, currentHeader.Epoch);
                var wrapped = VaultCrypto.WrapVaultKey(crypto, kek.ReadOnlySpan, currentKeys.VaultKey, prefixHash);
                var headerHash = VaultHeader.ComputeHeaderHash(prefix, wrapped);

                newHeader = new VaultHeader
                {
                    VaultId = currentHeader.VaultId,
                    Kdf = newParameters,
                    KdfSalt = salt,
                    KekInfo = kekInfo,
                    SecretKeyEnabled = secretKeyEnabled,
                    Epoch = currentHeader.Epoch,
                    WrappedVaultKey = wrapped,
                    HeaderHash = headerHash,
                    WrappedKeyAad = prefixHash,
                };

                return VaultKeySet.Derive(crypto, currentKeys.VaultKey);
            }
            finally
            {
                currentKeys.Dispose();
            }
        }
        catch
        {
            newSecretKey?.Dispose();
            newSecretKey = null;
            throw;
        }
        finally
        {
            passwordKey?.Dispose();
            secretKeyKey?.Dispose();
            kek?.Dispose();
        }
    }
}
