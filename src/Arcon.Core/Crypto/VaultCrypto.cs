using System.Text;
using Arcon.Core;

namespace Arcon.Core.Crypto;

/// <summary>HKDF domain-separation labels (docs/03 §2). Changing these breaks every existing vault.</summary>
public static class CryptoLabels
{
    public static ReadOnlySpan<byte> SecretKey => "arc/secretkey/v1"u8;

    public static ReadOnlySpan<byte> Kek => "arc/kek/v1"u8;

    public static ReadOnlySpan<byte> KekNoSecretKey => "arc/kek/v1-nosk"u8;

    public static ReadOnlySpan<byte> IndexKey => "arc/index/v1"u8;

    public static ReadOnlySpan<byte> ManifestKey => "arc/manifest/v1"u8;

    public static ReadOnlySpan<byte> ItemKey => "arc/item/v1"u8;
}

/// <summary>Key hierarchy of docs/03 §2 (two-secret key derivation).</summary>
public static class VaultCrypto
{
    public const int KeyLength = 32;
    public const int VaultKeyLength = 32;
    public const int KdfSaltLength = 32;
    public const int WrappedVaultKeyLength = BclCryptoProvider.NonceLength + VaultKeyLength + BclCryptoProvider.TagLength;

    /// <summary>UTF-8(NFKD(master password)). The result must be zeroed by the caller.</summary>
    public static byte[] EncodeMasterPassword(ReadOnlySpan<char> masterPassword)
    {
        // Normalization needs a string; lifetime is kept as short as possible and no secret is logged.
        var normalized = masterPassword.ToString().Normalize(NormalizationForm.FormKD);
        return Encoding.UTF8.GetBytes(normalized);
    }

    public static SecureBuffer DerivePasswordKey(
        ICryptoProvider crypto,
        ReadOnlySpan<char> masterPassword,
        ReadOnlySpan<byte> salt,
        Argon2Parameters parameters)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (salt.Length != KdfSaltLength) throw new ArgumentException("KDF salt must be 32 bytes.", nameof(salt));
        if (!parameters.MeetsFloor())
        {
            throw new UnsupportedFormatVersionException("Argon2id parameters are below the enforced security floor.");
        }

        var passwordBytes = EncodeMasterPassword(masterPassword);
        try
        {
            var derived = crypto.DeriveArgon2id(passwordBytes, salt, parameters, KeyLength);
            try
            {
                return SecureBuffer.From(derived);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(derived);
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static SecureBuffer DeriveSecretKeyKey(ICryptoProvider crypto, ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> salt)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (secretKey.Length != SecretKey.KeyLengthBytes) throw new ArgumentException("Secret Key must be 16 bytes.", nameof(secretKey));

        var derived = crypto.Hkdf(secretKey, salt, CryptoLabels.SecretKey, KeyLength);
        try
        {
            return SecureBuffer.From(derived);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(derived);
        }
    }

    /// <summary>KEK = HKDF-SHA-256(ikm = pw_key || sk_key, salt = vault_salt, info = "arc/kek/v1").</summary>
    public static SecureBuffer DeriveKek(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> passwordKey,
        ReadOnlySpan<byte> secretKeyKey,
        ReadOnlySpan<byte> salt,
        bool secretKeyEnabled)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (passwordKey.Length != KeyLength) throw new ArgumentException("Password key must be 32 bytes.", nameof(passwordKey));

        byte[]? combined = null;
        try
        {
            ReadOnlySpan<byte> ikm;
            ReadOnlySpan<byte> info;
            if (secretKeyEnabled)
            {
                if (secretKeyKey.Length != KeyLength) throw new ArgumentException("Secret Key key must be 32 bytes.", nameof(secretKeyKey));
                combined = new byte[KeyLength * 2];
                passwordKey.CopyTo(combined);
                secretKeyKey.CopyTo(combined.AsSpan(KeyLength));
                ikm = combined;
                info = CryptoLabels.Kek;
            }
            else
            {
                ikm = passwordKey;
                info = CryptoLabels.KekNoSecretKey;
            }

            var kek = crypto.Hkdf(ikm, salt, info, KeyLength);
            try
            {
                return SecureBuffer.From(kek);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(kek);
            }
        }
        finally
        {
            if (combined is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(combined);
        }
    }

    /// <summary>wrapped_vk = AES-256-GCM(KEK, nonce, VK, AAD = header_hash). Returns nonce||ct||tag (60 bytes).</summary>
    public static byte[] WrapVaultKey(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> kek,
        ReadOnlySpan<byte> vaultKey,
        ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (vaultKey.Length != VaultKeyLength) throw new ArgumentException("Vault Key must be 32 bytes.", nameof(vaultKey));

        var wrapped = new byte[WrappedVaultKeyLength];
        var nonce = wrapped.AsSpan(0, BclCryptoProvider.NonceLength);
        var ciphertext = wrapped.AsSpan(BclCryptoProvider.NonceLength, VaultKeyLength);
        var tag = wrapped.AsSpan(BclCryptoProvider.NonceLength + VaultKeyLength, BclCryptoProvider.TagLength);
        crypto.FillRandom(nonce);
        crypto.AeadEncrypt(kek, nonce, vaultKey, associatedData, ciphertext, tag);
        return wrapped;
    }

    public static SecureBuffer UnwrapVaultKey(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> kek,
        ReadOnlySpan<byte> wrappedVaultKey,
        ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (wrappedVaultKey.Length != WrappedVaultKeyLength)
        {
            throw new VaultCorruptException("The wrapped Vault Key has an invalid length.");
        }

        var nonce = wrappedVaultKey[..BclCryptoProvider.NonceLength];
        var ciphertext = wrappedVaultKey.Slice(BclCryptoProvider.NonceLength, VaultKeyLength);
        var tag = wrappedVaultKey.Slice(BclCryptoProvider.NonceLength + VaultKeyLength, BclCryptoProvider.TagLength);

        var buffer = new SecureBuffer(VaultKeyLength);
        try
        {
            crypto.AeadDecrypt(kek, nonce, ciphertext, tag, associatedData, buffer.Span);
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>Derives the per-item subkey: HKDF(VK, info = "arc/item/v1" || item_id).</summary>
    public static SecureBuffer DeriveItemKey(ICryptoProvider crypto, ReadOnlySpan<byte> vaultKey, ReadOnlySpan<byte> itemId)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (itemId.Length != 16) throw new ArgumentException("Item id must be 16 bytes.", nameof(itemId));

        Span<byte> info = stackalloc byte[CryptoLabels.ItemKey.Length + 16];
        CryptoLabels.ItemKey.CopyTo(info);
        itemId.CopyTo(info[CryptoLabels.ItemKey.Length..]);

        var derived = crypto.Hkdf(vaultKey, ReadOnlySpan<byte>.Empty, info, KeyLength);
        try
        {
            return SecureBuffer.From(derived);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(derived);
        }
    }
}
