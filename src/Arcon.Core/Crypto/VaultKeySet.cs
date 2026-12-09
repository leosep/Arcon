using System.Security.Cryptography;

namespace Arcon.Core.Crypto;

/// <summary>An unlocked key set: the Vault Key plus its derived index/manifest subkeys.</summary>
public sealed class VaultKeySet : IDisposable
{
    private readonly SecureBuffer _vaultKey;
    private readonly ICryptoProvider _crypto;

    private VaultKeySet(ICryptoProvider crypto, SecureBuffer vaultKey, SecureBuffer indexKey, SecureBuffer manifestKey)
    {
        _crypto = crypto;
        _vaultKey = vaultKey;
        IndexKey = indexKey;
        ManifestKey = manifestKey;
    }

    public SecureBuffer IndexKey { get; }

    public SecureBuffer ManifestKey { get; }

    public ICryptoProvider CryptoProvider => _crypto;

    /// <summary>Derives the full key set from a 32-byte Vault Key.</summary>
    public static VaultKeySet Derive(ICryptoProvider crypto, ReadOnlySpan<byte> vaultKey)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (vaultKey.Length != VaultCrypto.VaultKeyLength)
        {
            throw new ArgumentException("Vault Key must be 32 bytes.", nameof(vaultKey));
        }

        var index = DeriveSubkey(crypto, vaultKey, CryptoLabels.IndexKey);
        var manifest = DeriveSubkey(crypto, vaultKey, CryptoLabels.ManifestKey);
        return new VaultKeySet(crypto, SecureBuffer.From(vaultKey), index, manifest);
    }

    public SecureBuffer DeriveItemKey(ReadOnlySpan<byte> itemId) => VaultCrypto.DeriveItemKey(_crypto, _vaultKey.ReadOnlySpan, itemId);

    /// <summary>Exposes the raw Vault Key only where it must be re-wrapped (change password, rotation, quick unlock).</summary>
    public ReadOnlySpan<byte> VaultKey => _vaultKey.ReadOnlySpan;

    private static SecureBuffer DeriveSubkey(ICryptoProvider crypto, ReadOnlySpan<byte> vaultKey, ReadOnlySpan<byte> label)
    {
        var derived = crypto.Hkdf(vaultKey, ReadOnlySpan<byte>.Empty, label, VaultCrypto.KeyLength);
        try
        {
            return SecureBuffer.From(derived);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    public void Dispose()
    {
        _vaultKey.Dispose();
        IndexKey.Dispose();
        ManifestKey.Dispose();
    }
}
