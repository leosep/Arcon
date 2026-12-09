using System.Buffers.Binary;
using System.Security.Cryptography;
using Arcon.Core.Crypto;

namespace Arcon.Core.Vault;

public enum KekInfoId : byte
{
    SecretKey = 1,
    NoSecretKey = 2,
}

/// <summary>
/// The plaintext, authenticated vault header (docs/03 §3). Everything here is public metadata; it is bound as
/// AAD to the wrapped Vault Key so it cannot be altered.
///
/// Deviation recorded in ADR 0003: <c>header_hash</c> is SHA-256 over the 70-byte prefix followed by the wrapped
/// Vault Key, and the wrapped Vault Key uses SHA-256(prefix) as AAD. This keeps the header fully tamper-evident
/// without a circular hash, while still binding every field to the key wrap.
/// </summary>
public sealed class VaultHeader
{
    public const int VaultIdLength = 16;
    public const int KdfSaltLength = 32;
    public const int PrefixLength = 70;
    public const int HeaderLength = PrefixLength + VaultCrypto.WrappedVaultKeyLength + 32;
    public const ushort CurrentFormatVersion = 1;
    public const byte KdfArgon2Id = 1;

    private static ReadOnlySpan<byte> Magic => "ARCN"u8;

    public required byte[] VaultId { get; init; }

    public required Argon2Parameters Kdf { get; init; }

    public required byte[] KdfSalt { get; init; }

    public required KekInfoId KekInfo { get; init; }

    public required bool SecretKeyEnabled { get; init; }

    public required uint Epoch { get; init; }

    public required byte[] WrappedVaultKey { get; init; }

    /// <summary>SHA-256 over prefix || wrapped_vk: authenticates every header byte.</summary>
    public required byte[] HeaderHash { get; init; }

    /// <summary>SHA-256 of the prefix only; the AAD used when wrapping the Vault Key.</summary>
    public required byte[] WrappedKeyAad { get; init; }

    public string VaultIdHex => Convert.ToHexStringLower(VaultId);

    /// <summary>Builds the 70-byte prefix, its hash (the wrap AAD) and the full header hash.</summary>
    public static (byte[] Prefix, byte[] PrefixHash) BuildPrefix(
        ReadOnlySpan<byte> vaultId,
        Argon2Parameters kdf,
        ReadOnlySpan<byte> kdfSalt,
        KekInfoId kekInfo,
        bool secretKeyEnabled,
        uint epoch)
    {
        if (vaultId.Length != VaultIdLength) throw new ArgumentException("Vault id must be 16 bytes.", nameof(vaultId));
        if (kdfSalt.Length != KdfSaltLength) throw new ArgumentException("KDF salt must be 32 bytes.", nameof(kdfSalt));
        if (!kdf.IsSane()) throw new ArgumentOutOfRangeException(nameof(kdf), "Argon2id parameters are outside the accepted range.");

        var prefix = new byte[PrefixLength];
        Magic.CopyTo(prefix);
        BinaryPrimitives.WriteUInt16LittleEndian(prefix.AsSpan(4), CurrentFormatVersion);
        vaultId.CopyTo(prefix.AsSpan(6));
        prefix[22] = KdfArgon2Id;
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.AsSpan(23), kdf.MemoryKib);
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.AsSpan(27), kdf.Iterations);
        prefix[31] = kdf.Parallelism;
        kdfSalt.CopyTo(prefix.AsSpan(32));
        prefix[64] = (byte)kekInfo;
        prefix[65] = secretKeyEnabled ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.AsSpan(66), epoch);
        return (prefix, SHA256.HashData(prefix));
    }

    /// <summary>SHA-256 over the prefix followed by the wrapped Vault Key.</summary>
    public static byte[] ComputeHeaderHash(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> wrappedVaultKey)
    {
        var material = new byte[prefix.Length + wrappedVaultKey.Length];
        prefix.CopyTo(material);
        wrappedVaultKey.CopyTo(material.AsSpan(prefix.Length));
        return SHA256.HashData(material);
    }

    /// <summary>Assembles header bytes. The stored hash is recomputed so it always matches.</summary>
    public byte[] ToBytes(ICryptoProvider? crypto = null)
    {
        _ = crypto;
        var (prefix, _) = BuildPrefix(VaultId, Kdf, KdfSalt, KekInfo, SecretKeyEnabled, Epoch);
        if (WrappedVaultKey.Length != VaultCrypto.WrappedVaultKeyLength)
        {
            throw new VaultCorruptException("The wrapped Vault Key has an invalid length.");
        }

        var hash = ComputeHeaderHash(prefix, WrappedVaultKey);
        var header = new byte[HeaderLength];
        prefix.CopyTo(header, 0);
        WrappedVaultKey.CopyTo(header, PrefixLength);
        hash.CopyTo(header, PrefixLength + VaultCrypto.WrappedVaultKeyLength);
        return header;
    }

    /// <summary>Parses and authenticates the header. Never trusts lengths or KDF parameters from disk.</summary>
    public static VaultHeader Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderLength) throw new VaultCorruptException("The vault file is truncated (header incomplete).");
        if (!data[..4].SequenceEqual(Magic)) throw new VaultCorruptException("This is not an Arcon vault (bad magic bytes).");

        var version = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
        if (version != CurrentFormatVersion)
        {
            throw new UnsupportedFormatVersionException($"Unsupported vault format version {version}.");
        }

        var vaultId = data.Slice(6, VaultIdLength).ToArray();
        if (vaultId.All(b => b == 0)) throw new VaultCorruptException("The vault id is missing.");

        var kdfId = data[22];
        if (kdfId != KdfArgon2Id) throw new UnsupportedFormatVersionException($"Unsupported KDF id {kdfId}.");

        var kdf = new Argon2Parameters(
            BinaryPrimitives.ReadUInt32LittleEndian(data[23..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[27..]),
            data[31]);
        if (!kdf.MeetsFloor())
        {
            throw new UnsupportedFormatVersionException("The vault asks for Argon2id parameters below the enforced security floor.");
        }

        if (!kdf.IsSane()) throw new VaultCorruptException("The vault header contains implausible Argon2id parameters.");

        var salt = data.Slice(32, KdfSaltLength).ToArray();
        var kekInfo = (KekInfoId)data[64];
        if (kekInfo is not (KekInfoId.SecretKey or KekInfoId.NoSecretKey))
        {
            throw new VaultCorruptException("The vault header has an unknown KEK info id.");
        }

        var secretKeyEnabled = data[65] switch
        {
            0 => false,
            1 => true,
            _ => throw new VaultCorruptException("The vault header has an invalid secret-key flag."),
        };

        if (secretKeyEnabled != (kekInfo == KekInfoId.SecretKey))
        {
            throw new VaultCorruptException("The vault header is inconsistent (secret key flag vs KEK info).");
        }

        var epoch = BinaryPrimitives.ReadUInt32LittleEndian(data[66..]);
        var wrappedVaultKey = data.Slice(PrefixLength, VaultCrypto.WrappedVaultKeyLength).ToArray();

        var storedHash = data.Slice(PrefixLength + VaultCrypto.WrappedVaultKeyLength, 32);
        var (prefix, prefixHash) = BuildPrefix(vaultId, kdf, salt, kekInfo, secretKeyEnabled, epoch);
        var computedHash = ComputeHeaderHash(prefix, wrappedVaultKey);
        if (!CryptographicOperations.FixedTimeEquals(storedHash, computedHash))
        {
            throw new VaultCorruptException("The vault header failed its integrity check (it was modified or corrupted).");
        }

        return new VaultHeader
        {
            VaultId = vaultId,
            Kdf = kdf,
            KdfSalt = salt,
            KekInfo = kekInfo,
            SecretKeyEnabled = secretKeyEnabled,
            Epoch = epoch,
            WrappedVaultKey = wrappedVaultKey,
            HeaderHash = computedHash,
            WrappedKeyAad = prefixHash,
        };
    }
}
