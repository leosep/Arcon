using System.Buffers.Binary;
using System.Security.Cryptography;
using Arcon.Core.Crypto;

namespace Arcon.Core.Vault;

public static class VaultRecordType
{
    public const byte Manifest = 1;
    public const byte Index = 2;
    public const byte Item = 3;
}

/// <summary>
/// Framing for one AEAD record: <c>record_type u8 | nonce12 | ciphertext | tag16</c>,
/// AAD = <c>vault_id || epoch || record_type || item_id || item_rev</c> (docs/03 §3).
/// Plaintext is padded up to 256-byte buckets to blunt length leakage; the padding is authenticated.
/// </summary>
internal static class VaultRecordCodec
{
    public const int PaddingBlock = 256;
    public const int Overhead = 1 + BclCryptoProvider.NonceLength + BclCryptoProvider.TagLength;
    public const int MaxPlaintextBytes = 16 * 1024 * 1024;

    private static ReadOnlySpan<byte> ZeroItemId => new byte[16];

    public static byte[] Seal(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> key,
        byte recordType,
        ReadOnlySpan<byte> vaultId,
        uint epoch,
        ReadOnlySpan<byte> itemId,
        uint itemRevision,
        ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length > MaxPlaintextBytes) throw new VaultCorruptException("A vault record is too large.");
        if (itemId.Length != 16) throw new ArgumentException("Item id must be 16 bytes.", nameof(itemId));

        var padded = Pad(plaintext);
        try
        {
            var record = new byte[Overhead + padded.Length];
            record[0] = recordType;
            var nonce = record.AsSpan(1, BclCryptoProvider.NonceLength);
            var ciphertext = record.AsSpan(1 + BclCryptoProvider.NonceLength, padded.Length);
            var tag = record.AsSpan(1 + BclCryptoProvider.NonceLength + padded.Length, BclCryptoProvider.TagLength);

            crypto.FillRandom(nonce);
            Span<byte> aad = stackalloc byte[41];
            BuildAad(aad, vaultId, epoch, recordType, itemId, itemRevision);
            crypto.AeadEncrypt(key, nonce, padded, aad, ciphertext, tag);
            return record;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    public static byte[] Open(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> key,
        byte expectedType,
        ReadOnlySpan<byte> vaultId,
        uint epoch,
        ReadOnlySpan<byte> itemId,
        uint itemRevision,
        ReadOnlySpan<byte> record)
    {
        if (record.Length < Overhead + PaddingBlock)
        {
            throw new VaultCorruptException("A vault record is truncated.");
        }

        if (record[0] != expectedType)
        {
            throw new VaultCorruptException("A vault record has an unexpected type.");
        }

        var nonce = record.Slice(1, BclCryptoProvider.NonceLength);
        var ciphertextLength = record.Length - Overhead;
        if (ciphertextLength > MaxPlaintextBytes + PaddingBlock) throw new VaultCorruptException("A vault record is too large.");
        var ciphertext = record.Slice(1 + BclCryptoProvider.NonceLength, ciphertextLength);
        var tag = record.Slice(record.Length - BclCryptoProvider.TagLength);

        var padded = new byte[ciphertextLength];
        try
        {
            Span<byte> aad = stackalloc byte[41];
            BuildAad(aad, vaultId, epoch, expectedType, itemId, itemRevision);
            crypto.AeadDecrypt(key, nonce, ciphertext, tag, aad, padded);
            return Unpad(padded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private static void BuildAad(
        Span<byte> destination,
        ReadOnlySpan<byte> vaultId,
        uint epoch,
        byte recordType,
        ReadOnlySpan<byte> itemId,
        uint itemRevision)
    {
        vaultId.CopyTo(destination);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[16..], epoch);
        destination[20] = recordType;
        itemId.CopyTo(destination[21..]);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[37..], itemRevision);
    }

    private static byte[] Pad(ReadOnlySpan<byte> plaintext)
    {
        var total = 4 + plaintext.Length;
        var paddedLength = ((total + PaddingBlock - 1) / PaddingBlock) * PaddingBlock;
        var padded = new byte[paddedLength];
        BinaryPrimitives.WriteInt32LittleEndian(padded, plaintext.Length);
        plaintext.CopyTo(padded.AsSpan(4));
        return padded;
    }

    private static byte[] Unpad(ReadOnlySpan<byte> padded)
    {
        if (padded.Length < 4) throw new VaultCorruptException("A vault record is truncated.");

        var length = BinaryPrimitives.ReadInt32LittleEndian(padded);
        if (length < 0 || length > padded.Length - 4) throw new VaultCorruptException("A vault record has an invalid length prefix.");

        var remainder = padded[(4 + length)..];
        if (remainder.ContainsAnyExcept((byte)0))
        {
            throw new VaultCorruptException("A vault record has non-zero padding.");
        }

        return padded.Slice(4, length).ToArray();
    }

    public static ReadOnlySpan<byte> EmptyItemId => ZeroItemId;
}
