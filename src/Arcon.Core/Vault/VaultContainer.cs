using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Arcon.Core.Crypto;
using Arcon.Core.Models;

namespace Arcon.Core.Vault;

/// <summary>
/// Reads and writes the complete vault container (docs/03 §3):
/// <code>
/// header | u32 len | manifest record | u32 len | index record | (u32 len | item record)*
/// </code>
/// Every record is AEAD-sealed with a context-bound AAD, and the manifest authenticates the whole body through
/// per-record hashes. Anything unexpected fails closed with <see cref="VaultCorruptException"/>.
/// </summary>
public static class VaultContainer
{
    public const int MaxContainerBytes = 256 * 1024 * 1024;
    public const int MaxItemCount = 100_000;

    public static VaultHeader ReadHeader(ReadOnlySpan<byte> container)
    {
        if (container.Length > MaxContainerBytes) throw new VaultCorruptException("The vault file is implausibly large.");
        return VaultHeader.Parse(container);
    }

    /// <summary>Decrypts and validates the whole container. <paramref name="expectedHeader"/> must be the one already parsed.</summary>
    public static VaultDocument Open(
        ICryptoProvider crypto,
        ReadOnlySpan<byte> container,
        VaultKeySet keys,
        VaultHeader? expectedHeader = null)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(keys);
        if (container.Length > MaxContainerBytes) throw new VaultCorruptException("The vault file is implausibly large.");

        var header = ReadHeader(container);
        if (expectedHeader is not null &&
            !crypto.FixedTimeEquals(header.HeaderHash, expectedHeader.HeaderHash))
        {
            throw new VaultCorruptException("The header changed while opening the vault.");
        }

        var offset = VaultHeader.HeaderLength;
        var body = container[offset..];
        var cursor = 0;

        var manifestRecord = ReadRecord(body, ref cursor);
        var manifestBytes = VaultRecordCodec.Open(
            crypto,
            keys.ManifestKey.ReadOnlySpan,
            VaultRecordType.Manifest,
            header.VaultId,
            header.Epoch,
            VaultRecordCodec.EmptyItemId,
            0,
            manifestRecord);
        ManifestPayload manifest;
        try
        {
            manifest = JsonSerializer.Deserialize(manifestBytes, ArconJsonContext.Default.ManifestPayload)
                ?? throw new VaultCorruptException("The manifest record is empty.");
        }
        catch (JsonException ex)
        {
            throw new VaultCorruptException("The manifest record is malformed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }

        if (manifest.Version != 1) throw new UnsupportedFormatVersionException($"Unsupported manifest version {manifest.Version}.");
        if (manifest.Items.Count > MaxItemCount) throw new VaultCorruptException("The vault declares too many items.");
        if (!VaultIds.IsValidDeviceId(manifest.DeviceId)) throw new VaultCorruptException("The manifest has an invalid device id.");

        var indexRecord = ReadRecord(body, ref cursor);
        var indexBytes = VaultRecordCodec.Open(
            crypto,
            keys.IndexKey.ReadOnlySpan,
            VaultRecordType.Index,
            header.VaultId,
            header.Epoch,
            VaultRecordCodec.EmptyItemId,
            0,
            indexRecord);
        IndexPayload index;
        try
        {
            index = JsonSerializer.Deserialize(indexBytes, ArconJsonContext.Default.IndexPayload)
                ?? throw new VaultCorruptException("The index record is empty.");
        }
        catch (JsonException ex)
        {
            throw new VaultCorruptException("The index record is malformed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(indexBytes);
        }

        if (index.Version != 1) throw new UnsupportedFormatVersionException($"Unsupported index version {index.Version}.");

        var document = new VaultDocument
        {
            Manifest = manifest,
            Index = index,
            SealedManifestHash = Convert.ToHexStringLower(crypto.Sha256(manifestRecord)),
        };

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in manifest.Items)
        {
            if (!seen.Add(entry.Id)) throw new VaultCorruptException("The manifest lists an item twice.");
            var itemId = VaultIds.ParseItemId(entry.Id);
            var record = ReadRecord(body, ref cursor);

            var expectedHash = entry.RecordHash;
            if (expectedHash.Length != 64) throw new VaultCorruptException("An item record hash is malformed.");
            var actualHash = Convert.ToHexStringLower(crypto.Sha256(record));
            if (!crypto.FixedTimeEquals(Convert.FromHexString(actualHash), Convert.FromHexString(expectedHash)))
            {
                throw new VaultCorruptException("An item record does not match the authenticated manifest (it was swapped, reordered or modified).");
            }

            using var itemKey = keys.DeriveItemKey(itemId);
            var payloadBytes = VaultRecordCodec.Open(
                crypto,
                itemKey.ReadOnlySpan,
                VaultRecordType.Item,
                header.VaultId,
                header.Epoch,
                itemId,
                entry.Revision,
                record);

            ItemPayload payload;
            try
            {
                payload = JsonSerializer.Deserialize(payloadBytes, ArconJsonContext.Default.ItemPayload)
                    ?? throw new VaultCorruptException("An item record is empty.");
            }
            catch (JsonException ex)
            {
                throw new VaultCorruptException("An item record is malformed.", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadBytes);
            }

            if (!string.Equals(payload.Id, entry.Id, StringComparison.Ordinal))
            {
                throw new VaultCorruptException("An item record does not belong to the id it is filed under.");
            }

            if (payload.IsDeleted != entry.Deleted)
            {
                throw new VaultCorruptException("An item tombstone flag does not match the manifest.");
            }

            if (payload.Version != 1) throw new UnsupportedFormatVersionException($"Unsupported item version {payload.Version}.");

            document.Items.Add(new VaultItem(payload, entry.Revision, entry.RecordHash));
        }

        if (cursor != body.Length)
        {
            throw new VaultCorruptException("The vault file has unexpected trailing data.");
        }

        var indexIds = new HashSet<string>(index.Items.Select(i => i.Id), StringComparer.Ordinal);
        if (indexIds.Count != seen.Count || !indexIds.SetEquals(seen))
        {
            throw new VaultCorruptException("The encrypted index does not match the manifest.");
        }

        return document;
    }

    /// <summary>Seals the document into a fresh container. Bumps every item revision and the manifest revision.</summary>
    public static byte[] Write(
        ICryptoProvider crypto,
        VaultHeader header,
        VaultKeySet keys,
        VaultDocument document,
        HlcStamp writtenAt)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(document);
        if (document.Items.Count > MaxItemCount) throw new VaultCorruptException("Too many items in one vault.");
        if (!VaultIds.IsValidDeviceId(writtenAt.DeviceId)) throw new ArgumentException("Invalid device id.", nameof(writtenAt));

        var ordered = document.Items.OrderBy(i => i.Payload.Id, StringComparer.Ordinal).ToList();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var itemRecords = new List<byte[]>(ordered.Count);
        var entries = new List<ManifestItemEntry>(ordered.Count);

        foreach (var item in ordered)
        {
            if (!ids.Add(item.Payload.Id)) throw new VaultCorruptException("Duplicate item id.");
            var itemId = VaultIds.ParseItemId(item.Payload.Id);
            var revision = checked(item.Revision + 1);
            if (revision == 0) throw new VaultCorruptException("An item revision overflowed.");

            var json = JsonSerializer.SerializeToUtf8Bytes(item.Payload, ArconJsonContext.Default.ItemPayload);
            byte[] sealedRecord;
            try
            {
                using var itemKey = keys.DeriveItemKey(itemId);
                sealedRecord = VaultRecordCodec.Seal(
                    crypto,
                    itemKey.ReadOnlySpan,
                    VaultRecordType.Item,
                    header.VaultId,
                    header.Epoch,
                    itemId,
                    revision,
                    json);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
            }

            item.Revision = revision;
            item.RecordHash = Convert.ToHexStringLower(crypto.Sha256(sealedRecord));
            itemRecords.Add(sealedRecord);
            entries.Add(new ManifestItemEntry
            {
                Id = item.Payload.Id,
                Revision = revision,
                RecordHash = item.RecordHash,
                Deleted = item.IsDeleted,
            });
        }

        var manifest = new ManifestPayload
        {
            Version = 1,
            Revision = checked(document.Manifest.Revision + 1),
            PreviousManifestHash = document.SealedManifestHash,
            DeviceId = writtenAt.DeviceId,
            WrittenAt = writtenAt,
            Items = entries,
        };

        var manifestJson = JsonSerializer.SerializeToUtf8Bytes(manifest, ArconJsonContext.Default.ManifestPayload);
        byte[] manifestRecord;
        try
        {
            manifestRecord = VaultRecordCodec.Seal(
                crypto,
                keys.ManifestKey.ReadOnlySpan,
                VaultRecordType.Manifest,
                header.VaultId,
                header.Epoch,
                VaultRecordCodec.EmptyItemId,
                0,
                manifestJson);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestJson);
        }

        var index = new IndexPayload
        {
            Version = 1,
            Items = ordered.Select(i => ItemSummary.FromPayload(i.Payload)).ToList(),
        };
        var indexJson = JsonSerializer.SerializeToUtf8Bytes(index, ArconJsonContext.Default.IndexPayload);
        byte[] indexRecord;
        try
        {
            indexRecord = VaultRecordCodec.Seal(
                crypto,
                keys.IndexKey.ReadOnlySpan,
                VaultRecordType.Index,
                header.VaultId,
                header.Epoch,
                VaultRecordCodec.EmptyItemId,
                0,
                indexJson);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(indexJson);
        }

        var totalLength = VaultHeader.HeaderLength + 4L + manifestRecord.Length + 4L + indexRecord.Length
                          + itemRecords.Sum(r => 4L + r.Length);
        if (totalLength > MaxContainerBytes) throw new VaultCorruptException("The vault would exceed the maximum container size.");

        var container = new byte[totalLength];
        var headerBytes = header.ToBytes(crypto);
        headerBytes.CopyTo(container, 0);
        var position = VaultHeader.HeaderLength;
        WriteRecord(container, ref position, manifestRecord);
        WriteRecord(container, ref position, indexRecord);
        foreach (var record in itemRecords) WriteRecord(container, ref position, record);

        document.Manifest = manifest;
        document.Index = index;
        document.SealedManifestHash = Convert.ToHexStringLower(crypto.Sha256(manifestRecord));
        return container;
    }

    private static ReadOnlySpan<byte> ReadRecord(ReadOnlySpan<byte> body, ref int cursor)
    {
        if (cursor > body.Length - 4) throw new VaultCorruptException("The vault file ends in the middle of a record length.");
        var length = BinaryPrimitives.ReadInt32LittleEndian(body[cursor..]);
        cursor += 4;
        if (length < VaultRecordCodec.Overhead + VaultRecordCodec.PaddingBlock)
        {
            throw new VaultCorruptException("A vault record is too short.");
        }

        if (length > body.Length - cursor) throw new VaultCorruptException("The vault file ends in the middle of a record.");
        var record = body.Slice(cursor, length);
        cursor += length;
        return record;
    }

    private static void WriteRecord(Span<byte> destination, ref int position, ReadOnlySpan<byte> record)
    {
        BinaryPrimitives.WriteInt32LittleEndian(destination[position..], record.Length);
        position += 4;
        record.CopyTo(destination[position..]);
        position += record.Length;
    }
}
