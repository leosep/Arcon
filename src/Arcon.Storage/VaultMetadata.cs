using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Arcon.Storage;

/// <summary>
/// Local, non-secret but tamper-sensitive state: the last seen vault revision/hash (rollback protection),
/// the vault id and this device's id. Never contains keys or item data.
/// </summary>
public sealed class VaultMetadata
{
    public int Version { get; set; } = 1;

    public ulong LastRevision { get; set; }

    public string? LastManifestHash { get; set; }

    public string DeviceId { get; set; } = string.Empty;

    public string? VaultId { get; set; }

    public string? VaultPath { get; set; }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = false)]
[JsonSerializable(typeof(VaultMetadata))]
internal sealed partial class StorageJsonContext : JsonSerializerContext;

internal static class MetadataCodec
{
    private static ReadOnlySpan<byte> Magic => "ARCMETA1"u8;

    public static byte[] Encode(VaultMetadata metadata, Arcon.Core.Abstractions.ILocalSecretProtector protector)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(metadata, StorageJsonContext.Default.VaultMetadata);
        if (!protector.IsAvailable)
        {
            return json;
        }

        try
        {
            var protectedBytes = protector.Protect(json);
            var output = new byte[Magic.Length + protectedBytes.Length];
            Magic.CopyTo(output);
            protectedBytes.CopyTo(output, Magic.Length);
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    public static VaultMetadata Decode(ReadOnlySpan<byte> data, Arcon.Core.Abstractions.ILocalSecretProtector protector)
    {
        ReadOnlySpan<byte> payload = data;
        var isProtected = data.StartsWith(Magic);
        if (isProtected)
        {
            if (!protector.IsAvailable)
            {
                throw new Arcon.Core.VaultCorruptException("The local vault metadata was protected by the OS but cannot be read here.");
            }

            try
            {
                payload = protector.Unprotect(data[Magic.Length..]);
            }
            catch (CryptographicException ex)
            {
                // Typically the data folder was copied from another PC or Windows account.
                throw new Arcon.Core.LocalMetadataUnreadableException(
                    "The local vault record (vault.meta) was protected for another user or device.", ex);
            }
        }

        try
        {
            return JsonSerializer.Deserialize(payload, StorageJsonContext.Default.VaultMetadata)
                ?? throw new Arcon.Core.VaultCorruptException("The local vault metadata is empty.");
        }
        catch (JsonException ex)
        {
            throw new Arcon.Core.VaultCorruptException("The local vault metadata is corrupt.", ex);
        }
    }
}
