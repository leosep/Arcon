using Arcon.Core.Crypto;

namespace Arcon.Core.Vault;

/// <summary>Random identifiers. Never derived from <see cref="Guid"/> or time.</summary>
public static class VaultIds
{
    public const int ItemIdBytes = 16;
    public const int ItemIdHexLength = 32;

    public static string NewItemId(ICryptoProvider crypto)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        Span<byte> id = stackalloc byte[ItemIdBytes];
        crypto.FillRandom(id);
        return Convert.ToHexStringLower(id);
    }

    public static byte[] ParseItemId(string itemId)
    {
        if (itemId is null || itemId.Length != ItemIdHexLength)
        {
            throw new VaultCorruptException("An item id is malformed.");
        }

        try
        {
            var bytes = Convert.FromHexString(itemId);
            return bytes.Length == ItemIdBytes ? bytes : throw new VaultCorruptException("An item id is malformed.");
        }
        catch (FormatException ex)
        {
            throw new VaultCorruptException("An item id is malformed.", ex);
        }
    }

    /// <summary>A stable, non-secret device identifier (16 hex chars) used for HLC tie-breaking (docs/04 §5).</summary>
    public static string NewDeviceId(ICryptoProvider crypto)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        Span<byte> id = stackalloc byte[8];
        crypto.FillRandom(id);
        return Convert.ToHexStringLower(id);
    }

    public static bool IsValidDeviceId(string? deviceId) =>
        deviceId is { Length: 16 } && deviceId.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
