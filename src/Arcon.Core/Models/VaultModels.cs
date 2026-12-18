using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Arcon.Core.Models;

public enum ItemType : byte
{
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    ApiKey = 5,
    Wifi = 6,
}

/// <summary>
/// Hybrid Logical Clock stamp used for deterministic conflict resolution (docs/04 §5).
/// Ordering: wall clock, then counter, then device id (lexicographic).
/// </summary>
[JsonConverter(typeof(HlcStampJsonConverter))]
public readonly record struct HlcStamp(long WallMs, uint Counter, string DeviceId) : IComparable<HlcStamp>
{
    public static HlcStamp Zero { get; } = new(0, 0, string.Empty);

    public static HlcStamp Create(long wallMs, uint counter, string deviceId) => new(wallMs, counter, deviceId);

    public int CompareTo(HlcStamp other)
    {
        var byWall = WallMs.CompareTo(other.WallMs);
        if (byWall != 0) return byWall;
        var byCounter = Counter.CompareTo(other.Counter);
        if (byCounter != 0) return byCounter;
        return string.CompareOrdinal(DeviceId, other.DeviceId);
    }

    public bool IsZero => WallMs == 0 && Counter == 0 && string.IsNullOrEmpty(DeviceId);

    public static bool operator <(HlcStamp left, HlcStamp right) => left.CompareTo(right) < 0;

    public static bool operator >(HlcStamp left, HlcStamp right) => left.CompareTo(right) > 0;

    public static bool operator <=(HlcStamp left, HlcStamp right) => left.CompareTo(right) <= 0;

    public static bool operator >=(HlcStamp left, HlcStamp right) => left.CompareTo(right) >= 0;

    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{WallMs:D15}:{Counter:D5}:{DeviceId}");

    public static HlcStamp Parse(string value)
    {
        var parts = value.Split(':');
        if (parts.Length != 3) throw new FormatException("Invalid HLC stamp.");
        return new HlcStamp(
            long.Parse(parts[0], CultureInfo.InvariantCulture),
            uint.Parse(parts[1], CultureInfo.InvariantCulture),
            parts[2]);
    }
}

public sealed class HlcStampJsonConverter : JsonConverter<HlcStamp>
{
    public override HlcStamp Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        Parse(reader.TokenType == JsonTokenType.String ? reader.GetString() : null);

    private static HlcStamp Parse(string? text)
    {
        if (text is null) throw new JsonException("HLC stamp must be a string.");
        try
        {
            return HlcStamp.Parse(text);
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            // Readers only translate JsonException into "corrupt vault"; anything else would escape as a crash.
            throw new JsonException("Invalid HLC stamp.", ex);
        }
    }

    public override void Write(Utf8JsonWriter writer, HlcStamp value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}

public sealed class CustomField
{
    public string Label { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public bool Hidden { get; set; }
    public bool Multiline { get; set; }
}

public sealed class PasswordHistoryEntry
{
    public string Password { get; set; } = string.Empty;
    public HlcStamp ChangedAt { get; set; }
}

public sealed class LoginFields
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public List<string> Urls { get; set; } = new();
    public string? TotpSecret { get; set; }
}

public sealed class SecureNoteFields
{
    public string Body { get; set; } = string.Empty;
}

public sealed class CardFields
{
    public string CardholderName { get; set; } = string.Empty;
    public string Number { get; set; } = string.Empty;
    public string ExpiryMonth { get; set; } = string.Empty;
    public string ExpiryYear { get; set; } = string.Empty;
    public string Cvv { get; set; } = string.Empty;
    public string Brand { get; set; } = string.Empty;
    public string Pin { get; set; } = string.Empty;
}

public sealed class IdentityFields
{
    public string FirstName { get; set; } = string.Empty;
    public string LastName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Phone { get; set; } = string.Empty;
    public string Address { get; set; } = string.Empty;
    public string City { get; set; } = string.Empty;
    public string PostalCode { get; set; } = string.Empty;
    public string Country { get; set; } = string.Empty;
    public string PassportNumber { get; set; } = string.Empty;
    public string NationalId { get; set; } = string.Empty;
}

public sealed class ApiKeyFields
{
    public string KeyName { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string Secret { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
}

public sealed class WifiFields
{
    public string Ssid { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string Security { get; set; } = "WPA2";
    public bool Hidden { get; set; }
}

/// <summary>Everything encrypted inside one item record (docs/03 §3).</summary>
public sealed class ItemPayload
{
    public int Version { get; set; } = 1;
    public string Id { get; set; } = string.Empty;
    public ItemType Type { get; set; }
    public string Title { get; set; } = string.Empty;
    public string? Folder { get; set; }
    public List<string> Tags { get; set; } = new();
    public bool Favorite { get; set; }
    public string? Notes { get; set; }
    public LoginFields? Login { get; set; }
    public SecureNoteFields? SecureNote { get; set; }
    public CardFields? Card { get; set; }
    public IdentityFields? Identity { get; set; }
    public ApiKeyFields? ApiKey { get; set; }
    public WifiFields? Wifi { get; set; }
    public List<CustomField> CustomFields { get; set; } = new();
    public List<PasswordHistoryEntry> History { get; set; } = new();
    public HlcStamp Created { get; set; }
    public HlcStamp Modified { get; set; }
    public HlcStamp? Deleted { get; set; }

    [JsonIgnore]
    public bool IsDeleted => Deleted is not null;

    public ItemPayload Clone() => JsonSerializer.Deserialize(
        JsonSerializer.SerializeToUtf8Bytes(this, ArconJsonContext.Default.ItemPayload),
        ArconJsonContext.Default.ItemPayload)!;

    /// <summary>Short, human-facing identifier used by the encrypted index.</summary>
    public string PrimarySecret() => Type switch
    {
        ItemType.Login => Login?.Password ?? string.Empty,
        ItemType.Card => Card?.Number ?? string.Empty,
        ItemType.ApiKey => ApiKey?.Secret ?? string.Empty,
        ItemType.Wifi => Wifi?.Password ?? string.Empty,
        _ => string.Empty,
    };
}

/// <summary>Encrypted index entry: enough to render and search a list without touching item records.</summary>
public sealed class ItemSummary
{
    public string Id { get; set; } = string.Empty;
    public ItemType Type { get; set; }
    public string Title { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string? Folder { get; set; }
    public List<string> Tags { get; set; } = new();
    public bool Favorite { get; set; }
    public HlcStamp Modified { get; set; }
    public HlcStamp? Deleted { get; set; }

    public static ItemSummary FromPayload(ItemPayload payload) => new()
    {
        Id = payload.Id,
        Type = payload.Type,
        Title = payload.Title,
        Username = payload.Login?.Username ?? string.Empty,
        Url = payload.Login?.Urls.FirstOrDefault() ?? string.Empty,
        Folder = payload.Folder,
        Tags = new List<string>(payload.Tags),
        Favorite = payload.Favorite,
        Modified = payload.Modified,
        Deleted = payload.Deleted,
    };
}

public sealed class IndexPayload
{
    public int Version { get; set; } = 1;
    public List<ItemSummary> Items { get; set; } = new();
}

public sealed class ManifestItemEntry
{
    public string Id { get; set; } = string.Empty;
    public uint Revision { get; set; }
    public string RecordHash { get; set; } = string.Empty;
    public bool Deleted { get; set; }
}

/// <summary>Authenticated manifest: monotonic revision, hash chain and item table (docs/03 §3, §5).</summary>
public sealed class ManifestPayload
{
    public int Version { get; set; } = 1;
    public ulong Revision { get; set; }
    public string? PreviousManifestHash { get; set; }
    public string DeviceId { get; set; } = string.Empty;
    public HlcStamp WrittenAt { get; set; }
    public List<ManifestItemEntry> Items { get; set; } = new();
}

/// <summary>An item as held in memory, with its current record revision (AAD input).</summary>
public sealed class VaultItem
{
    public VaultItem(ItemPayload payload, uint revision = 0, string? recordHash = null)
    {
        Payload = payload;
        Revision = revision;
        RecordHash = recordHash;
    }

    public ItemPayload Payload { get; set; }

    public uint Revision { get; set; }

    public string? RecordHash { get; set; }

    public bool IsDeleted => Payload.IsDeleted;

    public VaultItem Clone() => new(Payload.Clone(), Revision, RecordHash);
}

/// <summary>A decrypted vault: manifest state plus every item payload.</summary>
public sealed class VaultDocument
{
    public ManifestPayload Manifest { get; set; } = new();

    public IndexPayload Index { get; set; } = new();

    public List<VaultItem> Items { get; } = new();

    /// <summary>Hex SHA-256 of the last sealed manifest record; becomes the next manifest's prev hash.</summary>
    public string? SealedManifestHash { get; set; }

    public VaultItem? Find(string id) =>
        Items.FirstOrDefault(i => string.Equals(i.Payload.Id, id, StringComparison.Ordinal));

    /// <summary>
    /// The newest stamp anywhere in the document. A clock must observe it before stamping an edit, otherwise an edit made
    /// after the wall clock went backwards would look older than the value it replaces and lose the next merge.
    /// </summary>
    public HlcStamp LatestStamp()
    {
        var latest = Manifest.WrittenAt;
        foreach (var item in Items)
        {
            if (item.Payload.Modified > latest) latest = item.Payload.Modified;
            if (item.Payload.Deleted is { } deleted && deleted > latest) latest = deleted;
        }

        return latest;
    }

    public IEnumerable<VaultItem> Active => Items.Where(i => !i.IsDeleted);

    public VaultDocument Clone()
    {
        var clone = new VaultDocument
        {
            SealedManifestHash = SealedManifestHash,
            Manifest = new ManifestPayload
            {
                Version = Manifest.Version,
                Revision = Manifest.Revision,
                PreviousManifestHash = Manifest.PreviousManifestHash,
                DeviceId = Manifest.DeviceId,
                WrittenAt = Manifest.WrittenAt,
                Items = Manifest.Items.Select(e => new ManifestItemEntry
                {
                    Id = e.Id,
                    Revision = e.Revision,
                    RecordHash = e.RecordHash,
                    Deleted = e.Deleted,
                }).ToList(),
            },
            Index = new IndexPayload
            {
                Version = Index.Version,
                Items = Index.Items.Select(s => new ItemSummary
                {
                    Id = s.Id,
                    Type = s.Type,
                    Title = s.Title,
                    Username = s.Username,
                    Url = s.Url,
                    Folder = s.Folder,
                    Tags = new List<string>(s.Tags),
                    Favorite = s.Favorite,
                    Modified = s.Modified,
                    Deleted = s.Deleted,
                }).ToList(),
            },
        };
        foreach (var item in Items) clone.Items.Add(item.Clone());
        return clone;
    }
}
