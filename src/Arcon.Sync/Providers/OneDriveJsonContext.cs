using System.Text.Json.Serialization;

namespace Arcon.Sync.Providers;

/// <summary>One Graph <c>driveItem</c>. Only the fields the provider needs are mapped (docs/04 §2).</summary>
internal sealed class OneDriveItem
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("eTag")]
    public string? ETag { get; set; }

    [JsonPropertyName("size")]
    public long? Size { get; set; }

    [JsonPropertyName("lastModifiedDateTime")]
    public DateTimeOffset? LastModifiedDateTime { get; set; }

    [JsonPropertyName("folder")]
    public OneDriveFacet? Folder { get; set; }
}

/// <summary>An empty facet: Graph sends <c>"folder": {"childCount": 0}</c> for folders and nothing for files.</summary>
internal sealed class OneDriveFacet
{
    [JsonPropertyName("childCount")]
    public int? ChildCount { get; set; }
}

/// <summary>A <c>driveItemCollection</c> page.</summary>
internal sealed class OneDriveItemList
{
    [JsonPropertyName("value")]
    public List<OneDriveItem>? Value { get; set; }

    [JsonPropertyName("@odata.nextLink")]
    public string? NextLink { get; set; }
}

/// <summary>
/// What is persisted through <see cref="ITokenStore"/>. Only the refresh token: an access token is short-lived and is
/// re-derived on every start, so it never has to be written anywhere (AGENTS.md rule 9).
/// </summary>
internal sealed class OneDriveStoredToken
{
    [JsonPropertyName("refreshToken")]
    public string? RefreshToken { get; set; }
}

/// <summary>Source-generated JSON for the one provider that exists today (AOT/trim safe, no reflection).</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(OneDriveItem))]
[JsonSerializable(typeof(OneDriveItemList))]
[JsonSerializable(typeof(OneDriveStoredToken))]
internal sealed partial class OneDriveJsonContext : JsonSerializerContext;
