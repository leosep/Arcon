using System.Text.Json.Serialization;
using Arcon.Sync.OAuth;

namespace Arcon.Sync;

/// <summary>Source-generated JSON for sync state and OAuth messages (AOT/trim safe, no reflection).</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(OAuthTokens))]
[JsonSerializable(typeof(TokenEndpointResponse))]
[JsonSerializable(typeof(SyncState))]
internal sealed partial class SyncJsonContext : JsonSerializerContext;
