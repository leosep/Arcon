using System.Text.Json.Serialization;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Core;

/// <summary>Source-generated JSON: AOT/trim safe and no reflection at runtime (docs/01 §1).</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(ItemPayload))]
[JsonSerializable(typeof(IndexPayload))]
[JsonSerializable(typeof(ManifestPayload))]
internal sealed partial class ArconJsonContext : JsonSerializerContext;
