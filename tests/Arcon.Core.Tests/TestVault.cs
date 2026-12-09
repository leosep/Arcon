using Arcon.Core.Crypto;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Core.Tests;

internal static class TestVault
{
    /// <summary>Real provider. Tests use the Argon2id floor so a full create/unlock stays around 100 ms.</summary>
    public static readonly ICryptoProvider Crypto = new BclCryptoProvider();

    public static readonly Argon2Parameters Kdf = Argon2Parameters.Floor;

    public const string Password = "correct horse battery staple 42";

    public static readonly HlcStamp Stamp = new(1_700_000_000_000, 0, "0123456789abcdef");

    public static VaultDocument EmptyDocument() => new()
    {
        Manifest = new ManifestPayload { Version = 1, DeviceId = Stamp.DeviceId, WrittenAt = Stamp },
    };

    public static ItemPayload Login(string title, string password, uint counter = 0, string? id = null) => new()
    {
        Id = id ?? VaultIds.NewItemId(Crypto),
        Type = ItemType.Login,
        Title = title,
        Login = new LoginFields
        {
            Username = title.ToLowerInvariant().Replace(" ", ".", StringComparison.Ordinal) + "@example.com",
            Password = password,
            Urls = new List<string> { "https://example.com" },
        },
        Tags = new List<string> { "test" },
        Created = Stamp with { Counter = counter },
        Modified = Stamp with { Counter = counter },
    };

    public static VaultDocument Document(params ItemPayload[] payloads)
    {
        var document = EmptyDocument();
        foreach (var payload in payloads) document.Items.Add(new VaultItem(payload));
        return document;
    }

    public static byte[] Seal(VaultHeader header, VaultKeySet keys, VaultDocument document, HlcStamp? writtenAt = null) =>
        VaultContainer.Write(Crypto, header, keys, document, writtenAt ?? Stamp);
}
