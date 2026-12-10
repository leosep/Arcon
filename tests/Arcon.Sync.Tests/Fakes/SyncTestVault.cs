using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>
/// A real vault container on disk plus the keys that open it, so the sync engine is exercised against genuine
/// ciphertext. Vault creation uses the Argon2id floor (~100 ms), which is why tests create one vault and reuse it
/// across several syncs. Every test writes only inside its own temp directory.
/// </summary>
internal sealed class SyncTestVault : IDisposable
{
    internal static readonly ICryptoProvider Crypto = new BclCryptoProvider();

    /// <summary>Master password used to create the vault; only ever passed as a span.</summary>
    internal const string Password = "correct horse battery staple 42";

    internal const string DeviceId = "0123456789abcdef";
    internal const string PeerDeviceId = "fedcba9876543210";
    internal const long BaseWallMs = 1_700_000_000_000;

    private readonly string _directory;

    private SyncTestVault(string directory, VaultHeader header, VaultKeySet keys, byte[] secretKey)
    {
        _directory = directory;
        Header = header;
        Keys = keys;
        SecretKeyBytes = secretKey;
    }

    public VaultHeader Header { get; }

    public VaultKeySet Keys { get; }

    /// <summary>The 128-bit Secret Key, kept only so breach drills can prove it is required.</summary>
    public byte[] SecretKeyBytes { get; }

    public string Path => System.IO.Path.Combine(_directory, "vault.arc");

    public static SyncTestVault Create(params ItemPayload[] items)
    {
        var directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "arcon-sync-engine-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        var created = VaultFactory.Create(Crypto, Password, Argon2Parameters.Floor, useSecretKey: true);
        var secretKey = created.TakeSecretKey();
        byte[] secretBytes;
        try
        {
            secretBytes = secretKey?.Bytes.ToArray() ?? throw new InvalidOperationException("The test vault needs a Secret Key.");
        }
        finally
        {
            secretKey?.Dispose();
        }

        var document = new VaultDocument
        {
            Manifest = new ManifestPayload { Version = 1, DeviceId = DeviceId, WrittenAt = Stamp(BaseWallMs) },
        };
        foreach (var item in items) document.Items.Add(new VaultItem(item));

        var vault = new SyncTestVault(directory, created.Header, created.Keys, secretBytes);
        vault.SaveLocal(Seal(created.Header, created.Keys, document, BaseWallMs));
        return vault;
    }

    /// <summary>A login item with deterministic metadata; the id may be reused across peer copies.</summary>
    public static ItemPayload Login(string title, string password, long wallMs, string? id = null, string deviceId = DeviceId) => new()
    {
        Id = id ?? VaultIds.NewItemId(Crypto),
        Type = ItemType.Login,
        Title = title,
        Login = new LoginFields
        {
            Username = title.ToLowerInvariant() + "@example.com",
            Password = password,
            Urls = new List<string> { "https://example.com" },
        },
        Created = Stamp(wallMs, deviceId: deviceId),
        Modified = Stamp(wallMs, deviceId: deviceId),
    };

    public static HlcStamp Stamp(long wallMs, uint counter = 0, string deviceId = DeviceId) => new(wallMs, counter, deviceId);

    public static byte[] Seal(VaultHeader header, VaultKeySet keys, VaultDocument document, long wallMs, string deviceId = DeviceId) =>
        VaultContainer.Write(Crypto, header, keys, document, Stamp(wallMs, deviceId: deviceId));

    public byte[] ReadLocal() => File.ReadAllBytes(Path);

    public void SaveLocal(byte[] bytes) => File.WriteAllBytes(Path, bytes);

    /// <summary>Decrypts whatever is on disk right now, validating the full container.</summary>
    public VaultDocument OpenLocal() => VaultContainer.Open(Crypto, ReadLocal(), Keys, Header);

    /// <summary>Applies one edit to the local vault and seals it as a new revision (a normal local save).</summary>
    public VaultDocument EditLocal(Action<VaultDocument> mutate, long wallMs, string deviceId = DeviceId)
    {
        var document = OpenLocal();
        mutate(document);
        SaveLocal(Seal(Header, Keys, document, wallMs, deviceId));
        return document;
    }

    /// <summary>What another device holding the same vault key would produce.</summary>
    public byte[] SealPeer(VaultDocument document, long wallMs) => Seal(Header, Keys, document, wallMs, PeerDeviceId);

    public void Dispose()
    {
        Keys.Dispose();
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(SecretKeyBytes);
        try
        {
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // Temp directories only; best effort.
        }
    }
}
