using System.Text;
using System.Text.Json;
using Arcon.Sync.OAuth;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

public sealed class TokenStoreTests : IDisposable
{
    private const string ProviderId = "fake";
    private const string VaultId = "00112233445566778899aabbccddeeff";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "arcon-sync-token-tests-" + Guid.NewGuid().ToString("N"));

    public TokenStoreTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: temp directories only.
        }
    }

    [Fact]
    public async Task InMemoryTokenStore_RoundTripsAndCopiesBlobs()
    {
        var store = new InMemoryTokenStore();
        var payload = Encoding.UTF8.GetBytes("opaque-blob");
        await store.SaveAsync(ProviderId, VaultId, payload);

        var loaded = await store.LoadAsync(ProviderId, VaultId);
        loaded.Should().Equal(payload);

        payload[0] = (byte)'X';
        (await store.LoadAsync(ProviderId, VaultId))![0].Should().NotBe((byte)'X', "the store must own its copy");

        (await store.LoadAsync(ProviderId, null)).Should().BeNull();
        await store.DeleteAsync(ProviderId, VaultId);
        store.Contains(ProviderId, VaultId).Should().BeFalse();
    }

    [Fact]
    public async Task NullTokenStore_RefusesToPersist()
    {
        var store = new NullTokenStore();
        var act = () => store.SaveAsync(ProviderId, VaultId, Encoding.UTF8.GetBytes("token"));
        await act.Should().ThrowAsync<NotSupportedException>("a token must never be written in plain files");
        (await store.LoadAsync(ProviderId, VaultId)).Should().BeNull();
    }

    [Fact]
    public async Task OAuthTokenStore_SerializesTokensForTheStore()
    {
        var store = new InMemoryTokenStore();
        var expires = new DateTimeOffset(2026, 1, 1, 13, 0, 0, TimeSpan.Zero);
        var tokens = new OAuthTokens
        {
            AccessToken = "access-token",
            RefreshToken = "refresh-token",
            TokenType = "Bearer",
            ExpiresAt = expires,
            Scope = "drive.appdata",
        };

        await store.SaveTokensAsync(ProviderId, VaultId, tokens);
        var loaded = await store.LoadTokensAsync(ProviderId, VaultId);

        loaded.Should().NotBeNull();
        loaded!.AccessToken.Should().Be("access-token");
        loaded.RefreshToken.Should().Be("refresh-token");
        loaded.ExpiresAt.Should().Be(expires);
        loaded.Scope.Should().Be("drive.appdata");
    }

    [Fact]
    public async Task OAuthTokenStore_RejectsCorruptBlob()
    {
        var store = new InMemoryTokenStore();
        await store.SaveAsync(ProviderId, VaultId, Encoding.UTF8.GetBytes("not json"));

        var act = () => store.LoadTokensAsync(ProviderId, VaultId);
        await act.Should().ThrowAsync<TokenStoreException>();
    }

    [Theory]
    [InlineData("../escape")]
    [InlineData("has/slash")]
    [InlineData("has space")]
    [InlineData("")]
    public async Task WindowsDpapiTokenStore_RejectsUnsafeKeys(string providerId)
    {
        if (!OperatingSystem.IsWindows()) return;
        var store = new WindowsDpapiTokenStore(_directory);

        var threw = false;
        try
        {
            await store.SaveAsync(providerId, null, Encoding.UTF8.GetBytes("x"));
        }
        catch (ArgumentException)
        {
            threw = true;
        }

        threw.Should().BeTrue();
        Directory.GetFiles(_directory).Should().BeEmpty();
    }

    [Fact]
    public async Task WindowsDpapiTokenStore_NeverWritesTheTokenInPlaintext()
    {
        if (!OperatingSystem.IsWindows()) return;

        const string accessMarker = "ACCESS-TOKEN-MARKER-1234567890";
        const string refreshMarker = "REFRESH-TOKEN-MARKER-0987654321";
        var store = new WindowsDpapiTokenStore(_directory);
        await store.SaveTokensAsync(
            ProviderId,
            VaultId,
            new OAuthTokens { AccessToken = accessMarker, RefreshToken = refreshMarker });

        var files = Directory.GetFiles(_directory);
        files.Should().ContainSingle("one file per provider/vault");
        var raw = Encoding.UTF8.GetString(await File.ReadAllBytesAsync(files[0]));
        raw.Should().NotContain(accessMarker).And.NotContain(refreshMarker);
        raw.Should().NotContain("ACCESS-TOKEN", "DPAPI output must not expose even a fragment of the token");

        var loaded = await store.LoadTokensAsync(ProviderId, VaultId);
        loaded!.AccessToken.Should().Be(accessMarker);
        loaded.RefreshToken.Should().Be(refreshMarker);
    }

    [Fact]
    public async Task WindowsDpapiTokenStore_DeleteRemovesTheFile()
    {
        if (!OperatingSystem.IsWindows()) return;
        var store = new WindowsDpapiTokenStore(_directory);
        await store.SaveAsync(ProviderId, VaultId, Encoding.UTF8.GetBytes("blob"));
        Directory.GetFiles(_directory).Should().ContainSingle();

        await store.DeleteAsync(ProviderId, VaultId);
        Directory.GetFiles(_directory).Should().BeEmpty();
        (await store.LoadAsync(ProviderId, VaultId)).Should().BeNull();
    }

    [Fact]
    public async Task SyncStateStore_RoundTripsAndRefusesAnotherVault()
    {
        var tokens = new InMemoryTokenStore();
        var store = new TokenStoreSyncStateStore(tokens);
        var state = new SyncState
        {
            VaultId = VaultId,
            LastRevision = 7,
            LastManifestHash = new string('a', 64),
            LastETag = "etag-7",
            DeviceId = "0123456789abcdef",
            LastSyncedAt = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero),
        };

        await store.SaveAsync(ProviderId, VaultId, state);
        var loaded = await store.LoadAsync(ProviderId, VaultId);
        loaded!.LastRevision.Should().Be(7);
        loaded.LastManifestHash.Should().Be(new string('a', 64));
        loaded.LastETag.Should().Be("etag-7");

        var wrongVault = await store.LoadAsync(ProviderId, "ffffffffffffffffffffffffffffffff");
        wrongVault.Should().BeNull("state is scoped to one vault");

        await store.DeleteAsync(ProviderId, VaultId);
        (await store.LoadAsync(ProviderId, VaultId)).Should().BeNull();
    }

    [Fact]
    public async Task SyncStateStore_RejectsStateCopiedFromAnotherVault()
    {
        var tokens = new InMemoryTokenStore();
        var store = new TokenStoreSyncStateStore(tokens);
        await tokens.SaveAsync(
            SyncStateKey.For(ProviderId),
            VaultId,
            JsonSerializer.SerializeToUtf8Bytes(new SyncState
            {
                VaultId = "ffffffffffffffffffffffffffffffff",
                LastRevision = 99,
                LastManifestHash = new string('b', 64),
            }));

        var act = () => store.LoadAsync(ProviderId, VaultId);
        await act.Should().ThrowAsync<TokenStoreException>();
    }

    [Fact]
    public async Task SyncStateStore_RejectsTamperedState()
    {
        var tokens = new InMemoryTokenStore();
        var store = new TokenStoreSyncStateStore(tokens);
        var tampered = JsonSerializer.SerializeToUtf8Bytes(new SyncState
        {
            VaultId = VaultId,
            LastRevision = 1,
            LastManifestHash = "not-a-hash",
        });
        await tokens.SaveAsync(SyncStateKey.For(ProviderId), VaultId, tampered);

        var act = () => store.LoadAsync(ProviderId, VaultId);
        await act.Should().ThrowAsync<TokenStoreException>();
    }

    [Fact]
    public async Task SyncStateStore_UsesAReservedKeySpace()
    {
        var tokens = new InMemoryTokenStore();
        await new TokenStoreSyncStateStore(tokens).SaveAsync(ProviderId, VaultId, new SyncState { VaultId = VaultId });

        tokens.Contains(SyncStateKey.For(ProviderId), VaultId).Should().BeTrue();
        tokens.Contains(ProviderId, VaultId).Should().BeFalse("the state must not overwrite an OAuth token");
    }

    [Fact]
    public void SyncStateKey_IsLegalForTheWindowsTokenStoreWhitelist()
    {
        // Regression for the composition bug: ':' made WindowsDpapiTokenStore reject every state key, so the rollback
        // marker could never be written on the only platform with a real store.
        var key = SyncStateKey.For(ProviderId);
        key.Length.Should().BeLessThanOrEqualTo(64);
        key.Should().MatchRegex("^[A-Za-z0-9._-]+$");
    }

    [Fact]
    public async Task TokenStoreSyncStateStore_RoundTripsOverTheRealDpapiStore()
    {
        if (!OperatingSystem.IsWindows()) return;

        // The shipped composition, not a fake: this used to throw ArgumentException on the ':' in the key.
        var stateStore = new TokenStoreSyncStateStore(new WindowsDpapiTokenStore(_directory));
        var state = new SyncState
        {
            VaultId = VaultId,
            LastRevision = 9,
            LastManifestHash = new string('c', 64),
            LastETag = "etag-9",
            DeviceId = "0123456789abcdef",
            LastSyncedAt = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero),
        };

        await stateStore.SaveAsync(ProviderId, VaultId, state);
        Directory.GetFiles(_directory).Should().ContainSingle("the state is one protected blob");

        var loaded = await stateStore.LoadAsync(ProviderId, VaultId);
        loaded.Should().NotBeNull();
        loaded!.LastRevision.Should().Be(9);
        loaded.LastManifestHash.Should().Be(new string('c', 64));
        loaded.LastETag.Should().Be("etag-9");
        loaded.DeviceId.Should().Be("0123456789abcdef");

        await stateStore.DeleteAsync(ProviderId, VaultId);
        (await stateStore.LoadAsync(ProviderId, VaultId)).Should().BeNull("a deleted state file means no marker");
        Directory.GetFiles(_directory).Should().BeEmpty();
    }
}

