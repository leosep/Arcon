using System.Security.Cryptography;
using System.Text.Json;

namespace Arcon.Sync;

/// <summary>
/// Non-secret but tamper-sensitive per-device sync state: the last verified remote revision/hash (rollback protection),
/// the remote ETag and this device's id. It is only written through the secure metadata store and only after a
/// successful, verified sync, so an attacker who can edit app files cannot lower <see cref="LastRevision"/>.
/// </summary>
public sealed class SyncState
{
    public int Version { get; set; } = 1;

    public string? VaultId { get; set; }

    public ulong LastRevision { get; set; }

    public string? LastManifestHash { get; set; }

    public string? LastETag { get; set; }

    public string? DeviceId { get; set; }

    public DateTimeOffset? LastSyncedAt { get; set; }

    internal void Validate(string expectedVaultId)
    {
        if (Version != 1) throw new TokenStoreException("The stored sync state has an unsupported version.");
        if (!string.Equals(VaultId, expectedVaultId, StringComparison.Ordinal))
        {
            throw new TokenStoreException("The stored sync state belongs to a different vault. Refusing to trust it.");
        }

        if (LastManifestHash is not null && !IsHex64(LastManifestHash))
        {
            throw new TokenStoreException("The stored sync state has a malformed manifest hash.");
        }

        if (DeviceId is not null && !Arcon.Core.Vault.VaultIds.IsValidDeviceId(DeviceId))
        {
            throw new TokenStoreException("The stored sync state has a malformed device id.");
        }
    }

    internal static bool IsHex64(string value) =>
        value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}

/// <summary>Secure per-(provider, vault) metadata storage used for <see cref="SyncState"/>.</summary>
public interface ISyncStateStore
{
    Task<SyncState?> LoadAsync(string providerId, string vaultId, CancellationToken cancellationToken = default);

    Task SaveAsync(string providerId, string vaultId, SyncState state, CancellationToken cancellationToken = default);

    Task DeleteAsync(string providerId, string vaultId, CancellationToken cancellationToken = default);
}

/// <summary>In-memory state store for tests and for a session that must not persist state.</summary>
public sealed class InMemorySyncStateStore : ISyncStateStore
{
    private readonly Dictionary<(string Provider, string Vault), SyncState> _states = new();
    private readonly object _gate = new();

    public int SaveCount { get; private set; }

    public Task<SyncState?> LoadAsync(string providerId, string vaultId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentException.ThrowIfNullOrEmpty(vaultId);
        lock (_gate)
        {
            return Task.FromResult(_states.TryGetValue((providerId, vaultId), out var state) ? Clone(state) : null);
        }
    }

    public Task SaveAsync(string providerId, string vaultId, SyncState state, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentException.ThrowIfNullOrEmpty(vaultId);
        ArgumentNullException.ThrowIfNull(state);
        state.Validate(vaultId);
        lock (_gate)
        {
            SaveCount++;
            _states[(providerId, vaultId)] = Clone(state);
        }

        return Task.CompletedTask;
    }

    public Task DeleteAsync(string providerId, string vaultId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            _states.Remove((providerId, vaultId));
        }

        return Task.CompletedTask;
    }

    internal static SyncState Clone(SyncState state) => new()
    {
        Version = state.Version,
        VaultId = state.VaultId,
        LastRevision = state.LastRevision,
        LastManifestHash = state.LastManifestHash,
        LastETag = state.LastETag,
        DeviceId = state.DeviceId,
        LastSyncedAt = state.LastSyncedAt,
    };
}

/// <summary>
/// Creates the namespace used for the sync state inside <see cref="ITokenStore"/>. Every character must survive
/// <c>WindowsDpapiTokenStore.ValidateKeyPart</c> (letters, digits, '-', '_' and '.'), otherwise the composed store throws
/// on every call and rollback protection silently disappears.
/// </summary>
public static class SyncStateKey
{
    public const string ProviderPrefix = "syncstate.";

    /// <summary>Provider id used as the token-store key for a vault's sync state.</summary>
    public static string For(string providerId) => ProviderPrefix + providerId;
}

/// <summary>
/// Stores <see cref="SyncState"/> as an opaque blob in <see cref="ITokenStore"/> (DPAPI on Windows), under a reserved
/// key namespace so it can never overwrite an OAuth token for the same provider.
/// </summary>
public sealed class TokenStoreSyncStateStore : ISyncStateStore
{
    private readonly ITokenStore _tokens;

    public TokenStoreSyncStateStore(ITokenStore tokens)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        _tokens = tokens;
    }

    public async Task<SyncState?> LoadAsync(string providerId, string vaultId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentException.ThrowIfNullOrEmpty(vaultId);

        var bytes = await _tokens.LoadAsync(SyncStateKey.For(providerId), vaultId, cancellationToken).ConfigureAwait(false);
        if (bytes is null) return null;

        try
        {
            var state = JsonSerializer.Deserialize(bytes, SyncJsonContext.Default.SyncState)
                        ?? throw new TokenStoreException("The stored sync state is empty.");
            state.Validate(vaultId);
            return state;
        }
        catch (JsonException ex)
        {
            throw new TokenStoreException("The stored sync state is corrupt. The next sync will start from scratch.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async Task SaveAsync(string providerId, string vaultId, SyncState state, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentException.ThrowIfNullOrEmpty(vaultId);
        ArgumentNullException.ThrowIfNull(state);
        state.Validate(vaultId);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, SyncJsonContext.Default.SyncState);
        try
        {
            await _tokens.SaveAsync(SyncStateKey.For(providerId), vaultId, bytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public Task DeleteAsync(string providerId, string vaultId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentException.ThrowIfNullOrEmpty(vaultId);
        return _tokens.DeleteAsync(SyncStateKey.For(providerId), vaultId, cancellationToken);
    }
}
