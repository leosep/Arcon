using System.Collections.Concurrent;
using System.Security.Cryptography;
using Arcon.Core;

namespace Arcon.Sync;

/// <summary>
/// Storage for OAuth tokens and other sync secrets (docs/02 T9, AGENTS.md rule 9). Values are opaque, already-protected
/// blobs: implementations must write them only to OS secure storage (DPAPI here; Keychain/Keystore in the platform
/// heads) and must never interpret, log or expose them. The vault id scopes a token to one vault (null = provider-wide).
/// </summary>
public interface ITokenStore
{
    Task SaveAsync(string providerId, string? vaultId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default);

    Task<byte[]?> LoadAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default);

    Task DeleteAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default);
}

/// <summary>Fail-closed token/state storage error. Messages never contain the protected value.</summary>
public sealed class TokenStoreException : ArconException
{
    public TokenStoreException(string message) : base(message)
    {
    }

    public TokenStoreException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>
/// Test-only store that keeps blobs in memory only. It is <c>internal</c> on purpose: it must not be reachable from a
/// production composition root, where tokens have to survive a restart through the OS keystore. The test project sees it
/// through <c>InternalsVisibleTo</c>.
/// </summary>
internal sealed class InMemoryTokenStore : ITokenStore
{
    private readonly ConcurrentDictionary<(string Provider, string? Vault), byte[]> _values = new();

    public Task SaveAsync(string providerId, string? vaultId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        if (_values.TryRemove((providerId, vaultId), out var replaced)) CryptographicOperations.ZeroMemory(replaced);
        _values[(providerId, vaultId)] = payload.ToArray();
        return Task.CompletedTask;
    }

    public Task<byte[]?> LoadAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        return Task.FromResult(_values.TryGetValue((providerId, vaultId), out var value) ? value.ToArray() : null);
    }

    public Task DeleteAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        if (_values.TryRemove((providerId, vaultId), out var removed)) CryptographicOperations.ZeroMemory(removed);
        return Task.CompletedTask;
    }

    public bool Contains(string providerId, string? vaultId) => _values.ContainsKey((providerId, vaultId));

    public int Count => _values.Count;
}

/// <summary>
/// Used where no OS-protected store exists yet. It deliberately fails closed on save instead of writing tokens to a
/// plain file (AGENTS.md rule 9): a provider wired to this store cannot persist a refresh token and must ask the user to
/// sign in again after the access token expires.
/// </summary>
public sealed class NullTokenStore : ITokenStore
{
    public Task SaveAsync(string providerId, string? vaultId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("This platform has no OS-protected token store; refusing to persist a token in plain files.");

    public Task<byte[]?> LoadAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default) =>
        Task.FromResult<byte[]?>(null);

    public Task DeleteAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default) =>
        Task.CompletedTask;
}
