using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using Arcon.Sync.OAuth;

namespace Arcon.Sync;

/// <summary>
/// Windows token store: DPAPI (<see cref="DataProtectionScope.CurrentUser"/>) with one atomically written file per
/// provider/vault. The directory is injected so tests never touch the real app data folder. Only the current Windows
/// user can decrypt the blobs; the file names carry no secret.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDpapiTokenStore : ITokenStore
{
    /// <summary>Domain separation for DPAPI; changing it makes existing tokens unreadable (users re-authenticate).</summary>
    private static readonly byte[] Entropy = "arc/oauth-token/v1"u8.ToArray();

    private readonly string _directory;
    private readonly Arcon.Core.Abstractions.ISecureFileStore _store;

    public WindowsDpapiTokenStore(string directory, Arcon.Core.Abstractions.ISecureFileStore? store = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The DPAPI token store is only available on Windows.");
        }

        _directory = Path.GetFullPath(directory);
        _store = store ?? new Arcon.Storage.LocalFileStore();
    }

    public string DirectoryPath => _directory;

    public async Task SaveAsync(string providerId, string? vaultId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        System.IO.Directory.CreateDirectory(_directory);
        var plain = payload.ToArray();
        byte[] protectedBytes;
        try
        {
            protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
        }
        finally
        {
            // DPAPI leaves this ordinary copy of the token JSON behind; zero it (AGENTS.md rule 3).
            CryptographicOperations.ZeroMemory(plain);
        }

        try
        {
            await _store.WriteAtomicAsync(PathFor(providerId, vaultId), protectedBytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }

    public async Task<byte[]?> LoadAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default)
    {
        var path = PathFor(providerId, vaultId);
        var protectedBytes = await _store.ReadAsync(path, cancellationToken).ConfigureAwait(false);
        if (protectedBytes is null) return null;

        try
        {
            return ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new TokenStoreException(
                "The stored token cannot be read by this Windows user (it was protected for another user or is corrupt). Sign in again.",
                ex);
        }
    }

    public Task DeleteAsync(string providerId, string? vaultId, CancellationToken cancellationToken = default) =>
        _store.SecureDeleteAsync(PathFor(providerId, vaultId), cancellationToken);

    /// <summary>Maps a provider/vault pair to a file name. Both parts are whitelisted, so no path can escape the folder.</summary>
    internal string PathFor(string providerId, string? vaultId)
    {
        ValidateKeyPart(providerId, nameof(providerId));
        var name = providerId;
        if (vaultId is not null)
        {
            ValidateKeyPart(vaultId, nameof(vaultId));
            name += "-" + vaultId;
        }

        var path = Path.GetFullPath(Path.Combine(_directory, name + ".tok"));
        var root = _directory.EndsWith(Path.DirectorySeparatorChar) ? _directory : _directory + Path.DirectorySeparatorChar;
        if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The token file would be outside the token directory.", nameof(providerId));
        }

        return path;
    }

    private static void ValidateKeyPart(string value, string parameterName)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            throw new ArgumentException("Token store keys must be 1-64 characters.", parameterName);
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
            {
                throw new ArgumentException("Token store keys may only contain letters, digits, '-', '_' and '.'.", parameterName);
            }
        }
    }
}

/// <summary>Serializes <see cref="OAuthTokens"/> into the token store as one protected blob (no plaintext files).</summary>
public static class OAuthTokenStore
{
    public static async Task SaveTokensAsync(
        this ITokenStore store,
        string providerId,
        string? vaultId,
        OAuthTokens tokens,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(tokens);
        var json = JsonSerializer.SerializeToUtf8Bytes(tokens, SyncJsonContext.Default.OAuthTokens);
        try
        {
            await store.SaveAsync(providerId, vaultId, json, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    public static async Task<OAuthTokens?> LoadTokensAsync(
        this ITokenStore store,
        string providerId,
        string? vaultId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        var bytes = await store.LoadAsync(providerId, vaultId, cancellationToken).ConfigureAwait(false);
        if (bytes is null) return null;

        try
        {
            var tokens = JsonSerializer.Deserialize(bytes, SyncJsonContext.Default.OAuthTokens);
            if (tokens is null || string.IsNullOrEmpty(tokens.AccessToken))
            {
                throw new TokenStoreException("The stored OAuth token is empty. Sign in again.");
            }

            return tokens;
        }
        catch (JsonException ex)
        {
            throw new TokenStoreException("The stored OAuth token is corrupt. Sign in again.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}


