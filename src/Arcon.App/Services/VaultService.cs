using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Session;
using Arcon.Storage;

namespace Arcon.App.Services;

/// <summary>
/// UI-facing facade over <see cref="VaultRepository"/>: owns the unlocked session, translates between
/// UI strings and key material and guarantees the session is zeroed on lock.
/// </summary>
public sealed class VaultService : IDisposable
{
    private readonly VaultRepository _repository;
    private readonly ICryptoProvider _crypto;
    private readonly object _gate = new();

    public VaultService(VaultRepository repository, ICryptoProvider crypto)
    {
        _repository = repository;
        _crypto = crypto;
    }

    public UnlockedVault? Current { get; private set; }

    public bool IsUnlocked => Current is not null;

    public string VaultDirectory => _repository.Directory;

    public string VaultFilePath => Path.Combine(_repository.Directory, VaultRepository.VaultFileName);

    public string? VaultIdHex => Current?.Header.VaultIdHex;

    public bool RequiresSecretKey { get; private set; }

    public Task<VaultProbe> ProbeAsync(CancellationToken cancellationToken = default) =>
        _repository.ProbeAsync(cancellationToken);

    /// <summary>Creates a vault, unlocks it and returns its Secret Key (or null when the user opted out).</summary>
    public async Task<(SecretKey? SecretKey, string VaultId)> CreateAsync(
        string masterPassword,
        bool useSecretKey,
        Argon2Parameters parameters,
        CancellationToken cancellationToken = default)
    {
        var secretKey = await _repository.CreateAsync(masterPassword.AsMemory(), parameters, useSecretKey, cancellationToken)
            .ConfigureAwait(false);

        try
        {
            var vault = await _repository
                .UnlockAsync(masterPassword.AsMemory(), secretKey?.Bytes.ToArray() ?? ReadOnlyMemory<byte>.Empty, cancellationToken)
                .ConfigureAwait(false);

            lock (_gate)
            {
                Current?.Dispose();
                Current = vault;
                RequiresSecretKey = vault.Header.SecretKeyEnabled;
            }

            return (secretKey, vault.Header.VaultIdHex);
        }
        catch
        {
            secretKey?.Dispose();
            throw;
        }
    }

    public async Task UnlockAsync(string masterPassword, string? secretKeyText, CancellationToken cancellationToken = default)
    {
        SecretKey? parsed = null;
        try
        {
            var secretKeyBytes = ReadOnlyMemory<byte>.Empty;
            if (!string.IsNullOrWhiteSpace(secretKeyText))
            {
                parsed = SecretKey.Parse(secretKeyText);
                secretKeyBytes = parsed.Bytes.ToArray();
            }

            var vault = await _repository.UnlockAsync(masterPassword.AsMemory(), secretKeyBytes, cancellationToken)
                .ConfigureAwait(false);

            lock (_gate)
            {
                Current?.Dispose();
                Current = vault;
                RequiresSecretKey = vault.Header.SecretKeyEnabled;
            }
        }
        finally
        {
            parsed?.Dispose();
        }
    }

    /// <summary>Opens the vault with a Vault Key that the keystore already unwrapped (quick unlock, docs/03 §6).</summary>
    public async Task UnlockWithVaultKeyAsync(SecureBuffer vaultKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vaultKey);

        var copy = vaultKey.ReadOnlySpan.ToArray();
        try
        {
            var vault = await _repository.UnlockWithVaultKeyAsync(copy, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                Current?.Dispose();
                Current = vault;
                RequiresSecretKey = vault.Header.SecretKeyEnabled;
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// Re-authenticates the master password (and Secret Key) against the open vault's header, without touching the
    /// session. Used to require a fresh confirmation before enabling quick unlock. Throws on wrong credentials.
    /// </summary>
    public async Task VerifyMasterPasswordAsync(
        string masterPassword,
        string? secretKeyText,
        CancellationToken cancellationToken = default)
    {
        var header = (Current ?? throw new InvalidOperationException("The vault is locked.")).Header;
        SecretKey? parsed = null;
        byte[]? secretKey = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(secretKeyText))
            {
                parsed = SecretKey.Parse(secretKeyText);
                secretKey = parsed.Bytes.ToArray();
            }

            var password = masterPassword.AsMemory();
            var key = secretKey ?? Array.Empty<byte>();

            // Argon2id is deliberately expensive: keep it off the UI thread.
            await Task.Run(() => _repository.VerifyCredentials(header, password, key), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (secretKey is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(secretKey);
            parsed?.Dispose();
        }
    }

    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        var vault = Current ?? throw new InvalidOperationException("The vault is locked.");
        await _repository.SaveAsync(vault, cancellationToken).ConfigureAwait(false);
    }

    public void Lock()
    {
        lock (_gate)
        {
            Current?.Dispose();
            Current = null;
        }
    }

    public ItemPayload AddItem(ItemPayload payload) =>
        (Current ?? throw new InvalidOperationException("The vault is locked.")).AddItem(payload);

    public void UpdateItem(string itemId, Action<ItemPayload> edit) =>
        (Current ?? throw new InvalidOperationException("The vault is locked.")).UpdateItem(itemId, edit);

    public void DeleteItem(string itemId) =>
        (Current ?? throw new InvalidOperationException("The vault is locked.")).DeleteItem(itemId);

    public void RestoreItem(string itemId) =>
        (Current ?? throw new InvalidOperationException("The vault is locked.")).RestoreItem(itemId);

    public async Task ChangeMasterPasswordAsync(
        string currentPassword,
        string? currentSecretKeyText,
        string newPassword,
        bool useSecretKey,
        Argon2Parameters parameters,
        CancellationToken cancellationToken = default)
    {
        var vault = Current ?? throw new InvalidOperationException("The vault is locked.");
        SecretKey? parsed = null;
        try
        {
            var currentSecretKey = ReadOnlyMemory<byte>.Empty;
            if (!string.IsNullOrWhiteSpace(currentSecretKeyText))
            {
                parsed = SecretKey.Parse(currentSecretKeyText);
                currentSecretKey = parsed.Bytes.ToArray();
            }

            await _repository.ChangeMasterPasswordAsync(
                vault,
                currentPassword.AsMemory(),
                currentSecretKey,
                newPassword.AsMemory(),
                parameters,
                useSecretKey,
                cancellationToken).ConfigureAwait(false);
            RequiresSecretKey = vault.Header.SecretKeyEnabled;
        }
        finally
        {
            parsed?.Dispose();
        }
    }

    public IReadOnlyList<string> ListBackups() => _repository.ListBackups();

    public Task<VaultDocument> ReadBackupAsync(int index, string password, string? secretKeyText, CancellationToken cancellationToken = default)
    {
        SecretKey? parsed = null;
        try
        {
            var secretKeyBytes = ReadOnlyMemory<byte>.Empty;
            if (!string.IsNullOrWhiteSpace(secretKeyText))
            {
                parsed = SecretKey.Parse(secretKeyText);
                secretKeyBytes = parsed.Bytes.ToArray();
            }

            return _repository.ReadBackupAsync(index, password.AsMemory(), secretKeyBytes, cancellationToken);
        }
        finally
        {
            parsed?.Dispose();
        }
    }

    public ICryptoProvider Crypto => _crypto;

    public void Dispose() => Lock();
}
