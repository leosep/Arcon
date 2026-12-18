using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Session;
using Arcon.Core.Vault;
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
    private readonly SemaphoreSlim _changeGate = new(1, 1);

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

        var createdSecretKey = secretKey?.Bytes.ToArray() ?? Array.Empty<byte>();
        try
        {
            var vault = await _repository
                .UnlockAsync(masterPassword.AsMemory(), createdSecretKey, cancellationToken)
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
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(createdSecretKey);
        }
    }

    public async Task UnlockAsync(string masterPassword, string? secretKeyText, CancellationToken cancellationToken = default)
    {
        SecretKey? parsed = null;
        var secretKeyBytes = Array.Empty<byte>();
        try
        {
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
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secretKeyBytes);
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

    /// <summary>
    /// Applies a change and saves it as one step: when the save fails the in-memory vault goes back to what it was, so the
    /// screen never shows something that is not on disk and a retry cannot apply the change twice.
    /// </summary>
    public async Task ApplyAsync(Action<UnlockedVault> change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);

        // One at a time: undoing a failed change must not also undo another one that started meanwhile.
        await _changeGate.WaitAsync(cancellationToken).ConfigureAwait(true);
        try
        {
            var vault = Current ?? throw Locked();
            var snapshot = vault.TakeSnapshot();
            try
            {
                change(vault);
                await _repository.SaveAsync(vault, cancellationToken).ConfigureAwait(true);
            }
            catch
            {
                vault.Restore(snapshot);
                throw;
            }
        }
        catch (ObjectDisposedException)
        {
            throw Locked();
        }
        finally
        {
            _changeGate.Release();
        }
    }

    private static VaultLockedException Locked() => new("The vault was locked before the change could be saved.");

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

    /// <summary>
    /// Changes the master password. The Secret Key is either kept exactly as it is or removed; it is never replaced here,
    /// because a new one would have to be shown to the user or the vault could not be opened again.
    /// </summary>
    public async Task ChangeMasterPasswordAsync(
        string currentPassword,
        string? currentSecretKeyText,
        string newPassword,
        bool keepSecretKey,
        Argon2Parameters parameters,
        CancellationToken cancellationToken = default)
    {
        var vault = Current ?? throw new InvalidOperationException("The vault is locked.");
        SecretKey? parsed = null;
        var currentSecretKey = Array.Empty<byte>();
        try
        {
            if (!string.IsNullOrWhiteSpace(currentSecretKeyText))
            {
                parsed = SecretKey.Parse(currentSecretKeyText);
                currentSecretKey = parsed.Bytes.ToArray();
            }

            using var none = await _repository.ChangeMasterPasswordAsync(
                vault,
                currentPassword.AsMemory(),
                currentSecretKey,
                newPassword.AsMemory(),
                parameters,
                keepSecretKey ? SecretKeyChange.Keep : SecretKeyChange.Remove,
                cancellationToken).ConfigureAwait(false);
            RequiresSecretKey = vault.Header.SecretKeyEnabled;
        }
        catch (ObjectDisposedException)
        {
            throw Locked();
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(currentSecretKey);
            parsed?.Dispose();
        }
    }

    public IReadOnlyList<string> ListBackups() => _repository.ListBackups();

    public async Task<VaultDocument> ReadBackupAsync(int index, string password, string? secretKeyText, CancellationToken cancellationToken = default)
    {
        SecretKey? parsed = null;
        var secretKeyBytes = Array.Empty<byte>();
        try
        {
            if (!string.IsNullOrWhiteSpace(secretKeyText))
            {
                parsed = SecretKey.Parse(secretKeyText);
                secretKeyBytes = parsed.Bytes.ToArray();
            }

            return await _repository.ReadBackupAsync(index, password.AsMemory(), secretKeyBytes, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secretKeyBytes);
            parsed?.Dispose();
        }
    }

    public ICryptoProvider Crypto => _crypto;

    public void Dispose() => Lock();
}
