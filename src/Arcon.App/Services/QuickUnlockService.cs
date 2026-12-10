using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Vault;

namespace Arcon.App.Services;

/// <summary>Why quick unlock cannot be used right now (worded by the UI, never shown raw).</summary>
public enum QuickUnlockBlockReason
{
    None,
    NotConfigured,
    BiometricsUnavailable,
    KeystoreUnavailable,
    Expired,
    TooManyAttempts,
    DeviceChanged,
    VaultChanged,
    Cancelled,
    Failed,
    Tampered,
}

/// <summary>Quick unlock refused to open the vault. The vault stays locked; there is no fallback path.</summary>
public sealed class QuickUnlockException : ArconException
{
    public QuickUnlockException(QuickUnlockBlockReason reason, string message) : base(message) => Reason = reason;

    public QuickUnlockBlockReason Reason { get; }
}

/// <summary>What the unlock and settings screens need to know about quick unlock.</summary>
public sealed class QuickUnlockStatus
{
    public QuickUnlockStatus(bool isSupported, bool isConfigured, QuickUnlockBlockReason blockReason)
    {
        IsSupported = isSupported;
        IsConfigured = isConfigured;
        BlockReason = blockReason;
    }

    /// <summary>The keystore reports a device key (biometric availability is checked asynchronously by the caller).</summary>
    public bool IsSupported { get; }

    /// <summary>A wrapped Vault Key exists on this device (the user enabled the feature).</summary>
    public bool IsConfigured { get; }

    public QuickUnlockBlockReason BlockReason { get; }

    public bool CanUnlock => IsSupported && IsConfigured && BlockReason == QuickUnlockBlockReason.None;
}

/// <summary>
/// Persisted quick-unlock metadata next to the vault. Only ciphertext and non-secret bookkeeping live here: the wrapped
/// Vault Key is AEAD-encrypted under the device key inside <see cref="IKeystore"/>, so this file alone is useless.
/// </summary>
public sealed class QuickUnlockState
{
    public int Version { get; set; } = 1;

    /// <summary>Hex vault id the wrap belongs to; a different vault invalidates it.</summary>
    public string VaultId { get; set; } = string.Empty;

    /// <summary>Vault epoch the wrap belongs to; a key rotation invalidates it.</summary>
    public uint Epoch { get; set; }

    /// <summary>Opaque biometric-enrolment tag when the platform reports one.</summary>
    public string? EnrollmentTag { get; set; }

    /// <summary>Boot the wrap was created in; a reboot invalidates it on platforms that can tell.</summary>
    public string? BootId { get; set; }

    public DateTimeOffset CreatedUtc { get; set; }

    public DateTimeOffset ExpiresUtc { get; set; }

    public int FailedAttempts { get; set; }

    /// <summary>Base64 of nonce || ciphertext || tag (docs/03 §6). Never the Vault Key itself.</summary>
    public string WrappedKey { get; set; } = string.Empty;
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(QuickUnlockState))]
internal sealed partial class QuickUnlockJsonContext : JsonSerializerContext;

/// <summary>
/// Quick unlock: a random 32-byte quick-unlock key (QK) held by the OS keystore wraps the Vault Key as
/// <c>AES-256-GCM(QK, VK)</c> with the vault id and epoch bound as AAD (docs/03 §6). No new cryptography: the wrap uses
/// the existing AEAD primitive of the keystore, and the policy of docs/00 §3.2 lives here.
/// <para>
/// Every invalidation is fail-closed: an expired, tampered, foreign-vault, foreign-epoch, post-reboot or enrolment-changed
/// wrap is deleted together with the device key, and the user is sent back to the master password.
/// </para>
/// </summary>
public sealed class QuickUnlockService
{
    public const int MaxFailedAttempts = 5;
    public const int DefaultLifetimeDays = 7;

    /// <summary>Domain separation for the wrapped Vault Key. Changing it invalidates every existing wrap.</summary>
    private static ReadOnlySpan<byte> AadLabel => "arc/quickunlock/v1"u8;

    private readonly string _statePath;
    private readonly IKeystore _keystore;
    private readonly IBiometricAuth _biometrics;
    private readonly IClock _clock;
    private readonly IBootSession _boot;
    private QuickUnlockState? _state;
    private bool _loaded;

    public QuickUnlockService(
        string statePath,
        IKeystore keystore,
        IBiometricAuth biometrics,
        IClock clock,
        IBootSession boot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statePath);
        ArgumentNullException.ThrowIfNull(keystore);
        ArgumentNullException.ThrowIfNull(biometrics);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(boot);

        _statePath = statePath;
        _keystore = keystore;
        _biometrics = biometrics;
        _clock = clock;
        _boot = boot;
    }

    /// <summary>Days a wrap stays usable before the master password is required again (docs/00 §3.2: configurable).</summary>
    public int LifetimeDays { get; set; } = DefaultLifetimeDays;

    public bool IsConfigured => LoadState() is not null;

    public bool IsKeystoreAvailable => _keystore.IsAvailable;

    /// <summary>True when this machine can do quick unlock at all (device key + a real biometric/device credential).</summary>
    public async Task<bool> IsSupportedAsync(CancellationToken cancellationToken = default)
    {
        if (!_keystore.IsAvailable) return false;
        return await _biometrics.IsAvailableAsync(cancellationToken).ConfigureAwait(false);
    }

    public QuickUnlockStatus GetStatus()
    {
        var state = LoadState();
        return state is null
            ? new QuickUnlockStatus(_keystore.IsAvailable, isConfigured: false, QuickUnlockBlockReason.NotConfigured)
            : new QuickUnlockStatus(_keystore.IsAvailable, isConfigured: true, Evaluate(state, header: null));
    }

    /// <summary>
    /// Deletes a wrap that this device already knows to be invalid (reboot, expiry, too many attempts, other vault or
    /// epoch). Called once at startup so a stale wrap never lingers on disk.
    /// </summary>
    public async Task PruneInvalidAsync(VaultHeader? header, CancellationToken cancellationToken = default)
    {
        var state = LoadState();
        if (state is null) return;

        var reason = Evaluate(state, header);
        if (reason is QuickUnlockBlockReason.None or QuickUnlockBlockReason.KeystoreUnavailable) return;

        await WipeAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Enables quick unlock for the open vault. The caller must already have re-authenticated the master password;
    /// this only creates the device key, wraps the Vault Key and records the policy state.
    /// </summary>
    public Task EnableAsync(VaultHeader header, ReadOnlySpan<byte> vaultKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (vaultKey.Length != VaultCrypto.VaultKeyLength)
        {
            throw new ArgumentException("Vault Key must be 32 bytes.", nameof(vaultKey));
        }

        // A span cannot cross an await, so the Vault Key is copied once and zeroed when the task finishes.
        var copy = vaultKey.ToArray();
        return EnableCoreAsync(header, copy, cancellationToken);
    }

    /// <summary>Destroys the wrap and the device key. Used by "turn off quick unlock" and "forget this device".</summary>
    public async Task DisableAsync(CancellationToken cancellationToken = default)
    {
        await WipeAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Runs the presence prompt and returns the Vault Key in a pinned buffer. The caller owns it and must dispose it.
    /// Every failure path deletes the wrap when the policy says so and throws <see cref="QuickUnlockException"/>.
    /// </summary>
    public async Task<SecureBuffer> UnlockAsync(
        string biometricReason,
        VaultHeader header,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(header);

        var state = LoadState() ?? throw new QuickUnlockException(
            QuickUnlockBlockReason.NotConfigured, "Quick unlock is not set up on this device.");

        var reason = Evaluate(state, header);
        if (reason != QuickUnlockBlockReason.None)
        {
            await WipeAsync(cancellationToken).ConfigureAwait(false);
            throw new QuickUnlockException(reason, "Quick unlock is no longer valid on this device.");
        }

        // The enrolment tag is only available asynchronously, so it is checked before the prompt.
        var enrollment = await _biometrics.GetEnrollmentTagAsync(cancellationToken).ConfigureAwait(false);
        if (enrollment is not null && state.EnrollmentTag is not null &&
            !string.Equals(enrollment, state.EnrollmentTag, StringComparison.Ordinal))
        {
            await WipeAsync(cancellationToken).ConfigureAwait(false);
            throw new QuickUnlockException(
                QuickUnlockBlockReason.DeviceChanged, "The enrolled biometrics changed; quick unlock was reset.");
        }

        var verification = await _biometrics.AuthenticateAsync(biometricReason, cancellationToken).ConfigureAwait(false);
        switch (verification)
        {
            case BiometricResult.Verified:
                break;
            case BiometricResult.Cancelled:
                throw new QuickUnlockException(QuickUnlockBlockReason.Cancelled, "Quick unlock was cancelled.");
            case BiometricResult.Unavailable:
                throw new QuickUnlockException(
                    QuickUnlockBlockReason.BiometricsUnavailable, "No biometric or device credential is available.");
            default:
                await RegisterFailureAsync(state, cancellationToken).ConfigureAwait(false);
                throw new QuickUnlockException(QuickUnlockBlockReason.Failed, "The device could not verify you.");
        }

        var aad = BuildAad(header);
        try
        {
            var wrapped = Convert.FromBase64String(state.WrappedKey);
            var vaultKey = await _keystore.UnwrapAsync(wrapped, aad, cancellationToken).ConfigureAwait(false);
            try
            {
                if (vaultKey.Length != VaultCrypto.VaultKeyLength)
                {
                    throw new KeystoreException("The device key returned an invalid quick-unlock secret.");
                }

                state.FailedAttempts = 0;
                SaveState(state);
                return SecureBuffer.From(vaultKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
        catch (Exception ex) when (ex is KeystoreException or AuthenticationFailedException or FormatException)
        {
            // Wrong device key, tampered blob or corrupt base64: the wrap can never be trusted again, so it is deleted
            // rather than retried. The master password is the only way back (docs/02 §5 fail closed).
            await WipeAsync(cancellationToken).ConfigureAwait(false);
            throw new QuickUnlockException(
                QuickUnlockBlockReason.Tampered, "The stored quick-unlock data could not be authenticated.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private async Task EnableCoreAsync(VaultHeader header, byte[] vaultKey, CancellationToken cancellationToken)
    {
        try
        {
            if (!_keystore.IsAvailable || !await _biometrics.IsAvailableAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new QuickUnlockException(
                    QuickUnlockBlockReason.BiometricsUnavailable,
                    "This device cannot do quick unlock: no keystore or no biometrics/device credential.");
            }

            if (!await _keystore.EnsureKeyAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new QuickUnlockException(
                    QuickUnlockBlockReason.KeystoreUnavailable, "The device key could not be created.");
            }

            var aad = BuildAad(header);
            byte[] wrapped;
            try
            {
                wrapped = await _keystore.WrapAsync(vaultKey, aad, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aad);
            }

            try
            {
                var now = _clock.UtcNow;
                var state = new QuickUnlockState
                {
                    VaultId = header.VaultIdHex,
                    Epoch = header.Epoch,
                    EnrollmentTag = await _biometrics.GetEnrollmentTagAsync(cancellationToken).ConfigureAwait(false),
                    BootId = _boot.CurrentBootId,
                    CreatedUtc = now,
                    ExpiresUtc = now.AddDays(LifetimeDays),
                    FailedAttempts = 0,
                    WrappedKey = Convert.ToBase64String(wrapped),
                };

                SaveState(state);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrapped);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    private async Task RegisterFailureAsync(QuickUnlockState state, CancellationToken cancellationToken)
    {
        state.FailedAttempts++;
        if (state.FailedAttempts >= MaxFailedAttempts)
        {
            await WipeAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        SaveState(state);
    }

    private QuickUnlockBlockReason Evaluate(QuickUnlockState state, VaultHeader? header)
    {
        if (!_keystore.IsAvailable) return QuickUnlockBlockReason.KeystoreUnavailable;

        if (header is not null &&
            (!string.Equals(state.VaultId, header.VaultIdHex, StringComparison.Ordinal) || state.Epoch != header.Epoch))
        {
            return QuickUnlockBlockReason.VaultChanged;
        }

        if (state.FailedAttempts >= MaxFailedAttempts) return QuickUnlockBlockReason.TooManyAttempts;
        if (state.ExpiresUtc <= _clock.UtcNow) return QuickUnlockBlockReason.Expired;

        var bootId = _boot.CurrentBootId;
        if (!string.IsNullOrEmpty(bootId) &&
            !string.IsNullOrEmpty(state.BootId) &&
            !string.Equals(bootId, state.BootId, StringComparison.Ordinal))
        {
            return QuickUnlockBlockReason.DeviceChanged;
        }

        return QuickUnlockBlockReason.None;
    }

    /// <summary>AAD = "arc/quickunlock/v1" || vault_id (16B) || epoch (u32 LE), so a wrap is bound to one vault and epoch.</summary>
    private static byte[] BuildAad(VaultHeader header)
    {
        var aad = new byte[AadLabel.Length + header.VaultId.Length + sizeof(uint)];
        AadLabel.CopyTo(aad);
        header.VaultId.CopyTo(aad, AadLabel.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(AadLabel.Length + header.VaultId.Length), header.Epoch);
        return aad;
    }

    private QuickUnlockState? LoadState()
    {
        if (_loaded) return _state;
        _loaded = true;

        try
        {
            if (!File.Exists(_statePath)) return null;
            var bytes = File.ReadAllBytes(_statePath);
            _state = JsonSerializer.Deserialize(bytes, QuickUnlockJsonContext.Default.QuickUnlockState);
            if (_state is not null && string.IsNullOrEmpty(_state.WrappedKey)) _state = null;
            return _state;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or FormatException)
        {
            // Unreadable state is treated as "not configured" and removed: fail closed, never guessed.
            DeleteStateFile();
            _state = null;
            return null;
        }
    }

    private void SaveState(QuickUnlockState state)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, QuickUnlockJsonContext.Default.QuickUnlockState);
        var directory = Path.GetDirectoryName(_statePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        var temp = _statePath + ".tmp";
        try
        {
            File.WriteAllBytes(temp, bytes);
            File.Move(temp, _statePath, overwrite: true);
            _state = state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (File.Exists(temp)) DeleteStateFileAt(temp);
        }
    }

    private async Task WipeAsync(CancellationToken cancellationToken)
    {
        DeleteStateFile();
        _state = null;
        _loaded = true;
        try
        {
            await _keystore.DeleteKeyAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (KeystoreException)
        {
            // The wrap is gone either way; a key that cannot be deleted must not keep the UI state alive.
        }
    }

    private void DeleteStateFile()
    {
        if (!File.Exists(_statePath)) return;
        DeleteStateFileAt(_statePath);
    }

    /// <summary>Overwrite-then-delete: the file only holds ciphertext, but a disabled feature should leave nothing behind.</summary>
    private static void DeleteStateFileAt(string path)
    {
        try
        {
            var length = new FileInfo(path).Length;
            if (length is > 0 and < 64 * 1024)
            {
                File.WriteAllBytes(path, new byte[length]);
            }

            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception inner) when (inner is IOException or UnauthorizedAccessException)
            {
                // Best effort: the media may be read-only. The state is unusable anyway once the key is gone.
            }
        }
    }
}
