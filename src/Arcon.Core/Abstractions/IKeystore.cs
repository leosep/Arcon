namespace Arcon.Core.Abstractions;

/// <summary>
/// An OS- or hardware-backed key holder for quick unlock (docs/03 §6). The keystore owns a single device key
/// (the quick-unlock key, QK) that is generated once and never leaves the platform facility; the app can only ask it
/// to wrap or unwrap a caller-supplied secret.
/// <para>
/// Windows uses a DPAPI-protected key file, Android will use the Keystore (AES/GCM, non-exportable) and iOS/macOS the
/// Keychain. Implementations must:
/// </para>
/// <list type="bullet">
/// <item>never write the device key unprotected and never hand it out;</item>
/// <item>bind every wrap to <c>associatedData</c> (AAD) so a blob cannot be transplanted to another vault or epoch;</item>
/// <item>fail closed: a missing, corrupt or foreign key must throw, never return guessed plaintext;</item>
/// <item>never log, include in exceptions or retain the caller's secret after the call returns.</item>
/// </list>
/// </summary>
public interface IKeystore
{
    /// <summary>True when the platform facility exists on this machine (a missing key is not "unavailable").</summary>
    bool IsAvailable { get; }

    /// <summary>
    /// Generates the device key if this is the first use, otherwise loads it. Returns <c>false</c> when the platform
    /// cannot provide one (the feature must then stay off; no downgrade).
    /// </summary>
    Task<bool> EnsureKeyAsync(CancellationToken cancellationToken = default);

    /// <summary>Encrypts <paramref name="secret"/> under the device key. Returns nonce || ciphertext || tag.</summary>
    Task<byte[]> WrapAsync(
        ReadOnlyMemory<byte> secret,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts a blob produced by <see cref="WrapAsync"/>. Throws <see cref="KeystoreException"/> when the key is
    /// missing or the blob does not authenticate (wrong key, tampered bytes, different AAD).
    /// </summary>
    Task<byte[]> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default);

    /// <summary>Destroys the device key, making every existing wrap permanently unreadable.</summary>
    Task DeleteKeyAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Used on platforms without a keystore (and by tests/tools). Every operation either reports "unavailable" or throws,
/// so quick unlock is simply off instead of silently weaker.
/// </summary>
public sealed class NullKeystore : IKeystore
{
    public bool IsAvailable => false;

    public Task<bool> EnsureKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);

    public Task<byte[]> WrapAsync(
        ReadOnlyMemory<byte> secret,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default) =>
        throw new KeystoreUnavailableException("No keystore is available on this platform.");

    public Task<byte[]> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped,
        ReadOnlyMemory<byte> associatedData,
        CancellationToken cancellationToken = default) =>
        throw new KeystoreUnavailableException("No keystore is available on this platform.");

    public Task DeleteKeyAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}
