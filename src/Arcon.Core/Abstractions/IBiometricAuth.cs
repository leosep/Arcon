namespace Arcon.Core.Abstractions;

/// <summary>Outcome of an OS biometric / device-credential prompt.</summary>
public enum BiometricResult
{
    /// <summary>The user proved presence (biometric, PIN or device credential, as the OS defines it).</summary>
    Verified,

    /// <summary>The prompt was dismissed by the user. Not a failed attempt.</summary>
    Cancelled,

    /// <summary>The user failed verification (wrong finger, retries exhausted, device busy).</summary>
    Failed,

    /// <summary>No biometric hardware, no enrolment, or disabled by policy: the feature is off, not degraded.</summary>
    Unavailable,
}

/// <summary>
/// The OS presence check used by quick unlock (Windows Hello, Android BiometricPrompt, LocalAuthentication).
/// Implementations never receive or return key material and never word their own UI text: the reason is localized by
/// the caller. No result is ever logged.
/// </summary>
public interface IBiometricAuth
{
    Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default);

    /// <summary>Shows the OS prompt. <paramref name="reason"/> is already localized user-facing text.</summary>
    Task<BiometricResult> AuthenticateAsync(string reason, CancellationToken cancellationToken = default);

    /// <summary>
    /// An opaque, non-secret tag that changes when the enrolled biometric set changes, or <c>null</c> when the platform
    /// cannot report it (Windows Hello cannot). Quick unlock is wiped when a stored tag stops matching.
    /// </summary>
    Task<string?> GetEnrollmentTagAsync(CancellationToken cancellationToken = default);
}

/// <summary>Biometrics that are never available; the quick-unlock affordance stays hidden.</summary>
public sealed class NullBiometricAuth : IBiometricAuth
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);

    public Task<BiometricResult> AuthenticateAsync(string reason, CancellationToken cancellationToken = default) =>
        Task.FromResult(BiometricResult.Unavailable);

    public Task<string?> GetEnrollmentTagAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<string?>(null);
}
