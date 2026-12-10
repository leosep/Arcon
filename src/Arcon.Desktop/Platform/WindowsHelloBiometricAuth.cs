using System.Runtime.InteropServices;
using Arcon.Core.Abstractions;
#if WINDOWS
using Windows.Security.Credentials.UI;
#endif

namespace Arcon.Desktop.Platform;

/// <summary>
/// Windows Hello (or the configured PIN / device credential) presence check for quick unlock (docs/03 §6).
/// The WinRT projection only exists for the <c>net10.0-windows10.0.19041.0</c> target of this head; the plain
/// <c>net10.0</c> build (and every non-Windows OS) reports "unavailable", so macOS/Linux keep building and the feature
/// is simply off there.
/// <para>
/// // UNVERIFIED-ON-DEVICE: the prompt needs a machine with Windows Hello enrolled. See docs/KNOWN-UNVERIFIED.md and
/// docs/08-MANUAL-QA.md (case C10–C14) for the manual pass.
/// </para>
/// </summary>
public sealed class WindowsHelloBiometricAuth : IBiometricAuth
{
    public Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
#if WINDOWS
        _ = cancellationToken;
        return CheckAvailabilityAsync();
#else
        _ = cancellationToken;
        return Task.FromResult(false);
#endif
    }

    public Task<BiometricResult> AuthenticateAsync(string reason, CancellationToken cancellationToken = default)
    {
#if WINDOWS
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        _ = cancellationToken;
        return RequestVerificationAsync(reason);
#else
        _ = reason;
        _ = cancellationToken;
        return Task.FromResult(BiometricResult.Unavailable);
#endif
    }

    /// <summary>
    /// Windows Hello does not expose which biometrics are enrolled, so there is no tag to compare. The other
    /// invalidations (7 days, reboot, 5 failures, password change) still apply; see ADR 0011.
    /// </summary>
    public Task<string?> GetEnrollmentTagAsync(CancellationToken cancellationToken = default)
    {
        _ = cancellationToken;
        return Task.FromResult<string?>(null);
    }

#if WINDOWS
    private static async Task<bool> CheckAvailabilityAsync()
    {
        if (!OperatingSystem.IsWindows()) return false;

        try
        {
            var availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability == UserConsentVerifierAvailability.Available;
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or TypeLoadException)
        {
            // No Hello hardware, no enrolment, a policy block or a missing WinRT projection: feature off, never degraded.
            return false;
        }
    }

    private static async Task<BiometricResult> RequestVerificationAsync(string reason)
    {
        if (!OperatingSystem.IsWindows()) return BiometricResult.Unavailable;

        try
        {
            var result = await UserConsentVerifier.RequestVerificationAsync(reason);
            return result switch
            {
                UserConsentVerificationResult.Verified => BiometricResult.Verified,
                UserConsentVerificationResult.Canceled => BiometricResult.Cancelled,
                UserConsentVerificationResult.RetriesExhausted => BiometricResult.Failed,
                UserConsentVerificationResult.DeviceBusy => BiometricResult.Failed,
                UserConsentVerificationResult.DeviceNotPresent => BiometricResult.Unavailable,
                UserConsentVerificationResult.NotConfiguredForUser => BiometricResult.Unavailable,
                UserConsentVerificationResult.DisabledByPolicy => BiometricResult.Unavailable,
                _ => BiometricResult.Failed,
            };
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or TypeLoadException)
        {
            return BiometricResult.Unavailable;
        }
    }
#endif
}
