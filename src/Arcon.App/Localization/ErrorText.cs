using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Generator;

namespace Arcon.App.Localization;

/// <summary>
/// Maps Core exception types to localized text. Core stays culture-free and English; the UI decides how to say it.
/// Anything unknown falls back to the exception message, which never contains secrets or raw paths.
/// </summary>
public static class ErrorText
{
    public static string Describe(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        return exception switch
        {
            AuthenticationFailedException => Localizer.Instance[LocalizationKeys.Error_AuthenticationFailed],
            RollbackDetectedException => Localizer.Instance[LocalizationKeys.Error_RollbackDetected],
            VaultCorruptException => Localizer.Instance[LocalizationKeys.Error_VaultCorrupt],
            LocalMetadataUnreadableException => Localizer.Instance[LocalizationKeys.Error_LocalMetadataUnreadable],
            UnsupportedFormatVersionException => Localizer.Instance[LocalizationKeys.Error_UnsupportedFormat],
            _ => exception.Message,
        };
    }

    /// <summary>Localized label for a strength report level.</summary>
    public static string Strength(PasswordStrengthLevel level) =>
        Localizer.Instance[LocalizationKeys.For(level)];

    /// <summary>Localized explanation for a quick-unlock refusal (docs/03 §6 policy).</summary>
    public static string QuickUnlock(QuickUnlockBlockReason reason)
    {
        var loc = Localizer.Instance;
        return reason switch
        {
            QuickUnlockBlockReason.NotConfigured => loc[LocalizationKeys.QuickUnlock_ReasonNotConfigured],
            QuickUnlockBlockReason.BiometricsUnavailable => loc[LocalizationKeys.QuickUnlock_ReasonBiometricsUnavailable],
            QuickUnlockBlockReason.KeystoreUnavailable => loc[LocalizationKeys.QuickUnlock_ReasonKeystoreUnavailable],
            QuickUnlockBlockReason.Expired => loc[LocalizationKeys.QuickUnlock_ReasonExpired],
            QuickUnlockBlockReason.TooManyAttempts => loc[LocalizationKeys.QuickUnlock_ReasonTooManyAttempts],
            QuickUnlockBlockReason.DeviceChanged => loc[LocalizationKeys.QuickUnlock_ReasonDeviceChanged],
            QuickUnlockBlockReason.VaultChanged => loc[LocalizationKeys.QuickUnlock_ReasonVaultChanged],
            QuickUnlockBlockReason.Cancelled => loc[LocalizationKeys.QuickUnlock_ReasonCancelled],
            QuickUnlockBlockReason.Tampered => loc[LocalizationKeys.QuickUnlock_ReasonTampered],
            QuickUnlockBlockReason.Failed => loc[LocalizationKeys.QuickUnlock_ReasonFailed],
            _ => loc[LocalizationKeys.QuickUnlock_ReasonNotConfigured],
        };
    }

    /// <summary>Localized text for a master-password policy issue.</summary>
    public static string MasterPassword(MasterPasswordIssue issue)
    {
        var loc = Localizer.Instance;
        return issue switch
        {
            MasterPasswordIssue.Missing => loc[LocalizationKeys.MasterPassword_Missing],
            MasterPasswordIssue.TooShort => loc.Format(
                LocalizationKeys.MasterPassword_TooShort, MasterPasswordPolicy.MinimumLength),
            MasterPasswordIssue.TooLong => loc.Format(
                LocalizationKeys.MasterPassword_TooLong, MasterPasswordPolicy.MaximumLength),
            MasterPasswordIssue.WhitespaceOnly => loc[LocalizationKeys.MasterPassword_WhitespaceOnly],
            _ => loc[LocalizationKeys.MasterPassword_TooWeak],
        };
    }
}
