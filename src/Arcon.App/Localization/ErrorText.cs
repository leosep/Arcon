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
            UnsupportedFormatVersionException => Localizer.Instance[LocalizationKeys.Error_UnsupportedFormat],
            _ => exception.Message,
        };
    }

    /// <summary>Localized label for a strength report level.</summary>
    public static string Strength(PasswordStrengthLevel level) =>
        Localizer.Instance[LocalizationKeys.For(level)];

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
