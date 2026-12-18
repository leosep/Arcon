using Arcon.Core.Generator;

namespace Arcon.App.Localization;

/// <summary>
/// Keys used from C# so view models never contain English literals. XAML may use the same literals through
/// <c>{loc:Tr Key}</c>; a test asserts every constant and every XAML key exists in both language files.
/// </summary>
public static class LocalizationKeys
{
    // Shared
    public const string Common_Lock = "Common_Lock";
    public const string Common_LockNow = "Common_LockNow";
    public const string Common_ErrorFileWrite = "Common_ErrorFileWrite";
    public const string Common_Copy = "Common_Copy";
    public const string Common_Show = "Common_Show";
    public const string Common_Save = "Common_Save";
    public const string Common_Cancel = "Common_Cancel";
    public const string Common_SupportedFiles = "Common_SupportedFiles";

    // Item types
    public const string ItemType_Login = "ItemType_Login";
    public const string ItemType_SecureNote = "ItemType_SecureNote";
    public const string ItemType_Card = "ItemType_Card";
    public const string ItemType_Identity = "ItemType_Identity";
    public const string ItemType_ApiKey = "ItemType_ApiKey";
    public const string ItemType_Wifi = "ItemType_Wifi";

    // Setup
    public const string Setup_Title = "Setup_Title";
    public const string Setup_Subtitle = "Setup_Subtitle";
    public const string Setup_RuleLength = "Setup_RuleLength";
    public const string Setup_RuleNoRecovery = "Setup_RuleNoRecovery";
    public const string Setup_RuleSecretKeyStaysLocal = "Setup_RuleSecretKeyStaysLocal";
    public const string Setup_StrengthText = "Setup_StrengthText";
    public const string Setup_KdfSummary = "Setup_KdfSummary";
    public const string Setup_StatusPassphraseCopied = "Setup_StatusPassphraseCopied";
    public const string Setup_StatusCreatedWithoutKey = "Setup_StatusCreatedWithoutKey";
    public const string Setup_StatusCreatedSaveKey = "Setup_StatusCreatedSaveKey";
    public const string Setup_StatusKitSaved = "Setup_StatusKitSaved";
    public const string Setup_StatusKitNotSaved = "Setup_StatusKitNotSaved";
    public const string Setup_StatusReady = "Setup_StatusReady";
    public const string Setup_ErrorPasswordsDoNotMatch = "Setup_ErrorPasswordsDoNotMatch";
    public const string Setup_ErrorVaultWrite = "Setup_ErrorVaultWrite";
    public const string Setup_KitDialogTitle = "Setup_KitDialogTitle";
    public const string Setup_KitPlatformNote = "Setup_KitPlatformNote";

    // Unlock
    public const string Unlock_Title = "Unlock_Title";
    public const string Unlock_TitleNoVault = "Unlock_TitleNoVault";
    public const string Unlock_Subtitle = "Unlock_Subtitle";
    public const string Unlock_SubtitleNoVault = "Unlock_SubtitleNoVault";
    public const string Unlock_VaultHint = "Unlock_VaultHint";
    public const string Unlock_ErrorEmptyPassword = "Unlock_ErrorEmptyPassword";
    public const string Unlock_ErrorNeedSecretKey = "Unlock_ErrorNeedSecretKey";
    public const string Unlock_ErrorSecretKeyFormat = "Unlock_ErrorSecretKeyFormat";
    public const string Unlock_ErrorWrongCredentials = "Unlock_ErrorWrongCredentials";
    public const string Unlock_ErrorWrongWithDelay = "Unlock_ErrorWrongWithDelay";
    public const string Unlock_ErrorVaultRead = "Unlock_ErrorVaultRead";
    public const string Unlock_StatusUnlocked = "Unlock_StatusUnlocked";
    public const string Unlock_QuickUnlockButton = "Unlock_QuickUnlockButton";
    public const string Unlock_QuickUnlockHint = "Unlock_QuickUnlockHint";
    public const string Unlock_QuickUnlockReason = "Unlock_QuickUnlockReason";
    public const string Unlock_QuickUnlockFailed = "Unlock_QuickUnlockFailed";
    public const string Unlock_QuickUnlockUnavailable = "Unlock_QuickUnlockUnavailable";

    // Quick unlock policy (docs/03 §6)
    public const string QuickUnlock_ReasonNotConfigured = "QuickUnlock_ReasonNotConfigured";
    public const string QuickUnlock_ReasonBiometricsUnavailable = "QuickUnlock_ReasonBiometricsUnavailable";
    public const string QuickUnlock_ReasonKeystoreUnavailable = "QuickUnlock_ReasonKeystoreUnavailable";
    public const string QuickUnlock_ReasonExpired = "QuickUnlock_ReasonExpired";
    public const string QuickUnlock_ReasonTooManyAttempts = "QuickUnlock_ReasonTooManyAttempts";
    public const string QuickUnlock_ReasonDeviceChanged = "QuickUnlock_ReasonDeviceChanged";
    public const string QuickUnlock_ReasonVaultChanged = "QuickUnlock_ReasonVaultChanged";
    public const string QuickUnlock_ReasonCancelled = "QuickUnlock_ReasonCancelled";
    public const string QuickUnlock_ReasonTampered = "QuickUnlock_ReasonTampered";
    public const string QuickUnlock_ReasonFailed = "QuickUnlock_ReasonFailed";

    // Shell
    public const string Main_LockNow = "Main_LockNow";
    public const string Main_Version = "Main_Version";
    public const string Main_StatusLocked = "Main_StatusLocked";
    public const string Main_StatusLockedAuto = "Main_StatusLockedAuto";
    public const string Main_StatusReadFolderError = "Main_StatusReadFolderError";

    // Startup
    public const string Startup_Title = "Startup_Title";
    public const string Startup_Hint = "Startup_Hint";
    public const string Startup_DataFolderError = "Startup_DataFolderError";

    // Domain errors surfaced from Core exceptions (mapped by type, never by message text)
    public const string Error_AuthenticationFailed = "Error_AuthenticationFailed";
    public const string Error_VaultCorrupt = "Error_VaultCorrupt";
    public const string Error_RollbackDetected = "Error_RollbackDetected";
    public const string Error_LocalMetadataUnreadable = "Error_LocalMetadataUnreadable";
    public const string Error_UnsupportedFormat = "Error_UnsupportedFormat";

    // Strength labels
    public const string Strength_VeryWeak = "Strength_VeryWeak";
    public const string Strength_Weak = "Strength_Weak";
    public const string Strength_Fair = "Strength_Fair";
    public const string Strength_Strong = "Strength_Strong";
    public const string Strength_Excellent = "Strength_Excellent";
    public const string Totp_InvalidSecret = "Totp_InvalidSecret";

    // Master-password policy issues (Core returns the enum, the UI words it)
    public const string MasterPassword_Missing = "MasterPassword_Missing";
    public const string MasterPassword_TooShort = "MasterPassword_TooShort";
    public const string MasterPassword_TooLong = "MasterPassword_TooLong";
    public const string MasterPassword_WhitespaceOnly = "MasterPassword_WhitespaceOnly";
    public const string MasterPassword_TooWeak = "MasterPassword_TooWeak";

    // Vault list, detail and editor
    public const string Vault_FilterAll = "Vault_FilterAll";
    public const string Vault_FilterFavorites = "Vault_FilterFavorites";
    public const string Vault_FilterLogins = "Vault_FilterLogins";
    public const string Vault_FilterNotes = "Vault_FilterNotes";
    public const string Vault_FilterCards = "Vault_FilterCards";
    public const string Vault_FilterIdentities = "Vault_FilterIdentities";
    public const string Vault_FilterApiKeys = "Vault_FilterApiKeys";
    public const string Vault_FilterWifi = "Vault_FilterWifi";
    public const string Vault_FilterTrash = "Vault_FilterTrash";
    public const string Vault_Untitled = "Vault_Untitled";
    public const string Vault_ItemCountOne = "Vault_ItemCountOne";
    public const string Vault_ItemCountMany = "Vault_ItemCountMany";
    public const string Vault_SecurityWeak = "Vault_SecurityWeak";
    public const string Vault_SecurityReused = "Vault_SecurityReused";
    public const string Vault_SecurityNeedsAttention = "Vault_SecurityNeedsAttention";
    public const string Vault_SecurityClean = "Vault_SecurityClean";
    public const string Vault_StrengthBits = "Vault_StrengthBits";
    public const string Vault_TotpSeconds = "Vault_TotpSeconds";
    public const string Vault_StatusSaved = "Vault_StatusSaved";
    public const string Vault_StatusMovedToTrash = "Vault_StatusMovedToTrash";
    public const string Vault_StatusRestored = "Vault_StatusRestored";
    public const string Vault_StatusNothingToCopy = "Vault_StatusNothingToCopy";
    public const string Vault_StatusCopied = "Vault_StatusCopied";
    public const string Vault_StatusUsernameCopied = "Vault_StatusUsernameCopied";
    public const string Vault_StatusUrlCopied = "Vault_StatusUrlCopied";
    public const string Vault_StatusTotpCopied = "Vault_StatusTotpCopied";
    public const string Vault_ErrorWrite = "Vault_ErrorWrite";
    public const string Vault_ErrorClipboard = "Vault_ErrorClipboard";
    public const string Vault_ErrorTitleRequired = "Vault_ErrorTitleRequired";
    public const string Vault_ErrorCardNumber = "Vault_ErrorCardNumber";

    // Settings
    public const string Settings_Audit = "Settings_Audit";
    public const string Settings_AuditHint = "Settings_AuditHint";
    public const string Settings_AuditCoverage = "Settings_AuditCoverage";
    public const string Settings_AuditCountWeak = "Settings_AuditCountWeak";
    public const string Settings_AuditCountReused = "Settings_AuditCountReused";
    public const string Settings_AuditCountOld = "Settings_AuditCountOld";
    public const string Settings_AuditSummary = "Settings_AuditSummary";
    public const string Settings_AuditWeak = "Settings_AuditWeak";
    public const string Settings_AuditReused = "Settings_AuditReused";
    public const string Settings_AuditOld = "Settings_AuditOld";
    public const string Settings_AuditOldWindow = "Settings_AuditOldWindow";
    public const string Settings_AuditSharedWith = "Settings_AuditSharedWith";
    public const string Settings_AuditOpenItem = "Settings_AuditOpenItem";
    public const string Settings_AuditBreached = "Settings_AuditBreached";
    public const string Settings_AuditBreachedNotChecked = "Settings_AuditBreachedNotChecked";
    public const string Settings_AuditClean = "Settings_AuditClean";
    public const string Settings_AuditNoPasswords = "Settings_AuditNoPasswords";
    public const string Settings_AuditRefresh = "Settings_AuditRefresh";
    public const string Settings_BackupsNone = "Settings_BackupsNone";
    public const string Settings_BackupsCount = "Settings_BackupsCount";
    public const string Settings_Language = "Settings_Language";
    public const string Settings_LanguageSystem = "Settings_LanguageSystem";
    public const string Settings_LanguageChanged = "Settings_LanguageChanged";
    public const string Settings_ErrorNoMatch = "Settings_ErrorNoMatch";
    public const string Settings_ErrorNeedCurrentSecretKey = "Settings_ErrorNeedCurrentSecretKey";
    public const string Settings_ErrorWrongCurrent = "Settings_ErrorWrongCurrent";
    public const string Settings_ErrorWrite = "Settings_ErrorWrite";
    public const string Settings_ErrorRead = "Settings_ErrorRead";
    public const string Settings_ErrorImportRead = "Settings_ErrorImportRead";
    public const string Settings_ErrorKitKey = "Settings_ErrorKitKey";
    public const string Settings_SuccessChanged = "Settings_SuccessChanged";
    public const string Settings_SuccessChangedNoKey = "Settings_SuccessChangedNoKey";
    public const string Settings_StatusChanged = "Settings_StatusChanged";
    public const string Settings_StatusKitSaved = "Settings_StatusKitSaved";
    public const string Settings_StatusExportSaved = "Settings_StatusExportSaved";
    public const string Settings_StatusExportCancelled = "Settings_StatusExportCancelled";
    public const string Settings_ImportDialogTitle = "Settings_ImportDialogTitle";
    public const string Settings_ImportSummary = "Settings_ImportSummary";
    public const string Settings_ImportSkipped = "Settings_ImportSkipped";
    public const string Settings_ImportDeleteFile = "Settings_ImportDeleteFile";
    public const string Settings_ImportMoreWarnings = "Settings_ImportMoreWarnings";
    public const string Settings_ExportDialogTitle = "Settings_ExportDialogTitle";
    public const string Settings_KitDialogTitle = "Settings_KitDialogTitle";
    public const string Settings_KitPlatformNote = "Settings_KitPlatformNote";
    public const string Settings_QuickUnlock = "Settings_QuickUnlock";
    public const string Settings_QuickUnlockHint = "Settings_QuickUnlockHint";
    public const string Settings_QuickUnlockOn = "Settings_QuickUnlockOn";
    public const string Settings_QuickUnlockOff = "Settings_QuickUnlockOff";
    public const string Settings_QuickUnlockUnsupported = "Settings_QuickUnlockUnsupported";
    public const string Settings_QuickUnlockPassword = "Settings_QuickUnlockPassword";
    public const string Settings_QuickUnlockEnable = "Settings_QuickUnlockEnable";
    public const string Settings_QuickUnlockDisable = "Settings_QuickUnlockDisable";
    public const string Settings_QuickUnlockEnabled = "Settings_QuickUnlockEnabled";
    public const string Settings_QuickUnlockDisabled = "Settings_QuickUnlockDisabled";
    public const string Settings_QuickUnlockNeedPassword = "Settings_QuickUnlockNeedPassword";

    // Generator
    public const string Generator_EntropyPassphrase = "Generator_EntropyPassphrase";
    public const string Generator_Entropy = "Generator_Entropy";
    public const string Generator_NoCharClass = "Generator_NoCharClass";
    public const string Generator_StatusCopied = "Generator_StatusCopied";
    public const string Generator_StatusApplied = "Generator_StatusApplied";

    // Emergency Kit (printable HTML, generated locally)
    public const string Kit_Title = "Kit_Title";
    public const string Kit_GeneratedOn = "Kit_GeneratedOn";
    public const string Kit_KeepOfflineTitle = "Kit_KeepOfflineTitle";
    public const string Kit_KeepOfflineBody = "Kit_KeepOfflineBody";
    public const string Kit_VaultId = "Kit_VaultId";
    public const string Kit_SecretKey = "Kit_SecretKey";
    public const string Kit_SecretKeyNote = "Kit_SecretKeyNote";
    public const string Kit_HowToRecover = "Kit_HowToRecover";
    public const string Kit_RecoverStepInstall = "Kit_RecoverStepInstall";
    public const string Kit_RecoverStepOpen = "Kit_RecoverStepOpen";
    public const string Kit_RecoverStepEnter = "Kit_RecoverStepEnter";
    public const string Kit_NotIncluded = "Kit_NotIncluded";
    public const string Kit_NotIncludedPassword = "Kit_NotIncludedPassword";
    public const string Kit_NotIncludedItems = "Kit_NotIncludedItems";
    public const string Kit_Footer = "Kit_Footer";

    /// <summary>Key of the localized label for a strength level (Core stays culture-free).</summary>
    public static string For(PasswordStrengthLevel level) => level switch
    {
        PasswordStrengthLevel.VeryWeak => Strength_VeryWeak,
        PasswordStrengthLevel.Weak => Strength_Weak,
        PasswordStrengthLevel.Fair => Strength_Fair,
        PasswordStrengthLevel.Strong => Strength_Strong,
        _ => Strength_Excellent,
    };
}
