using Arcon.App.Localization;
using Arcon.Core.Models;
using Arcon.Core.Security;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Arcon.App.ViewModels;

/// <summary>
/// The user-facing name of an item type. One implementation so the vault list, the editor and the security dashboard
/// can never disagree about what a "card" is called.
/// </summary>
internal static class ItemTypeLabels
{
    public static string Name(ItemType type) => type switch
    {
        ItemType.Login => Localizer.Instance[LocalizationKeys.ItemType_Login],
        ItemType.SecureNote => Localizer.Instance[LocalizationKeys.ItemType_SecureNote],
        ItemType.Card => Localizer.Instance[LocalizationKeys.ItemType_Card],
        ItemType.Identity => Localizer.Instance[LocalizationKeys.ItemType_Identity],
        ItemType.ApiKey => Localizer.Instance[LocalizationKeys.ItemType_ApiKey],
        _ => Localizer.Instance[LocalizationKeys.ItemType_Wifi],
    };
}

/// <summary>
/// One line of the security dashboard: enough to recognize the item and jump to it, never the secret itself
/// (docs/02 §1: the title is already sensitive, the password never leaves the item editor).
/// </summary>
public sealed class SecurityFindingRowViewModel : ObservableObject
{
    private readonly SecurityFinding _finding;

    public SecurityFindingRowViewModel(SecurityFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        _finding = finding;
        Title = finding.Title.Length == 0
            ? Localizer.Instance[LocalizationKeys.Vault_Untitled]
            : finding.Title;
    }

    public string ItemId => _finding.ItemId;

    public string Title { get; }

    public string TypeName => ItemTypeLabels.Name(_finding.Type);

    /// <summary>"shared with 2 other items", or empty for findings that need no explanation.</summary>
    public string Detail => _finding.Kind == SecurityFindingKind.Reused
        ? Localizer.Instance.Format(LocalizationKeys.Settings_AuditSharedWith, Math.Max(1, _finding.SharedWith - 1))
        : string.Empty;

    public bool HasDetail => Detail.Length > 0;

    /// <summary>Re-reads the derived text after a language change; the title is user data and stays as typed.</summary>
    internal void RefreshText()
    {
        OnPropertyChanged(nameof(TypeName));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(HasDetail));
    }
}
