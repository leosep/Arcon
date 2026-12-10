using System.Collections.ObjectModel;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.Core;
using Arcon.Core.Generator;
using Arcon.Core.Models;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Arcon.App.ViewModels;

public enum VaultListFilter
{
    All,
    Favorites,
    Logins,
    Notes,
    Cards,
    Identities,
    ApiKeys,
    Wifi,
    Trash,
}

/// <summary>
/// The unlocked vault: list, search, detail, editor, generator and security summary.
/// Only titles and usernames are kept in the search index (docs/01 §5); nothing is persisted in plaintext.
/// </summary>
public sealed partial class VaultViewModel : LocalizedObservableObject, IDisposable
{
    private readonly IShell _shell;
    private readonly DispatcherTimer _totpTimer;
    private bool _disposed;

    public VaultViewModel(IShell shell)
    {
        ArgumentNullException.ThrowIfNull(shell);
        _shell = shell;
        Generator = new GeneratorViewModel(shell, ApplyGeneratedSecret);

        _totpTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, OnTotpTick);
        _totpTimer.Start();

        Refresh();
    }

    public ObservableCollection<ItemRowViewModel> Items { get; } = new();

    public GeneratorViewModel Generator { get; }

    [ObservableProperty]
    private string _searchText = string.Empty;

    [ObservableProperty]
    private VaultListFilter _filter = VaultListFilter.All;

    [ObservableProperty]
    private ItemRowViewModel? _selectedRow;

    [ObservableProperty]
    private ItemDraftViewModel? _draft;

    [ObservableProperty]
    private bool _isEditing;

    [ObservableProperty]
    private bool _isNew;

    [ObservableProperty]
    private bool _isPasswordVisible;

    [ObservableProperty]
    private bool _isGeneratorOpen;

    [ObservableProperty]
    private string _errorMessage = string.Empty;

    [ObservableProperty]
    private string _listSummary = string.Empty;

    [ObservableProperty]
    private string _securitySummary = string.Empty;

    [ObservableProperty]
    private int _weakCount;

    [ObservableProperty]
    private int _reusedCount;

    [ObservableProperty]
    private int _totalCount;

    [ObservableProperty]
    private int _trashCount;

    [ObservableProperty]
    private bool _isToastVisible;

    [ObservableProperty]
    private string _toastText = string.Empty;

    public string FolderName => _shell.Vault.VaultDirectory;

    public bool HasSelection => SelectedRow is not null;

    public bool ShowEmptyState => Items.Count == 0;

    public bool HasDraft => Draft is not null;

    public bool ShowEditor => Draft is not null && IsEditing;

    public bool ShowReader => Draft is not null && !IsEditing;

    public bool HasError => ErrorMessage.Length > 0;

    public string FilterTitle => Filter switch
    {
        VaultListFilter.All => Loc[LocalizationKeys.Vault_FilterAll],
        VaultListFilter.Favorites => Loc[LocalizationKeys.Vault_FilterFavorites],
        VaultListFilter.Logins => Loc[LocalizationKeys.Vault_FilterLogins],
        VaultListFilter.Notes => Loc[LocalizationKeys.Vault_FilterNotes],
        VaultListFilter.Cards => Loc[LocalizationKeys.Vault_FilterCards],
        VaultListFilter.Identities => Loc[LocalizationKeys.Vault_FilterIdentities],
        VaultListFilter.ApiKeys => Loc[LocalizationKeys.Vault_FilterApiKeys],
        VaultListFilter.Wifi => Loc[LocalizationKeys.Vault_FilterWifi],
        _ => Loc[LocalizationKeys.Vault_FilterTrash],
    };

    protected override void OnCultureChanged()
    {
        OnPropertyChanged(nameof(FilterTitle));
        if (_disposed) return;
        Refresh();
    }

    partial void OnSearchTextChanged(string value) => Refresh();

    partial void OnFilterChanged(VaultListFilter value)
    {
        OnPropertyChanged(nameof(FilterTitle));
        Refresh();
    }

    partial void OnSelectedRowChanged(ItemRowViewModel? value)
    {
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(HasDraft));
        IsEditing = false;
        IsPasswordVisible = false;
        IsNew = false;

        Draft?.Dispose();

        if (value is null)
        {
            Draft = null;
            return;
        }

        var item = _shell.Vault.Current?.Document.Find(value.Id);
        Draft = item is null ? null : ItemDraftViewModel.FromPayload(item.Payload);
    }

    partial void OnDraftChanged(ItemDraftViewModel? value)
    {
        OnPropertyChanged(nameof(HasDraft));
        OnPropertyChanged(nameof(ShowEditor));
        OnPropertyChanged(nameof(ShowReader));
    }

    partial void OnIsEditingChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowEditor));
        OnPropertyChanged(nameof(ShowReader));
    }

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));

    partial void OnIsGeneratorOpenChanged(bool value)
    {
        if (value) Generator.GenerateCommand.Execute(null);
    }

    [RelayCommand]
    private void SetFilter(string? filter)
    {
        if (Enum.TryParse<VaultListFilter>(filter, ignoreCase: true, out var parsed))
        {
            Filter = parsed;
        }
    }

    [RelayCommand]
    private async Task NewItemAsync(string? typeName)
    {
        if (!Enum.TryParse<ItemType>(typeName, ignoreCase: true, out var type))
        {
            type = ItemType.Login;
        }

        SelectedRow = null;
        Draft = ItemDraftViewModel.New(type);
        IsNew = true;
        IsEditing = true;
        IsPasswordVisible = true;
        ErrorMessage = string.Empty;
        await Task.CompletedTask;
    }

    [RelayCommand]
    private void Edit()
    {
        if (Draft is null) return;
        IsEditing = true;
        IsPasswordVisible = true;
    }

    [RelayCommand]
    private void CancelEdit()
    {
        ErrorMessage = string.Empty;
        if (IsNew)
        {
            Draft = null;
            IsNew = false;
            IsEditing = false;
            return;
        }

        IsEditing = false;
        IsPasswordVisible = false;
        var row = SelectedRow;
        SelectedRow = null;
        SelectedRow = row;
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (Draft is null) return;

        var errors = Draft.Validate();
        if (errors.Count > 0)
        {
            ErrorMessage = string.Join(Environment.NewLine, errors);
            return;
        }

        ErrorMessage = string.Empty;
        try
        {
            string savedId;
            if (IsNew)
            {
                var payload = Draft.BuildNew();
                savedId = _shell.Vault.AddItem(payload).Id;
            }
            else
            {
                savedId = Draft.Id;
                _shell.Vault.UpdateItem(savedId, payload => Draft.Apply(payload));
            }

            await _shell.SaveAsync().ConfigureAwait(true);
            IsEditing = false;
            IsNew = false;
            IsPasswordVisible = false;
            Refresh(savedId);
            ShowToast(Loc[LocalizationKeys.Vault_StatusSaved]);
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
        catch (IOException ex)
        {
            ErrorMessage = Loc.Format(LocalizationKeys.Vault_ErrorWrite, ex.Message);
        }
    }

    [RelayCommand]
    private async Task DeleteAsync()
    {
        if (Draft is null || IsNew) return;

        try
        {
            _shell.Vault.DeleteItem(Draft.Id);
            await _shell.SaveAsync().ConfigureAwait(true);
            Draft = null;
            IsEditing = false;
            Refresh();
            ShowToast(Loc[LocalizationKeys.Vault_StatusMovedToTrash]);
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
    }

    [RelayCommand]
    private async Task RestoreAsync()
    {
        if (Draft is null) return;

        try
        {
            _shell.Vault.RestoreItem(Draft.Id);
            await _shell.SaveAsync().ConfigureAwait(true);
            Refresh(Draft.Id);
            ShowToast(Loc[LocalizationKeys.Vault_StatusRestored]);
        }
        catch (ArconException ex)
        {
            ErrorMessage = ErrorText.Describe(ex);
        }
    }

    [RelayCommand]
    private void ToggleFavorite()
    {
        if (Draft is null) return;
        Draft.Favorite = !Draft.Favorite;
        if (!IsNew)
        {
            _shell.Vault.UpdateItem(Draft.Id, payload => payload.Favorite = Draft.Favorite);
            _ = _shell.SaveAsync();
            Refresh(Draft.Id);
        }
    }

    [RelayCommand]
    private void TogglePasswordVisibility() => IsPasswordVisible = !IsPasswordVisible;

    [RelayCommand]
    private async Task CopyPasswordAsync()
    {
        if (Draft is null) return;
        var secret = Draft.Type switch
        {
            ItemType.Login => Draft.Password,
            ItemType.Wifi => Draft.WifiPassword,
            ItemType.ApiKey => Draft.ApiKeySecret,
            ItemType.Card => Draft.CardCvv,
            _ => string.Empty,
        };

        if (string.IsNullOrEmpty(secret))
        {
            ShowToast(Loc[LocalizationKeys.Vault_StatusNothingToCopy]);
            return;
        }

        await _shell.Clipboard
            .CopySensitiveAsync(secret, TimeSpan.FromSeconds(_shell.Settings.Current.ClipboardClearSeconds))
            .ConfigureAwait(true);
        ShowToast(Loc.Format(LocalizationKeys.Vault_StatusCopied, _shell.Settings.Current.ClipboardClearSeconds));
    }

    [RelayCommand]
    private async Task CopyUsernameAsync()
    {
        if (Draft is null || string.IsNullOrEmpty(Draft.Username)) return;
        await _shell.Clipboard
            .CopySensitiveAsync(Draft.Username, TimeSpan.FromSeconds(_shell.Settings.Current.ClipboardClearSeconds))
            .ConfigureAwait(true);
        ShowToast(Loc[LocalizationKeys.Vault_StatusUsernameCopied]);
    }

    [RelayCommand]
    private async Task CopyUrlAsync()
    {
        var url = Draft?.Url.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
        if (string.IsNullOrEmpty(url)) return;
        await _shell.Clipboard.CopyAsync(url).ConfigureAwait(true);
        ShowToast(Loc[LocalizationKeys.Vault_StatusUrlCopied]);
    }

    [RelayCommand]
    private async Task CopyTotpAsync()
    {
        if (Draft?.HasValidTotp != true) return;
        await _shell.Clipboard
            .CopySensitiveAsync(Draft.TotpCode, TimeSpan.FromSeconds(_shell.Settings.Current.ClipboardClearSeconds))
            .ConfigureAwait(true);
        ShowToast(Loc[LocalizationKeys.Vault_StatusTotpCopied]);
    }

    [RelayCommand]
    private void ToggleGenerator() => IsGeneratorOpen = !IsGeneratorOpen;

    [RelayCommand]
    private void OpenSettings()
    {
        _shell.NoteActivity();
        _shell.Navigate(new SettingsViewModel(_shell, this));
    }

    [RelayCommand]
    private void LockVault() => _shell.Lock();

    private void ApplyGeneratedSecret(string secret)
    {
        if (Draft is null) return;
        switch (Draft.Type)
        {
            case ItemType.Wifi:
                Draft.WifiPassword = secret;
                break;
            case ItemType.ApiKey:
                Draft.ApiKeySecret = secret;
                break;
            default:
                Draft.Password = secret;
                break;
        }

        IsPasswordVisible = true;
    }

    /// <summary>Rebuilds the visible list from the decrypted document.</summary>
    public void Refresh(string? selectId = null)
    {
        var document = _shell.Vault.Current?.Document;
        if (document is null) return;

        selectId ??= SelectedRow?.Id;

        var query = document.Items.AsEnumerable();
        query = Filter switch
        {
            VaultListFilter.Trash => query.Where(i => i.IsDeleted),
            VaultListFilter.Favorites => query.Where(i => !i.IsDeleted && i.Payload.Favorite),
            VaultListFilter.Logins => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.Login),
            VaultListFilter.Notes => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.SecureNote),
            VaultListFilter.Cards => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.Card),
            VaultListFilter.Identities => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.Identity),
            VaultListFilter.ApiKeys => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.ApiKey),
            VaultListFilter.Wifi => query.Where(i => !i.IsDeleted && i.Payload.Type == ItemType.Wifi),
            _ => query.Where(i => !i.IsDeleted),
        };

        var search = SearchText.Trim();
        if (search.Length > 0)
        {
            query = query.Where(i =>
                i.Payload.Title.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                (i.Payload.Login?.Username.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (i.Payload.Login?.Urls.Any(u => u.Contains(search, StringComparison.OrdinalIgnoreCase)) ?? false) ||
                i.Payload.Tags.Any(t => t.Contains(search, StringComparison.OrdinalIgnoreCase)));
        }

        var rows = query
            .Select(ToRow)
            .OrderByDescending(r => r.Favorite)
            .ThenBy(r => r.Title, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

        Items.Clear();
        foreach (var row in rows) Items.Add(row);

        TotalCount = document.Items.Count(i => !i.IsDeleted);
        TrashCount = document.Items.Count(i => i.IsDeleted);
        ListSummary = rows.Count == 1
            ? Loc[LocalizationKeys.Vault_ItemCountOne]
            : Loc.Format(LocalizationKeys.Vault_ItemCountMany, rows.Count);
        OnPropertyChanged(nameof(ShowEmptyState));

        UpdateSecuritySummary(document);

        var next = selectId is null ? null : Items.FirstOrDefault(r => string.Equals(r.Id, selectId, StringComparison.Ordinal));
        if (next is not null)
        {
            SelectedRow = next;
        }
        else if (SelectedRow is not null && !Items.Any(r => r.Id == SelectedRow.Id))
        {
            SelectedRow = Items.FirstOrDefault();
        }
    }

    private static ItemRowViewModel ToRow(VaultItem item)
    {
        var payload = item.Payload;
        var subtitle = payload.Type switch
        {
            ItemType.Login => string.IsNullOrWhiteSpace(payload.Login?.Username) ? payload.Login?.Urls.FirstOrDefault() ?? string.Empty : payload.Login!.Username,
            ItemType.SecureNote => Loc[LocalizationKeys.ItemType_SecureNote],
            ItemType.Card => payload.Card is null ? Loc[LocalizationKeys.ItemType_Card] : Last4(payload.Card.Number),
            ItemType.Identity => string.Join(' ', new[] { payload.Identity?.FirstName, payload.Identity?.LastName }
                .Where(s => !string.IsNullOrWhiteSpace(s))),
            ItemType.ApiKey => payload.ApiKey?.KeyName ?? Loc[LocalizationKeys.ItemType_ApiKey],
            _ => payload.Wifi?.Ssid ?? Loc[LocalizationKeys.ItemType_Wifi],
        };

        return new ItemRowViewModel
        {
            Id = payload.Id,
            Title = string.IsNullOrWhiteSpace(payload.Title) ? Loc[LocalizationKeys.Vault_Untitled] : payload.Title,
            Subtitle = subtitle ?? string.Empty,
            Glyph = payload.Type switch
            {
                ItemType.Login => "L",
                ItemType.SecureNote => "N",
                ItemType.Card => "C",
                ItemType.Identity => "I",
                ItemType.ApiKey => "K",
                _ => "W",
            },
            Favorite = payload.Favorite,
            IsDeleted = payload.IsDeleted,
        };
    }

    private static string Last4(string number) =>
        number.Length <= 4 ? number : "•••• " + number[^4..];

    private void UpdateSecuritySummary(VaultDocument document)
    {
        var active = document.Items.Where(i => !i.IsDeleted).ToList();
        var passwords = active
            .Select(i => i.Payload.PrimarySecret())
            .Where(p => !string.IsNullOrEmpty(p))
            .ToList();

        WeakCount = passwords.Count(p => !PasswordStrength.Evaluate(p).IsAcceptable);
        ReusedCount = passwords
            .GroupBy(p => p, StringComparer.Ordinal)
            .Count(g => g.Count() > 1);

        var notes = new List<string>();
        if (WeakCount > 0) notes.Add(Loc.Format(LocalizationKeys.Vault_SecurityWeak, WeakCount));
        if (ReusedCount > 0) notes.Add(Loc.Format(LocalizationKeys.Vault_SecurityReused, ReusedCount));
        SecuritySummary = notes.Count == 0
            ? Loc[LocalizationKeys.Vault_SecurityClean]
            : Loc.Format(LocalizationKeys.Vault_SecurityNeedsAttention, string.Join(" · ", notes));
    }

    private void OnTotpTick(object? sender, EventArgs e)
    {
        if (Draft is null || !Draft.HasTotp) return;
        Draft.UpdateTotp();
    }

    private async void ShowToast(string message)
    {
        ToastText = message;
        IsToastVisible = true;
        await Task.Delay(TimeSpan.FromSeconds(4)).ConfigureAwait(true);
        IsToastVisible = false;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopListeningForCultureChanges();
        _totpTimer.Stop();
        Generator.Dispose();
        Draft?.Dispose();
        Draft = null;
    }
}
