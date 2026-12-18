using System.Globalization;
using Arcon.App.Localization;
using Arcon.Core.Generator;
using Arcon.Core.Models;
using Arcon.Core.Totp;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Arcon.App.ViewModels;

/// <summary>A row in the vault list (never contains secrets beyond the title).</summary>
public sealed class ItemRowViewModel
{
    public required string Id { get; init; }

    public required string Title { get; init; }

    public required string Subtitle { get; init; }

    public required string Glyph { get; init; }

    public bool Favorite { get; init; }

    public bool IsDeleted { get; init; }
}

/// <summary>Editable form state for one item. Passwords only live here while the editor is open.</summary>
public partial class ItemDraftViewModel : LocalizedObservableObject
{
    private static readonly char[] UrlSeparators = { '\n', '\r' };

    private DateTimeOffset? _modified;
    private string _totpCodeValue = string.Empty;
    private bool _totpInvalid;

    private ItemDraftViewModel()
    {
    }

    public static ItemDraftViewModel New(ItemType type) => new() { IsNew = true, Type = type };

    public static ItemDraftViewModel FromPayload(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var draft = new ItemDraftViewModel
        {
            IsNew = false,
            Id = payload.Id,
            Type = payload.Type,
            Title = payload.Title,
            Folder = payload.Folder ?? string.Empty,
            TagsText = string.Join(", ", payload.Tags),
            Favorite = payload.Favorite,
            Notes = payload.Notes ?? string.Empty,
            IsDeleted = payload.IsDeleted,
        };

        draft._modified = payload.Modified.IsZero ? null : UnixToLocal(payload.Modified.WallMs);

        if (payload.Login is { } login)
        {
            draft.Username = login.Username;
            draft.Password = login.Password;
            draft.Url = string.Join(Environment.NewLine, login.Urls);
            draft.TotpSecret = login.TotpSecret ?? string.Empty;
        }

        if (payload.SecureNote is { } note) draft.NoteBody = note.Body;
        if (payload.Card is { } card)
        {
            draft.CardholderName = card.CardholderName;
            draft.CardNumber = card.Number;
            draft.CardExpiryMonth = card.ExpiryMonth;
            draft.CardExpiryYear = card.ExpiryYear;
            draft.CardCvv = card.Cvv;
            draft.CardBrand = card.Brand;
        }

        if (payload.Identity is { } identity)
        {
            draft.IdentityFirstName = identity.FirstName;
            draft.IdentityLastName = identity.LastName;
            draft.IdentityEmail = identity.Email;
            draft.IdentityPhone = identity.Phone;
            draft.IdentityAddress = identity.Address;
            draft.IdentityCity = identity.City;
            draft.IdentityPostalCode = identity.PostalCode;
            draft.IdentityCountry = identity.Country;
        }

        if (payload.ApiKey is { } apiKey)
        {
            draft.ApiKeyName = apiKey.KeyName;
            draft.ApiKeyClientId = apiKey.ClientId;
            draft.ApiKeySecret = apiKey.Secret;
            draft.ApiKeyEndpoint = apiKey.Endpoint;
        }

        if (payload.Wifi is { } wifi)
        {
            draft.WifiSsid = wifi.Ssid;
            draft.WifiPassword = wifi.Password;
            draft.WifiSecurity = wifi.Security;
        }

        draft.PasswordHistoryCount = payload.History.Count;
        return draft;
    }

    [ObservableProperty]
    private bool _isNew;

    [ObservableProperty]
    private bool _isDeleted;

    [ObservableProperty]
    private string _id = string.Empty;

    [ObservableProperty]
    private ItemType _type;

    [ObservableProperty]
    private string _title = string.Empty;

    [ObservableProperty]
    private string _folder = string.Empty;

    [ObservableProperty]
    private string _tagsText = string.Empty;

    [ObservableProperty]
    private bool _favorite;

    [ObservableProperty]
    private string _notes = string.Empty;

    [ObservableProperty]
    private int _passwordHistoryCount;

    [ObservableProperty]
    private string _username = string.Empty;

    [ObservableProperty]
    private string _password = string.Empty;

    [ObservableProperty]
    private string _url = string.Empty;

    [ObservableProperty]
    private string _totpSecret = string.Empty;

    [ObservableProperty]
    private int _totpSecondsRemaining;

    [ObservableProperty]
    private string _noteBody = string.Empty;

    [ObservableProperty]
    private string _cardholderName = string.Empty;

    [ObservableProperty]
    private string _cardNumber = string.Empty;

    [ObservableProperty]
    private string _cardExpiryMonth = string.Empty;

    [ObservableProperty]
    private string _cardExpiryYear = string.Empty;

    [ObservableProperty]
    private string _cardCvv = string.Empty;

    [ObservableProperty]
    private string _cardBrand = string.Empty;

    [ObservableProperty]
    private string _identityFirstName = string.Empty;

    [ObservableProperty]
    private string _identityLastName = string.Empty;

    [ObservableProperty]
    private string _identityEmail = string.Empty;

    [ObservableProperty]
    private string _identityPhone = string.Empty;

    [ObservableProperty]
    private string _identityAddress = string.Empty;

    [ObservableProperty]
    private string _identityCity = string.Empty;

    [ObservableProperty]
    private string _identityPostalCode = string.Empty;

    [ObservableProperty]
    private string _identityCountry = string.Empty;

    [ObservableProperty]
    private string _apiKeyName = string.Empty;

    [ObservableProperty]
    private string _apiKeyClientId = string.Empty;

    [ObservableProperty]
    private string _apiKeySecret = string.Empty;

    [ObservableProperty]
    private string _apiKeyEndpoint = string.Empty;

    [ObservableProperty]
    private string _wifiSsid = string.Empty;

    [ObservableProperty]
    private string _wifiPassword = string.Empty;

    [ObservableProperty]
    private string _wifiSecurity = "WPA2";

    public bool IsLogin => Type == ItemType.Login;

    public bool IsSecureNote => Type == ItemType.SecureNote;

    public bool IsCard => Type == ItemType.Card;

    public bool IsIdentity => Type == ItemType.Identity;

    public bool IsApiKey => Type == ItemType.ApiKey;

    public bool IsWifi => Type == ItemType.Wifi;

    public bool HasTotp => !string.IsNullOrWhiteSpace(TotpSecret);

    /// <summary>Empty when there is no TOTP secret; the localized error when the secret cannot be parsed.</summary>
    public string TotpCode => _totpInvalid ? Loc[LocalizationKeys.Totp_InvalidSecret] : _totpCodeValue;

    public bool HasValidTotp => !_totpInvalid && _totpCodeValue.Length > 0;

    public string TotpSecondsText => Loc.Format(LocalizationKeys.Vault_TotpSeconds, TotpSecondsRemaining);

    public string ModifiedText => _modified?.ToString("g", CultureInfo.CurrentCulture) ?? string.Empty;

    public string TypeName => Type switch
    {
        ItemType.Login => Loc[LocalizationKeys.ItemType_Login],
        ItemType.SecureNote => Loc[LocalizationKeys.ItemType_SecureNote],
        ItemType.Card => Loc[LocalizationKeys.ItemType_Card],
        ItemType.Identity => Loc[LocalizationKeys.ItemType_Identity],
        ItemType.ApiKey => Loc[LocalizationKeys.ItemType_ApiKey],
        _ => Loc[LocalizationKeys.ItemType_Wifi],
    };

    public string PasswordStrengthText
    {
        get
        {
            if (string.IsNullOrEmpty(Password)) return string.Empty;
            var report = PasswordStrength.Evaluate(Password);
            return Loc.Format(
                LocalizationKeys.Vault_StrengthBits,
                ErrorText.Strength(report.Level),
                report.EntropyBits);
        }
    }

    protected override void OnCultureChanged()
    {
        OnPropertyChanged(nameof(TypeName));
        OnPropertyChanged(nameof(PasswordStrengthText));
        OnPropertyChanged(nameof(TotpCode));
        OnPropertyChanged(nameof(TotpSecondsText));
        OnPropertyChanged(nameof(ModifiedText));
    }

    partial void OnTypeChanged(ItemType value)
    {
        OnPropertyChanged(nameof(IsLogin));
        OnPropertyChanged(nameof(IsSecureNote));
        OnPropertyChanged(nameof(IsCard));
        OnPropertyChanged(nameof(IsIdentity));
        OnPropertyChanged(nameof(IsApiKey));
        OnPropertyChanged(nameof(IsWifi));
        OnPropertyChanged(nameof(TypeName));
    }

    partial void OnPasswordChanged(string value)
    {
        OnPropertyChanged(nameof(PasswordStrengthText));
    }

    partial void OnTotpSecretChanged(string value)
    {
        OnPropertyChanged(nameof(HasTotp));
    }

    partial void OnTotpSecondsRemainingChanged(int value)
    {
        OnPropertyChanged(nameof(TotpSecondsText));
    }

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Title)) errors.Add(Loc[LocalizationKeys.Vault_ErrorTitleRequired]);
        if (Type == ItemType.Card && !string.IsNullOrWhiteSpace(CardNumber) && CardNumber.Count(char.IsAsciiDigit) is < 12 or > 19)
        {
            errors.Add(Loc[LocalizationKeys.Vault_ErrorCardNumber]);
        }

        return errors;
    }

    public void Apply(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        payload.Type = Type;
        payload.Title = Title.Trim();
        payload.Folder = string.IsNullOrWhiteSpace(Folder) ? null : Folder.Trim();
        payload.Tags = TagsText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        payload.Favorite = Favorite;
        payload.Notes = string.IsNullOrWhiteSpace(Notes) ? null : Notes;

        // Edit the stored object instead of replacing it: it also has fields the editor does not show (passport number,
        // national id, card PIN, hidden network), and a new object would erase them.
        switch (Type)
        {
            case ItemType.Login:
                payload.Login = new LoginFields
                {
                    Username = Username.Trim(),
                    Password = Password,
                    Urls = Url.Split(UrlSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(),
                    TotpSecret = string.IsNullOrWhiteSpace(TotpSecret) ? null : TotpSecret.Trim(),
                };
                break;
            case ItemType.SecureNote:
                payload.SecureNote = new SecureNoteFields { Body = NoteBody };
                break;
            case ItemType.Card:
                var card = payload.Card ??= new CardFields();
                card.CardholderName = CardholderName.Trim();
                card.Number = CardNumber.Replace(" ", string.Empty, StringComparison.Ordinal);
                card.ExpiryMonth = CardExpiryMonth.Trim();
                card.ExpiryYear = CardExpiryYear.Trim();
                card.Cvv = CardCvv;
                card.Brand = CardBrand.Trim();
                break;
            case ItemType.Identity:
                var identity = payload.Identity ??= new IdentityFields();
                identity.FirstName = IdentityFirstName.Trim();
                identity.LastName = IdentityLastName.Trim();
                identity.Email = IdentityEmail.Trim();
                identity.Phone = IdentityPhone.Trim();
                identity.Address = IdentityAddress.Trim();
                identity.City = IdentityCity.Trim();
                identity.PostalCode = IdentityPostalCode.Trim();
                identity.Country = IdentityCountry.Trim();
                break;
            case ItemType.ApiKey:
                payload.ApiKey = new ApiKeyFields
                {
                    KeyName = ApiKeyName.Trim(),
                    ClientId = ApiKeyClientId.Trim(),
                    Secret = ApiKeySecret,
                    Endpoint = ApiKeyEndpoint.Trim(),
                };
                break;
            case ItemType.Wifi:
                var wifi = payload.Wifi ??= new WifiFields();
                wifi.Ssid = WifiSsid.Trim();
                wifi.Password = WifiPassword;
                wifi.Security = string.IsNullOrWhiteSpace(WifiSecurity) ? "WPA2" : WifiSecurity.Trim();
                break;
            default:
                throw new InvalidOperationException("Unknown item type.");
        }
    }

    public ItemPayload BuildNew()
    {
        var payload = new ItemPayload { Id = string.Empty, Type = Type };
        Apply(payload);
        return payload;
    }

    public void UpdateTotp()
    {
        if (!HasTotp)
        {
            _totpCodeValue = string.Empty;
            _totpInvalid = false;
            TotpSecondsRemaining = 0;
            NotifyTotp();
            return;
        }

        try
        {
            var config = TotpConfig.Parse(TotpSecret);
            var now = DateTimeOffset.UtcNow;
            _totpCodeValue = TotpGenerator.Generate(config, now);
            _totpInvalid = false;
            TotpSecondsRemaining = TotpGenerator.SecondsRemaining(config, now);
        }
        catch (FormatException)
        {
            _totpCodeValue = string.Empty;
            _totpInvalid = true;
            TotpSecondsRemaining = 0;
        }

        NotifyTotp();
    }

    /// <summary>Releases the decrypted fields held by the editor; the instance must not be used afterwards.</summary>
    public void Dispose() => StopListeningForCultureChanges();

    private void NotifyTotp()
    {
        OnPropertyChanged(nameof(TotpCode));
        OnPropertyChanged(nameof(HasValidTotp));
        OnPropertyChanged(nameof(TotpSecondsText));
    }

    private static DateTimeOffset UnixToLocal(long wallMs) =>
        DateTimeOffset.FromUnixTimeMilliseconds(wallMs).ToLocalTime();
}
