using System.Globalization;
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
public partial class ItemDraftViewModel : ObservableObject
{
    private static readonly char[] UrlSeparators = { '\n', '\r' };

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
            ModifiedText = payload.Modified.IsZero ? string.Empty : UnixToLocal(payload.Modified.WallMs).ToString("g", CultureInfo.CurrentCulture),
        };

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
    private string _modifiedText = string.Empty;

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
    private string _totpCode = string.Empty;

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

    public string TypeName => Type switch
    {
        ItemType.Login => "Login",
        ItemType.SecureNote => "Secure note",
        ItemType.Card => "Card",
        ItemType.Identity => "Identity",
        ItemType.ApiKey => "API key",
        _ => "Wi-Fi",
    };

    public string PasswordStrengthText
    {
        get
        {
            var report = PasswordStrength.Evaluate(Password);
            return string.IsNullOrEmpty(Password) ? string.Empty : $"{report.Label} • {report.EntropyBits:0} bits";
        }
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

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Title)) errors.Add("A title is required.");
        if (Type == ItemType.Card && !string.IsNullOrWhiteSpace(CardNumber) && CardNumber.Count(char.IsAsciiDigit) is < 12 or > 19)
        {
            errors.Add("Card numbers are usually 12 to 19 digits long.");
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
                payload.Card = new CardFields
                {
                    CardholderName = CardholderName.Trim(),
                    Number = CardNumber.Replace(" ", string.Empty, StringComparison.Ordinal),
                    ExpiryMonth = CardExpiryMonth.Trim(),
                    ExpiryYear = CardExpiryYear.Trim(),
                    Cvv = CardCvv,
                    Brand = CardBrand.Trim(),
                };
                break;
            case ItemType.Identity:
                payload.Identity = new IdentityFields
                {
                    FirstName = IdentityFirstName.Trim(),
                    LastName = IdentityLastName.Trim(),
                    Email = IdentityEmail.Trim(),
                    Phone = IdentityPhone.Trim(),
                    Address = IdentityAddress.Trim(),
                    City = IdentityCity.Trim(),
                    PostalCode = IdentityPostalCode.Trim(),
                    Country = IdentityCountry.Trim(),
                };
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
                payload.Wifi = new WifiFields
                {
                    Ssid = WifiSsid.Trim(),
                    Password = WifiPassword,
                    Security = string.IsNullOrWhiteSpace(WifiSecurity) ? "WPA2" : WifiSecurity.Trim(),
                };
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
            TotpCode = string.Empty;
            TotpSecondsRemaining = 0;
            return;
        }

        try
        {
            var config = TotpConfig.Parse(TotpSecret);
            var now = DateTimeOffset.UtcNow;
            TotpCode = TotpGenerator.Generate(config, now);
            TotpSecondsRemaining = TotpGenerator.SecondsRemaining(config, now);
        }
        catch (FormatException)
        {
            TotpCode = "invalid secret";
            TotpSecondsRemaining = 0;
        }
    }

    private static DateTimeOffset UnixToLocal(long wallMs) =>
        DateTimeOffset.FromUnixTimeMilliseconds(wallMs).ToLocalTime();
}
