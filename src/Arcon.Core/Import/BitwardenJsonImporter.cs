using System.Text.Json;
using Arcon.Core.Models;

namespace Arcon.Core.Import;

/// <summary>
/// Reads an unencrypted Bitwarden JSON export (docs/00 §3.1). Encrypted exports are rejected: they cannot be decrypted
/// here and guessing would be worse than failing. Parsing is strict, size-limited and never executes anything.
/// </summary>
public static class BitwardenJsonImporter
{
    public static ImportResult Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        ImportLimits.EnsureSize(System.Text.Encoding.UTF8.GetByteCount(json));

        var result = new ImportResult();
        using var document = ParseDocument(json);

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("This is not a Bitwarden JSON export.");
        }

        if (document.RootElement.TryGetProperty("encrypted", out var encrypted) &&
            encrypted.ValueKind == JsonValueKind.True)
        {
            throw new FormatException(
                "This Bitwarden export is encrypted. Export it again without a password, import it, then delete the file.");
        }

        var folders = ReadFolders(document.RootElement);

        if (!document.RootElement.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("The export has no item list.");
        }

        foreach (var element in items.EnumerateArray())
        {
            if (result.Total >= ImportLimits.MaxItems)
            {
                throw new FormatException($"The export has more than {ImportLimits.MaxItems} items.");
            }

            var payload = ReadItem(element, folders, result);
            if (payload is null) continue;
            result.Items.Add(payload);
        }

        return result;
    }

    private static JsonDocument ParseDocument(string json)
    {
        try
        {
            return JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = ImportLimits.MaxJsonDepth });
        }
        catch (JsonException ex)
        {
            throw new FormatException("The file is not valid JSON.", ex);
        }
    }

    private static Dictionary<string, string> ReadFolders(JsonElement root)
    {
        var folders = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!root.TryGetProperty("folders", out var list) || list.ValueKind != JsonValueKind.Array) return folders;

        foreach (var folder in list.EnumerateArray())
        {
            var id = GetString(folder, "id");
            var name = GetString(folder, "name");
            if (!string.IsNullOrEmpty(id) && !string.IsNullOrEmpty(name))
            {
                folders[id] = Truncate(name);
            }
        }

        return folders;
    }

    private static ItemPayload? ReadItem(JsonElement element, Dictionary<string, string> folders, ImportResult result)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            result.Skipped++;
            return null;
        }

        var type = GetInt(element, "type");
        var title = Truncate(GetString(element, "name"));
        if (string.IsNullOrWhiteSpace(title))
        {
            result.Skipped++;
            return null;
        }

        var payload = new ItemPayload
        {
            Title = title,
            Notes = NullIfEmpty(Truncate(GetString(element, "notes"))),
            Favorite = element.TryGetProperty("favorite", out var favorite) && favorite.ValueKind == JsonValueKind.True,
        };

        var folderId = GetString(element, "folderId");
        if (!string.IsNullOrEmpty(folderId) && folders.TryGetValue(folderId, out var folder))
        {
            payload.Folder = folder;
        }

        switch (type)
        {
            case 1: // login
                payload.Type = ItemType.Login;
                payload.Login = ReadLogin(element);
                break;
            case 2: // secure note
                payload.Type = ItemType.SecureNote;
                payload.SecureNote = new SecureNoteFields { Body = "" };
                break;
            case 3: // card
                payload.Type = ItemType.Card;
                payload.Card = ReadCard(element);
                break;
            case 4: // identity
                payload.Type = ItemType.Identity;
                payload.Identity = ReadIdentity(element);
                break;
            default:
                result.Skipped++;
                result.Warn($"Skipped \"{title}\": unsupported Bitwarden item type {type}.");
                return null;
        }

        if (payload.Type == ItemType.Login && payload.Login is not null && string.IsNullOrEmpty(payload.Notes) &&
            string.IsNullOrEmpty(payload.Login.Password) && payload.Login.Urls.Count == 0 &&
            string.IsNullOrEmpty(payload.Login.Username))
        {
            // An empty login is still a valid title-only placeholder; keep it instead of dropping user data.
            payload.Notes = null;
        }

        ReadCustomFields(element, payload);
        return payload;
    }

    private static LoginFields ReadLogin(JsonElement element)
    {
        var login = new LoginFields();
        if (!element.TryGetProperty("login", out var loginElement) || loginElement.ValueKind != JsonValueKind.Object)
        {
            return login;
        }

        login.Username = Truncate(GetString(loginElement, "username"));
        login.Password = Truncate(GetString(loginElement, "password"));
        var totp = GetString(loginElement, "totp");
        login.TotpSecret = NullIfEmpty(Truncate(totp));

        if (loginElement.TryGetProperty("uris", out var uris) && uris.ValueKind == JsonValueKind.Array)
        {
            foreach (var uri in uris.EnumerateArray())
            {
                var value = uri.ValueKind == JsonValueKind.Object ? GetString(uri, "uri") : string.Empty;
                if (!string.IsNullOrWhiteSpace(value))
                {
                    login.Urls.Add(Truncate(value));
                }
            }
        }

        return login;
    }

    private static CardFields ReadCard(JsonElement element)
    {
        var card = new CardFields();
        if (!element.TryGetProperty("card", out var value) || value.ValueKind != JsonValueKind.Object) return card;

        card.CardholderName = Truncate(GetString(value, "cardholderName"));
        card.Number = Truncate(GetString(value, "number"));
        card.ExpiryMonth = Truncate(GetString(value, "expMonth"));
        card.ExpiryYear = Truncate(GetString(value, "expYear"));
        card.Cvv = Truncate(GetString(value, "code"));
        card.Brand = Truncate(GetString(value, "brand"));
        return card;
    }

    private static IdentityFields ReadIdentity(JsonElement element)
    {
        var identity = new IdentityFields();
        if (!element.TryGetProperty("identity", out var value) || value.ValueKind != JsonValueKind.Object) return identity;

        identity.FirstName = Truncate(GetString(value, "firstName"));
        identity.LastName = Truncate(GetString(value, "lastName"));
        identity.Email = Truncate(GetString(value, "email"));
        identity.Phone = Truncate(GetString(value, "phone"));
        identity.Address = Truncate(string.Join(
            ", ",
            new[] { GetString(value, "address1"), GetString(value, "address2"), GetString(value, "address3") }
                .Where(s => !string.IsNullOrWhiteSpace(s))));
        identity.City = Truncate(GetString(value, "city"));
        identity.PostalCode = Truncate(GetString(value, "postalCode"));
        identity.Country = Truncate(GetString(value, "country"));
        identity.PassportNumber = Truncate(GetString(value, "passportNumber"));
        identity.NationalId = Truncate(GetString(value, "ssn"));
        return identity;
    }

    private static void ReadCustomFields(JsonElement element, ItemPayload payload)
    {
        if (!element.TryGetProperty("fields", out var fields) || fields.ValueKind != JsonValueKind.Array) return;

        foreach (var field in fields.EnumerateArray())
        {
            if (field.ValueKind != JsonValueKind.Object) continue;
            var label = Truncate(GetString(field, "name"));
            var value = Truncate(GetString(field, "value"));
            if (string.IsNullOrEmpty(label) && string.IsNullOrEmpty(value)) continue;

            var type = GetInt(field, "type");
            payload.CustomFields.Add(new CustomField
            {
                Label = label,
                Value = value,
                Hidden = type == 1, // Bitwarden: 0 text, 1 hidden, 2 boolean, 3 linked
            });
        }
    }

    private static string GetString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object &&
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static int GetInt(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : 0;

    private static string? NullIfEmpty(string value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static string Truncate(string value) =>
        value.Length <= ImportLimits.MaxFieldLength ? value : value[..ImportLimits.MaxFieldLength];
}
