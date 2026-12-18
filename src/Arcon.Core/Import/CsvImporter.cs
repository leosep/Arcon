using System.Text;
using Arcon.Core.Models;

namespace Arcon.Core.Import;

/// <summary>
/// Reads a generic password-manager CSV (Chrome/Edge/Firefox, Bitwarden, 1Password "CSV" export, LastPass).
/// The header row decides the mapping; unknown columns are ignored. Quoted fields and embedded newlines are handled.
/// </summary>
public static class CsvImporter
{
    private static readonly Dictionary<string, Column> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["name"] = Column.Title,
        ["title"] = Column.Title,
        ["account"] = Column.Title,
        ["username"] = Column.Username,
        ["login_username"] = Column.Username,
        ["user"] = Column.Username,
        ["login"] = Column.Username,
        ["login name"] = Column.Username,
        ["user name"] = Column.Username,
        ["password"] = Column.Password,
        ["login_password"] = Column.Password,
        ["pass"] = Column.Password,
        ["url"] = Column.Url,
        ["login_uri"] = Column.Url,
        ["website"] = Column.Url,
        ["web site"] = Column.Url,
        ["login_url"] = Column.Url,
        ["notes"] = Column.Notes,
        ["note"] = Column.Notes,
        ["comments"] = Column.Notes,
        ["extra"] = Column.Notes,
        ["folder"] = Column.Folder,
        ["grouping"] = Column.Folder,
        ["favorite"] = Column.Favorite,
        ["fav"] = Column.Favorite,
        ["type"] = Column.Type,
        ["totp"] = Column.Totp,
        ["otpauth"] = Column.Totp,
        ["login_totp"] = Column.Totp,
    };

    private enum Column
    {
        Ignored = 0,
        Title,
        Username,
        Password,
        Url,
        Notes,
        Folder,
        Favorite,
        Type,
        Totp,
    }

    public static ImportResult Parse(string csv)
    {
        ArgumentNullException.ThrowIfNull(csv);
        ImportLimits.EnsureSize(Encoding.UTF8.GetByteCount(csv));

        var rows = ParseRows(csv);
        if (rows.Count == 0) throw new FormatException("The CSV file is empty.");

        var header = rows[0].Select(h => h.Trim().Trim('\uFEFF')).ToArray();
        var columns = header.Select(h => Aliases.TryGetValue(h, out var column) ? column : Column.Ignored).ToArray();

        if (!columns.Contains(Column.Title) && !columns.Contains(Column.Password) && !columns.Contains(Column.Username))
        {
            throw new FormatException("The CSV header must contain at least a name/title, a username or a password column.");
        }

        var result = new ImportResult();
        foreach (var row in rows.Skip(1))
        {
            if (result.Total >= ImportLimits.MaxItems)
            {
                throw new FormatException($"The CSV has more than {ImportLimits.MaxItems} rows.");
            }

            if (row.Count == 0 || row.All(string.IsNullOrWhiteSpace))
            {
                continue;
            }

            var payload = BuildItem(row, columns, result);
            if (payload is null)
            {
                result.Skipped++;
                continue;
            }

            result.Items.Add(payload);
        }

        return result;
    }

    private static ItemPayload? BuildItem(List<string> row, Column[] columns, ImportResult result)
    {
        string Value(Column column)
        {
            for (var i = 0; i < columns.Length; i++)
            {
                if (columns[i] == column && i < row.Count)
                {
                    return Truncate(row[i]);
                }
            }

            return string.Empty;
        }

        var title = Value(Column.Title);
        var username = Value(Column.Username);
        var password = Value(Column.Password);
        var url = Value(Column.Url);
        var notes = Value(Column.Notes);
        var folder = Value(Column.Folder);
        var totp = Value(Column.Totp);
        var typeText = Value(Column.Type);

        if (string.IsNullOrWhiteSpace(title) && string.IsNullOrWhiteSpace(url) && string.IsNullOrWhiteSpace(username))
        {
            result.Warn("Skipped a row with no title, username or URL.");
            return null;
        }

        var payload = new ItemPayload
        {
            Title = string.IsNullOrWhiteSpace(title) ? (string.IsNullOrWhiteSpace(url) ? username : url) : title,
            Folder = string.IsNullOrWhiteSpace(folder) ? null : folder,
            Notes = string.IsNullOrWhiteSpace(notes) ? null : notes,
            Favorite = Value(Column.Favorite).Trim().Equals("true", StringComparison.OrdinalIgnoreCase) ||
                       Value(Column.Favorite).Trim() == "1",
        };

        var type = typeText.ToLowerInvariant();
        if (type == "note" || (string.IsNullOrEmpty(password) && string.IsNullOrEmpty(username) &&
                               string.IsNullOrEmpty(url) && !string.IsNullOrEmpty(notes)))
        {
            payload.Type = ItemType.SecureNote;
            payload.SecureNote = new SecureNoteFields { Body = notes };
            payload.Notes = null;
            return payload;
        }

        if (type is "card")
        {
            payload.Type = ItemType.Card;
            payload.Card = new CardFields { Number = password };
            return payload;
        }

        payload.Type = ItemType.Login;
        payload.Login = new LoginFields
        {
            Username = username,
            Password = password,
            TotpSecret = string.IsNullOrWhiteSpace(totp) ? null : totp,
        };
        if (!string.IsNullOrWhiteSpace(url))
        {
            payload.Login.Urls.Add(url);
        }

        return payload;
    }

    /// <summary>RFC 4180-style parser: quoted fields, doubled quotes, CRLF or LF, optional trailing newline.</summary>
    private static List<List<string>> ParseRows(string text)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;
        var i = 0;

        while (i < text.Length)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        field.Append('"');
                        i += 2;
                        continue;
                    }

                    inQuotes = false;
                    i++;
                    continue;
                }

                field.Append(c);
                i++;
                continue;
            }

            switch (c)
            {
                case '"' when field.Length == 0:
                    inQuotes = true;
                    i++;
                    break;
                case ',':
                    row.Add(field.ToString());
                    field.Clear();
                    i++;
                    break;
                case '\r':
                    i++;
                    break;
                case '\n':
                    row.Add(field.ToString());
                    field.Clear();
                    rows.Add(row);
                    row = new List<string>();
                    i++;
                    break;
                default:
                    field.Append(c);
                    i++;
                    break;
            }
        }

        if (inQuotes) throw new FormatException("The CSV file has an unterminated quoted field.");
        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            rows.Add(row);
        }

        return rows;
    }

    private static string Truncate(string value) =>
        value.Length <= ImportLimits.MaxFieldLength ? value : value[..ImportLimits.MaxFieldLength];
}
