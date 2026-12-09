using System.Globalization;
using System.Text;

namespace Arcon.App.Services;

/// <summary>
/// Builds the printable Emergency Kit (docs/03 §7). It contains the vault id and the Secret Key but never the
/// master password, and it is only written when the user explicitly chooses where to save it.
/// </summary>
public static class EmergencyKit
{
    private const string Template = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <title>Arcon Emergency Kit</title>
        <style>
          body { font-family: "Segoe UI", system-ui, sans-serif; margin: 2.5rem auto; max-width: 46rem; color: #16181d; line-height: 1.5; }
          h1 { font-size: 1.6rem; margin-bottom: 0.2rem; }
          h2 { font-size: 1.15rem; margin-top: 1.6rem; }
          .muted { color: #5b6270; font-size: 0.9rem; }
          .warn { border: 2px solid #b3261e; background: #fff4f3; padding: 1rem; border-radius: 8px; margin: 1.5rem 0; }
          .card { border: 1px solid #d7dbe3; border-radius: 10px; padding: 1rem 1.2rem; margin: 1rem 0; background: #fbfcfe; }
          .key { font-family: Consolas, "Courier New", monospace; font-size: 1.35rem; letter-spacing: 0.03em; overflow-wrap: anywhere; }
          ul, ol { padding-left: 1.2rem; }
          footer { margin-top: 2.5rem; font-size: 0.85rem; color: #5b6270; }
          @media print { .warn { border-color: #000; } body { margin: 0; } }
        </style>
        </head>
        <body>
        <h1>Arcon Emergency Kit</h1>
        <p class="muted">Generated on {{CREATED}}</p>

        <div class="warn">
          <strong>Keep this document offline and private.</strong>
          Anyone holding the Secret Key below together with your master password can open your vault.
          Arcon cannot recover either of them: if both are lost, the data is gone forever.
        </div>

        <div class="card">
          <div class="muted">Vault id</div>
          <div class="key">{{VAULT_ID}}</div>
        </div>

        <div class="card">
          <div class="muted">Secret Key</div>
          <div class="key">{{SECRET_KEY}}</div>
          <p class="muted">The Secret Key is never stored in the cloud and never leaves your devices.</p>
        </div>

        <h2>How to recover</h2>
        <ol>
          <li>Install Arcon on a trusted device.</li>
          <li>Open the vault file and choose <em>Unlock</em>.</li>
          <li>Enter your master password and the Secret Key printed above.</li>
        </ol>

        <h2>What is not in this document</h2>
        <ul>
          <li>Your master password. Memorize it, or store it separately.</li>
          <li>Any item, note or password from the vault.</li>
        </ul>

        <footer>
          Store the printed copy somewhere physically safe, or keep the file in an offline, encrypted location.
          Do not email it or upload it to a cloud drive in plain text. {{NOTE}}
        </footer>
        </body>
        </html>
        """;

    public static string BuildHtml(string vaultIdHex, string secretKey, DateTimeOffset createdAt, string platformNote)
    {
        var created = createdAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var builder = new StringBuilder(Template.Length + 128);
        builder.Append(Template);
        builder.Replace("{{CREATED}}", WebUtilityHtml(created));
        builder.Replace("{{VAULT_ID}}", WebUtilityHtml(vaultIdHex));
        builder.Replace("{{SECRET_KEY}}", WebUtilityHtml(secretKey));
        builder.Replace("{{NOTE}}", WebUtilityHtml(platformNote));
        return builder.ToString();
    }

    private static string WebUtilityHtml(string value) =>
        System.Net.WebUtility.HtmlEncode(value ?? string.Empty);
}
