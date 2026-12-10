using System.Globalization;
using System.Text;
using Arcon.App.Localization;

namespace Arcon.App.Services;

/// <summary>
/// Builds the printable Emergency Kit (docs/03 §7). It contains the vault id and the Secret Key but never the
/// master password, and it is only written when the user explicitly chooses where to save it. All wording comes
/// from the localizer, so the kit is printed in the language the app is showing.
/// </summary>
public static class EmergencyKit
{
    private const string Style = """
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
        """;

    public static string BuildHtml(string vaultIdHex, string secretKey, DateTimeOffset createdAt, string platformNote)
    {
        var loc = Localizer.Instance;
        var created = createdAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

        var builder = new StringBuilder(Style.Length + 2048);
        builder.Append("<!DOCTYPE html>\n<html lang=\"").Append(Encode(loc.Culture)).Append("\">\n<head>\n")
            .Append("<meta charset=\"utf-8\">\n<title>").Append(Encode(loc[LocalizationKeys.Kit_Title]))
            .Append("</title>\n<style>\n  ").Append(Style).Append("\n</style>\n</head>\n<body>\n")
            .Append("<h1>").Append(Encode(loc[LocalizationKeys.Kit_Title])).Append("</h1>\n")
            .Append("<p class=\"muted\">")
            .Append(Encode(loc.Format(LocalizationKeys.Kit_GeneratedOn, created)))
            .Append("</p>\n\n")
            .Append("<div class=\"warn\">\n  <strong>")
            .Append(Encode(loc[LocalizationKeys.Kit_KeepOfflineTitle]))
            .Append("</strong>\n  ")
            .Append(Encode(loc[LocalizationKeys.Kit_KeepOfflineBody]))
            .Append("\n</div>\n\n")
            .Append("<div class=\"card\">\n  <div class=\"muted\">")
            .Append(Encode(loc[LocalizationKeys.Kit_VaultId]))
            .Append("</div>\n  <div class=\"key\">").Append(Encode(vaultIdHex)).Append("</div>\n</div>\n\n")
            .Append("<div class=\"card\">\n  <div class=\"muted\">")
            .Append(Encode(loc[LocalizationKeys.Kit_SecretKey]))
            .Append("</div>\n  <div class=\"key\">").Append(Encode(secretKey)).Append("</div>\n  <p class=\"muted\">")
            .Append(Encode(loc[LocalizationKeys.Kit_SecretKeyNote]))
            .Append("</p>\n</div>\n\n")
            .Append("<h2>").Append(Encode(loc[LocalizationKeys.Kit_HowToRecover])).Append("</h2>\n<ol>\n  <li>")
            .Append(Encode(loc[LocalizationKeys.Kit_RecoverStepInstall])).Append("</li>\n  <li>")
            .Append(Encode(loc[LocalizationKeys.Kit_RecoverStepOpen])).Append("</li>\n  <li>")
            .Append(Encode(loc[LocalizationKeys.Kit_RecoverStepEnter])).Append("</li>\n</ol>\n\n")
            .Append("<h2>").Append(Encode(loc[LocalizationKeys.Kit_NotIncluded])).Append("</h2>\n<ul>\n  <li>")
            .Append(Encode(loc[LocalizationKeys.Kit_NotIncludedPassword])).Append("</li>\n  <li>")
            .Append(Encode(loc[LocalizationKeys.Kit_NotIncludedItems])).Append("</li>\n</ul>\n\n")
            .Append("<footer>\n  ").Append(Encode(loc[LocalizationKeys.Kit_Footer])).Append(' ')
            .Append(Encode(platformNote)).Append("\n</footer>\n</body>\n</html>\n");

        return builder.ToString();
    }

    private static string Encode(string value) => System.Net.WebUtility.HtmlEncode(value ?? string.Empty);
}
