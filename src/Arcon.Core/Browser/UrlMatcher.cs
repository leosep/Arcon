namespace Arcon.Core.Browser;

/// <summary>How a page URL relates to a stored item URL. Higher is stronger (docs/02 T8).</summary>
public enum UrlMatchStrength
{
    /// <summary>Never fill.</summary>
    None = 0,

    /// <summary>Same host and port after ignoring a single leading <c>www.</c>.</summary>
    WwwAlias = 1,

    /// <summary>Exactly the same scheme, host and port.</summary>
    ExactHost = 2,
}

public readonly record struct UrlMatch(UrlMatchStrength Strength)
{
    public static UrlMatch NoMatch => new(UrlMatchStrength.None);

    public bool IsMatch => Strength != UrlMatchStrength.None;

    /// <summary>Weak matches deserve a visible warning before a credential is filled.</summary>
    public bool NeedsWarning => Strength == UrlMatchStrength.WwwAlias;
}

/// <summary>
/// Strict URL matching for browser autofill. Deliberately conservative: a wrong match leaks a password to a phishing
/// site, while a missed match only means "no autofill offered". Comparisons use <see cref="Uri.IdnHost"/> so
/// internationalised names are compared in their punycode form.
/// </summary>
public static class UrlMatcher
{
    /// <summary>Only these schemes are ever filled.</summary>
    public static bool IsFillableScheme(Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp;

    /// <summary>
    /// Compares a stored item URL with the URL of the page that asks for a credential.
    /// A bare host ("example.com") is read as https.
    /// </summary>
    public static UrlMatch Match(string? storedUrl, Uri? page)
    {
        if (page is null || !page.IsAbsoluteUri || !IsFillableScheme(page)) return UrlMatch.NoMatch;
        if (!TryCreateStored(storedUrl, out var stored)) return UrlMatch.NoMatch;

        // An https entry is never filled into a plain-http page (downgrade); http -> https is allowed because the
        // credential still travels over TLS to the same host.
        var schemeOk = string.Equals(stored.Scheme, page.Scheme, StringComparison.Ordinal) ||
                       (stored.Scheme == Uri.UriSchemeHttp && page.Scheme == Uri.UriSchemeHttps);
        if (!schemeOk) return UrlMatch.NoMatch;

        // Default ports are "the same place" even across the http -> https upgrade; anything explicit must match.
        var bothDefault = IsDefaultPort(stored) && IsDefaultPort(page);
        if (stored.Port != page.Port && !bothDefault) return UrlMatch.NoMatch;

        var storedHost = NormalizeHost(stored);
        var pageHost = NormalizeHost(page);

        if (storedHost.Length == 0 || pageHost.Length == 0) return UrlMatch.NoMatch;
        if (string.Equals(storedHost, pageHost, StringComparison.Ordinal))
        {
            return new UrlMatch(UrlMatchStrength.ExactHost);
        }

        return string.Equals(StripWww(storedHost), StripWww(pageHost), StringComparison.Ordinal)
            ? new UrlMatch(UrlMatchStrength.WwwAlias)
            : UrlMatch.NoMatch;
    }

    /// <summary>Same origin check used to refuse filling inside cross-origin frames.</summary>
    public static bool IsSameOrigin(Uri? first, Uri? second) =>
        first is not null &&
        second is not null &&
        first.IsAbsoluteUri &&
        second.IsAbsoluteUri &&
        string.Equals(first.Scheme, second.Scheme, StringComparison.Ordinal) &&
        first.Port == second.Port &&
        string.Equals(NormalizeHost(first), NormalizeHost(second), StringComparison.Ordinal);

    /// <summary>Builds the origin string sent to the app: scheme, host and non-default port, never path or query.</summary>
    public static string? DescribeOrigin(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri || !IsFillableScheme(uri)) return null;
        var host = NormalizeHost(uri);
        if (host.Length == 0) return null;
        return IsDefaultPort(uri) ? $"{uri.Scheme}://{host}" : $"{uri.Scheme}://{host}:{uri.Port}";
    }

    private static bool IsDefaultPort(Uri uri) =>
        uri.Port == (uri.Scheme == Uri.UriSchemeHttps ? 443 : 80);

    private static bool TryCreateStored(string? value, out Uri uri)
    {
        uri = null!;
        if (string.IsNullOrWhiteSpace(value)) return false;

        var text = value.Trim();
        if (text.Length > 2048) return false;
        if (!text.Contains("://", StringComparison.Ordinal)) text = "https://" + text;

        if (!Uri.TryCreate(text, UriKind.Absolute, out var parsed) || !IsFillableScheme(parsed)) return false;

        uri = parsed;
        return true;
    }

    private static string NormalizeHost(Uri uri) => uri.IdnHost.TrimEnd('.').ToLowerInvariant();

    private static string StripWww(string host) =>
        host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;
}
