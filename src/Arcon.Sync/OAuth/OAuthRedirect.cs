namespace Arcon.Sync.OAuth;

/// <summary>
/// Redirect URI rules shared by the desktop loopback listener and the mobile custom-scheme builder.
/// Desktop uses <c>http://127.0.0.1:&lt;ephemeral port&gt;/callback</c>; mobile only builds
/// <c>&lt;custom-scheme&gt;://oauth/callback</c> (the OS handler is registered by the platform head later).
/// </summary>
public static class OAuthRedirect
{
    public const string LoopbackHost = "127.0.0.1";
    public const string CallbackPath = "/callback";

    /// <summary>The loopback redirect URI for a listener bound to 127.0.0.1 only.</summary>
    public static string BuildLoopbackRedirectUri(int port, string path = CallbackPath)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        ValidatePath(path);
        return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"http://{LoopbackHost}:{port}{path}");
    }

    /// <summary>
    /// Builds a mobile custom-scheme redirect. Nothing is registered here: that is the platform head's job, and no
    /// scheme is claimed until the app actually handles it.
    /// </summary>
    public static string BuildCustomSchemeRedirectUri(string scheme, string host = "oauth", string path = CallbackPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(scheme);
        if (scheme is "http" or "https" or "file" || !IsValidScheme(scheme))
        {
            throw new ArgumentException("A mobile redirect must use an app-specific custom scheme.", nameof(scheme));
        }

        ArgumentException.ThrowIfNullOrEmpty(host);
        if (!host.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.'))
        {
            throw new ArgumentException("The redirect host may only contain letters, digits, '-' and '.'.", nameof(host));
        }

        ValidatePath(path);
        return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{scheme}://{host}{path}");
    }

    /// <summary>True for a redirect our rules accept: https, loopback http, or an app custom scheme.</summary>
    public static bool IsAllowedRedirectUri(string redirectUri)
    {
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme == Uri.UriSchemeHttps) return true;
        if (uri.Scheme == Uri.UriSchemeHttp) return uri.IsLoopback;
        return IsValidScheme(uri.Scheme);
    }

    /// <summary>The authorization/token endpoint must use TLS; a plain-http endpoint would leak codes and tokens.</summary>
    public static bool IsAllowedEndpoint(string endpoint) => IsAllowedEndpoint(endpoint, allowInsecureLoopback: false);

    /// <summary>
    /// Opt-in exemption for a literal loopback contract-test server. Anything the app composition root builds must use
    /// the one-argument overload: this one exists so provider tests can run against <c>http://127.0.0.1</c>.
    /// </summary>
    public static bool IsAllowedEndpoint(string endpoint, bool allowInsecureLoopback)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)) return false;
        return uri.Scheme == Uri.UriSchemeHttps
               || (allowInsecureLoopback && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);
    }

    public static bool IsValidScheme(string scheme) =>
        scheme.Length is > 0 and <= 64
        && char.IsAsciiLetterLower(scheme[0])
        && scheme.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '+' or '-' or '.')
        && scheme is not ("http" or "https" or "file" or "about" or "data" or "javascript" or "blob" or "vbscript" or "chrome" or "ms-appx");

    private static void ValidatePath(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!path.StartsWith('/')) throw new ArgumentException("The redirect path must start with '/'.", nameof(path));
        if (path.Contains('?') || path.Contains('#')) throw new ArgumentException("The redirect path must not contain a query or fragment.", nameof(path));
    }
}
