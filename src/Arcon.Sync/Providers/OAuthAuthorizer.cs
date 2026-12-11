using System.ComponentModel;
using System.Diagnostics;
using Arcon.Sync.OAuth;

namespace Arcon.Sync.Providers;

/// <summary>What a browser round-trip produced: the redirect URI used for this flow and the raw callback parameters.</summary>
/// <param name="RedirectUri">The redirect the authorization request was built with; the code exchange must repeat it.</param>
/// <param name="Callback">Code/state/error exactly as the provider sent them, still unvalidated.</param>
internal sealed record OAuthAuthorizationResult(string RedirectUri, OAuthCallbackResult Callback);

/// <summary>
/// The interactive half of the authorization-code flow (cloud-oauth-sync skill): build the URL with PKCE, send the user
/// through a browser, and wait for the redirect. Injected into <see cref="OneDriveProvider"/> so contract tests never
/// open a browser, and so a platform head can later supply an auth session instead of the desktop loopback listener.
/// </summary>
internal interface IOAuthAuthorizer
{
    /// <summary>
    /// Runs one flow. The provider validates <c>state</c> on the returned callback, so an implementation only has to
    /// deliver the parameters; it must not exchange the code itself.
    /// </summary>
    Task<OAuthAuthorizationResult> AuthorizeAsync(
        OAuthFlow flow,
        string authorizationEndpoint,
        string clientId,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Desktop implementation of <see cref="IOAuthAuthorizer"/>: a loopback listener bound to 127.0.0.1 (ADR 0009) plus the
/// system browser. No embedded WebView is ever used, and the browser is started through the shell so the user sees the
/// real provider sign-in page with its own address bar.
/// </summary>
internal sealed class LoopbackOAuthAuthorizer : IOAuthAuthorizer
{
    private readonly Func<Uri, CancellationToken, Task> _openBrowser;

    public LoopbackOAuthAuthorizer(Func<Uri, CancellationToken, Task>? openBrowser = null) =>
        _openBrowser = openBrowser ?? OpenSystemBrowserAsync;

    public async Task<OAuthAuthorizationResult> AuthorizeAsync(
        OAuthFlow flow,
        string authorizationEndpoint,
        string clientId,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(flow);

        using var listener = new LoopbackOAuthListener();
        listener.Start();
        var redirectUri = listener.RedirectUri;

        var url = flow.BuildAuthorizationUrl(new OAuthAuthorizationRequest
        {
            AuthorizationEndpoint = authorizationEndpoint,
            ClientId = clientId,
            RedirectUri = redirectUri,
            Scopes = scopes,
        });

        await _openBrowser(url, cancellationToken).ConfigureAwait(false);
        var callback = await listener.WaitForCallbackAsync(cancellationToken).ConfigureAwait(false);
        return new OAuthAuthorizationResult(redirectUri, callback);
    }

    private static Task OpenSystemBrowserAsync(Uri url, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var process = Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or PlatformNotSupportedException)
        {
            throw new OAuthException(
                "The sign-in page could not be opened in a browser. Open it manually and try again.",
                requiresReauthentication: true);
        }

        return Task.CompletedTask;
    }
}
