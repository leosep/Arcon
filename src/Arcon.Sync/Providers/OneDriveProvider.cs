using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcon.Core.Merge;
using Arcon.Sync.OAuth;

namespace Arcon.Sync.Providers;

/// <summary>
/// OneDrive provider (docs/04 §2-§5): a dumb blob store on top of the Microsoft Graph app folder
/// (<c>special/approot</c>). It never sees keys, plaintext, titles or item counts: paths come from the engine and every
/// byte is opaque ciphertext. Sign-in is a public-client authorization-code flow with PKCE S256 and no client secret
/// (docs/04 §3); only the refresh token is persisted, through <see cref="ITokenStore"/> (AGENTS.md rule 9), while the
/// access token lives in memory with its expiry.
/// </summary>
internal sealed class OneDriveProvider : ISyncProvider, IDisposable
{
    /// <summary>A Graph metadata response is a few hundred bytes; anything larger is not one.</summary>
    private const int MaxMetadataResponseBytes = 64 * 1024;

    /// <summary>Graph answers a <c>/content</c> GET with a redirect to a pre-authenticated URL; two hops are normal.</summary>
    private const int MaxRedirectHops = 3;

    /// <summary>Bounds the <c>@odata.nextLink</c> walk so a hostile or looping listing cannot run forever.</summary>
    private const int MaxListPages = 20;

    private const int MaxPathSegments = 16;
    private const int MaxPathLength = 512;

    /// <summary>Only the fields docs/04 §2 needs; a Graph <c>driveItem</c> carries far more.</summary>
    private const string MetadataQuery = "$select=id,name,eTag,size,lastModifiedDateTime";

    /// <summary>Renew the access token slightly early, so a request never races its expiry.</summary>
    private static readonly TimeSpan RefreshSkew = TimeSpan.FromMinutes(5);

    private const string NotConfiguredMessage =
        "OneDrive sync is not configured: no OAuth client id was set, so no sign-in was started and nothing was sent.";

    private readonly OneDriveOptions _options;
    private readonly ITokenStore _tokens;
    private readonly HttpClient _http;
    private readonly IClock _clock;
    private readonly IOAuthAuthorizer? _authorizer;
    private readonly Uri _root;
    private readonly string _rootPath;
    private readonly SemaphoreSlim _tokenGate = new(1, 1);

    private string? _accessToken;
    private DateTimeOffset? _accessTokenExpiresAt;

    /// <summary>In-memory copy of what the token store holds, so a sync does not decrypt a blob per request.</summary>
    private string? _refreshToken;

    public OneDriveProvider(OneDriveOptions options, ITokenStore tokenStore, HttpClient httpClient, IClock? clock = null)
        : this(options, tokenStore, httpClient, clock, new LoopbackOAuthAuthorizer())
    {
    }

    /// <summary>
    /// The seam tests use: a null <paramref name="authorizer"/> means "this process cannot run an interactive sign-in",
    /// so <see cref="AuthenticateAsync"/> fails closed instead of opening a browser. No network call is made for a
    /// missing token.
    /// </summary>
    public OneDriveProvider(
        OneDriveOptions options,
        ITokenStore tokenStore,
        HttpClient httpClient,
        IClock? clock,
        IOAuthAuthorizer? authorizer)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(tokenStore);
        ArgumentNullException.ThrowIfNull(httpClient);
        if (options.VaultId is { Length: > 64 })
        {
            throw new ArgumentException("A vault id used as a token store key may be at most 64 characters.", nameof(options));
        }

        _options = options;
        _tokens = tokenStore;
        _http = httpClient;
        _clock = clock ?? SystemClock.Instance;
        _authorizer = authorizer;
        _root = ParseGraphRoot(options.GraphAppRoot);
        _rootPath = _root.AbsolutePath.TrimEnd('/');
    }

    public string Id => OneDriveOptions.ProviderId;

    /// <summary>
    /// The production <see cref="HttpClient"/>: no automatic redirect (the provider follows Graph's download redirect
    /// itself, without the bearer token) and no cookie jar or default credentials.
    /// </summary>
    public static HttpClient CreateHttpClient(TimeSpan? timeout = null) =>
        new(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
        })
        {
            Timeout = timeout ?? TimeSpan.FromMinutes(5),
        };

    public async Task<AuthState> AuthenticateAsync(CancellationToken cancellationToken = default)
    {
        if (!_options.IsConfigured)
        {
            throw new SyncAuthenticationException(NotConfiguredMessage);
        }

        var refreshToken = await LoadRefreshTokenAsync(cancellationToken).ConfigureAwait(false);
        if (refreshToken is not null)
        {
            await AcquireAccessTokenAsync(forceRefresh: true, cancellationToken).ConfigureAwait(false);
            return AuthState.Authenticated;
        }

        return await SignInInteractivelyAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task SignOutAsync(CancellationToken cancellationToken = default)
    {
        _accessToken = null;
        _accessTokenExpiresAt = null;
        _refreshToken = null;

        // No revocation call: the token is dropped locally and the user can revoke the app in their account (docs/04
        // §3). A failed network call must never make sign-out throw, so nothing is sent.
        await _tokens.DeleteAsync(OneDriveOptions.ProviderId, _options.VaultId, cancellationToken).ConfigureAwait(false);
    }

    public async Task<RemoteFileInfo?> GetInfoAsync(string path, CancellationToken cancellationToken = default)
    {
        var uri = BuildItemUri(path, suffix: null, query: MetadataQuery);
        using var response = await SendAsync(HttpMethod.Get, () => uri, content: null, ifMatch: null, cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        ThrowUnlessSuccess(response);

        var item = await ReadItemAsync(response, cancellationToken).ConfigureAwait(false)
                   ?? throw new SyncProviderException("OneDrive returned an unreadable description of the remote file.");
        return new RemoteFileInfo(path, item.ETag, item.Size ?? 0, item.LastModifiedDateTime ?? default);
    }

    public async Task<Stream> DownloadAsync(string path, CancellationToken cancellationToken = default)
    {
        var contentUri = BuildItemUri(path, suffix: "/content");
        var response = await SendAsync(HttpMethod.Get, () => contentUri, content: null, ifMatch: null, cancellationToken)
            .ConfigureAwait(false);

        try
        {
            for (var hop = 0; IsRedirect(response.StatusCode); hop++)
            {
                if (hop >= MaxRedirectHops)
                {
                    throw new SyncProviderException("OneDrive redirected the download too many times; it was abandoned.");
                }

                var location = response.Headers.Location;
                response.Dispose();
                if (location is null) throw new SyncNetworkException("OneDrive returned a redirect without a location.");

                var target = location.IsAbsoluteUri ? location : new Uri(contentUri, location);
                if (target.Scheme != Uri.UriSchemeHttps || target.UserInfo.Length > 0)
                {
                    throw new SyncProviderException("OneDrive redirected the download to an insecure address; it was refused.");
                }

                // The redirect target is pre-authenticated and is not the Graph API, so no bearer token is attached to
                // it: that is exactly how a hostile location could exfiltrate the token.
                response = await SendAnonymousAsync(target, cancellationToken).ConfigureAwait(false);
            }

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                throw new SyncNetworkException("The remote file is no longer on OneDrive; the sync will start over.");
            }

            ThrowUnlessSuccess(response);

            var declared = response.Content.Headers.ContentLength;
            if (declared is { } length && length > _options.MaxDownloadBytes)
            {
                throw new SyncProviderException("The remote file is larger than the configured download limit; it was refused.");
            }

            var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            return new CappedReadStream(body, response, _options.MaxDownloadBytes);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    public async Task<UploadResult> UploadAsync(
        string path,
        Stream data,
        string? ifMatchEtag,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);

        // A body of unknown length cannot be size-checked before it is sent, and Graph's simple upload needs a
        // Content-Length: refuse it instead of streaming something unbounded.
        if (!data.CanSeek)
        {
            throw new SyncProviderException("The upload stream has no known length; nothing was sent to OneDrive.");
        }

        var start = data.Position;
        var length = data.Length - start;
        if (length <= 0) throw new SyncProviderException("The upload is empty; nothing was sent to OneDrive.");
        if (length > _options.MaxUploadBytes)
        {
            throw new SyncProviderException("The vault is larger than the OneDrive upload limit; nothing was sent.");
        }

        var contentUri = BuildItemUri(path, suffix: "/content");
        using var response = await SendAsync(
                HttpMethod.Put,
                () => contentUri,
                () => CreateUploadContent(data, start),
                ifMatchEtag,
                cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.PreconditionFailed) return UploadResult.Conflict();

        // With If-Match, a 404 means the item we promised to replace is gone: that is a lost race, not an error.
        if (response.StatusCode == HttpStatusCode.NotFound && ifMatchEtag is not null) return UploadResult.Conflict();

        ThrowUnlessSuccess(response);

        // The write happened; a body we cannot parse only costs us the new ETag (the next sync re-reads the remote).
        // Reporting a failure here would make the engine roll back local bytes the cloud already replaced.
        var item = await TryReadItemAsync(response, cancellationToken).ConfigureAwait(false);
        return UploadResult.Ok(item?.ETag);
    }

    public async Task DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        var uri = BuildItemUri(path, suffix: null);
        using var response = await SendAsync(HttpMethod.Delete, () => uri, content: null, ifMatch: null, cancellationToken)
            .ConfigureAwait(false);

        // Already gone is the outcome the caller asked for (docs/04 §5 step 3 tombstones are local).
        if (response.StatusCode == HttpStatusCode.NotFound) return;
        ThrowUnlessSuccess(response);
    }

    public async Task<IReadOnlyList<RemoteFileInfo>> ListAsync(string prefix, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);

        var folder = FolderOfPrefix(prefix);
        var files = new List<RemoteFileInfo>();
        var next = BuildChildrenUri(folder);

        for (var page = 0; next is not null; page++)
        {
            if (page >= MaxListPages)
            {
                throw new SyncProviderException("OneDrive returned too many pages for one folder; the listing was abandoned.");
            }

            var current = next;
            using var response = await SendAsync(HttpMethod.Get, () => current, content: null, ifMatch: null, cancellationToken)
                .ConfigureAwait(false);
            ThrowUnlessSuccess(response);

            var list = await ReadItemListAsync(response, cancellationToken).ConfigureAwait(false)
                       ?? throw new SyncProviderException("OneDrive returned an unreadable folder listing.");

            foreach (var item in list.Value ?? [])
            {
                // Only files are blobs; a folder is never a vault.
                if (item.Folder is not null || string.IsNullOrEmpty(item.Name)) continue;

                var remotePath = folder.Length == 0 ? "/" + item.Name : "/" + folder + "/" + item.Name;
                if (!remotePath.StartsWith(prefix, StringComparison.Ordinal)) continue;
                files.Add(new RemoteFileInfo(remotePath, item.ETag, item.Size ?? 0, item.LastModifiedDateTime ?? default));
            }

            // A nextLink is attacker-controlled input: it must stay on the Graph host inside the app folder, otherwise
            // the bearer token would be sent wherever the provider pointed.
            next = list.NextLink is { Length: > 0 } link ? EnsureAllowedGraphUri(new Uri(link, UriKind.Absolute)) : null;
        }

        return files;
    }

    public void Dispose()
    {
        _tokenGate.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Runs the browser half of the code flow. <c>state</c> is validated by <see cref="OAuthFlow.ValidateCallback"/> after
    /// the redirect, so a callback that does not belong to this request cannot be exchanged.
    /// </summary>
    private async Task<AuthState> SignInInteractivelyAsync(CancellationToken cancellationToken)
    {
        if (_authorizer is null)
        {
            throw new SyncAuthenticationException(
                "There is no OneDrive sign-in on this device and this build cannot start one. Sign in to OneDrive first.");
        }

        var flow = new OAuthFlow(_http, _clock);
        var authorization = await _authorizer
            .AuthorizeAsync(flow, _options.AuthorizationEndpoint, _options.ClientId, _options.Scopes, cancellationToken)
            .ConfigureAwait(false);

        if (!flow.ValidateCallback(authorization.Callback.State))
        {
            throw new SyncAuthenticationException(
                "The OneDrive sign-in response did not belong to this request. Sign in again.");
        }

        if (authorization.Callback.HasError)
        {
            var code = SanitizeCode(authorization.Callback.Error);
            throw new SyncAuthenticationException(
                string.Create(CultureInfo.InvariantCulture, $"OneDrive refused the sign-in ({code ?? "unknown error"})."));
        }

        if (string.IsNullOrEmpty(authorization.Callback.Code))
        {
            throw new SyncAuthenticationException("OneDrive did not return an authorization code. Sign in again.");
        }

        OAuthTokens tokens;
        try
        {
            tokens = await flow.ExchangeCodeAsync(
                    _options.TokenEndpoint,
                    _options.ClientId,
                    authorization.RedirectUri,
                    authorization.Callback.Code,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OAuthException ex) when (ex.RequiresReauthentication)
        {
            throw new SyncAuthenticationException("OneDrive rejected the authorization code. Sign in again.", ex);
        }
        catch (OAuthException ex)
        {
            throw new SyncNetworkException("OneDrive could not complete the sign-in.", ex);
        }

        await RememberAsync(tokens, cancellationToken).ConfigureAwait(false);
        return AuthState.Authenticated;
    }

    /// <summary>
    /// Returns a bearer token, refreshing it through the token endpoint when it is missing, near expiry or explicitly
    /// invalidated. A refresh that ends in <c>invalid_grant</c> deletes the stored sign-in and is never retried in a loop.
    /// </summary>
    private async Task<string> AcquireAccessTokenAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        await _tokenGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!forceRefresh
                && _accessToken is { Length: > 0 } cached
                && _accessTokenExpiresAt is { } expiresAt
                && _clock.UtcNow + RefreshSkew < expiresAt)
            {
                return cached;
            }

            // A half-configured provider must never reach the token endpoint: fail closed on the first request too, not
            // only in AuthenticateAsync.
            if (!_options.IsConfigured) throw new SyncAuthenticationException(NotConfiguredMessage);

            _accessToken = null;
            _accessTokenExpiresAt = null;

            var refreshToken = await LoadRefreshTokenAsync(cancellationToken).ConfigureAwait(false);
            if (refreshToken is null)
            {
                throw new SyncAuthenticationException("OneDrive is not signed in on this device. Sign in again.");
            }

            var flow = new OAuthFlow(_http, _clock);
            OAuthTokens tokens;
            try
            {
                tokens = await flow.RefreshAsync(_options.TokenEndpoint, _options.ClientId, refreshToken, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OAuthException ex) when (ex.RequiresReauthentication)
            {
                await ForgetSignInAsync(cancellationToken).ConfigureAwait(false);
                throw new SyncAuthenticationException(
                    "OneDrive rejected the saved sign-in (it was revoked or expired). Sign in again.", ex);
            }
            catch (OAuthException ex)
            {
                throw new SyncNetworkException("OneDrive could not renew the sign-in.", ex);
            }

            await RememberAsync(tokens, cancellationToken).ConfigureAwait(false);
            return tokens.AccessToken;
        }
        finally
        {
            _tokenGate.Release();
        }
    }

    /// <summary>Persists only the refresh token and caches the access token for the lifetime of this instance.</summary>
    private async Task RememberAsync(OAuthTokens tokens, CancellationToken cancellationToken)
    {
        var refreshToken = tokens.RefreshToken;
        if (string.IsNullOrEmpty(refreshToken))
        {
            // Without an offline token the next start would need a browser again; fail closed instead of pretending.
            await ForgetSignInAsync(cancellationToken).ConfigureAwait(false);
            throw new SyncAuthenticationException(
                "OneDrive did not return an offline sign-in token. Sign in again to let Arcon sync without a browser.");
        }

        if (!string.Equals(refreshToken, _refreshToken, StringComparison.Ordinal))
        {
            await StoreRefreshTokenAsync(refreshToken, cancellationToken).ConfigureAwait(false);
        }

        _accessToken = tokens.AccessToken;
        _accessTokenExpiresAt = tokens.ExpiresAt;
    }

    private async Task<string?> LoadRefreshTokenAsync(CancellationToken cancellationToken)
    {
        if (_refreshToken is not null) return _refreshToken;

        var bytes = await _tokens.LoadAsync(OneDriveOptions.ProviderId, _options.VaultId, cancellationToken).ConfigureAwait(false);
        if (bytes is null) return null;

        try
        {
            OneDriveStoredToken? stored;
            try
            {
                stored = JsonSerializer.Deserialize(bytes, OneDriveJsonContext.Default.OneDriveStoredToken);
            }
            catch (JsonException ex)
            {
                // Drop it, or "sign in again" would hit the same unreadable blob forever.
                await ForgetSignInAsync(cancellationToken).ConfigureAwait(false);
                throw new SyncAuthenticationException("The saved OneDrive sign-in is unreadable. Sign in again.", ex);
            }

            if (string.IsNullOrEmpty(stored?.RefreshToken))
            {
                await ForgetSignInAsync(cancellationToken).ConfigureAwait(false);
                throw new SyncAuthenticationException("The saved OneDrive sign-in is empty. Sign in again.");
            }

            _refreshToken = stored.RefreshToken;
            return _refreshToken;
        }
        finally
        {
            // The blob holds the refresh token; do not leave an extra copy around (AGENTS.md rule 3).
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private async Task StoreRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(
            new OneDriveStoredToken { RefreshToken = refreshToken },
            OneDriveJsonContext.Default.OneDriveStoredToken);
        try
        {
            await _tokens.SaveAsync(OneDriveOptions.ProviderId, _options.VaultId, payload, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }

        _refreshToken = refreshToken;
    }

    private async Task ForgetSignInAsync(CancellationToken cancellationToken)
    {
        _accessToken = null;
        _accessTokenExpiresAt = null;
        _refreshToken = null;
        await _tokens.DeleteAsync(OneDriveOptions.ProviderId, _options.VaultId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends one Graph request, attaching the bearer token, and retries exactly once after a 401 with a freshly refreshed
    /// token. Transport failures become <see cref="SyncNetworkException"/> so the engine can back off; nothing about the
    /// request (URI, headers, body) is ever put in a message.
    /// </summary>
    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        Func<Uri> uriFactory,
        Func<HttpContent?>? content,
        string? ifMatch,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            var uri = EnsureAllowedGraphUri(uriFactory());
            var token = await AcquireAccessTokenAsync(forceRefresh: attempt > 0, cancellationToken).ConfigureAwait(false);

            using var request = new HttpRequestMessage(method, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (ifMatch is not null) request.Headers.TryAddWithoutValidation("If-Match", ifMatch);
            request.Content = content?.Invoke();

            HttpResponseMessage response;
            try
            {
                response = await _http
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                throw new SyncNetworkException("OneDrive could not be reached.", ex);
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new SyncNetworkException("The OneDrive request timed out.", ex);
            }

            if (response.StatusCode != HttpStatusCode.Unauthorized || attempt > 0) return response;

            // The access token was rejected: drop it so the retry refreshes, then try once more (docs/04 §7).
            response.Dispose();
            _accessToken = null;
            _accessTokenExpiresAt = null;
        }
    }

    /// <summary>A redirect target is pre-authenticated; it must never receive the bearer token.</summary>
    private async Task<HttpResponseMessage> SendAnonymousAsync(Uri uri, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        try
        {
            return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new SyncNetworkException("The OneDrive download could not be completed.", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new SyncNetworkException("The OneDrive download timed out.", ex);
        }
    }

    /// <summary>Refuses any URI that is not the configured Graph app folder, so a hostile link cannot carry the token away.</summary>
    private Uri EnsureAllowedGraphUri(Uri uri)
    {
        if (uri.Scheme == Uri.UriSchemeHttps
            && uri.UserInfo.Length == 0
            && string.Equals(uri.Host, _root.Host, StringComparison.OrdinalIgnoreCase)
            && uri.Port == _root.Port
            && IsUnderRootPath(uri.AbsolutePath))
        {
            return uri;
        }

        throw new SyncProviderException(
            "A OneDrive request pointed outside the configured app folder; it was refused and nothing was sent.");
    }

    private bool IsUnderRootPath(string absolutePath)
    {
        if (!absolutePath.StartsWith(_rootPath, StringComparison.Ordinal)) return false;
        if (absolutePath.Length == _rootPath.Length) return true;

        // Graph's own path syntax puts ':' right after the folder ("approot:/Arcon/..."), children a '/'.
        var next = absolutePath[_rootPath.Length];
        return next is ':' or '/';
    }

    /// <summary>
    /// Maps an engine path (<c>/Arcon/&lt;vault_id&gt;/vault.arc</c>, docs/04 §4) onto the Graph app folder. Every
    /// segment is percent-encoded and traversal segments are refused, so nothing the engine passes can reach another
    /// location on the drive.
    /// </summary>
    private Uri BuildItemUri(string path, string? suffix, string query = "")
    {
        var relative = EscapePathSegments(path);
        if (relative.Length == 0)
        {
            throw new SyncProviderException("The remote path does not name a file; the request was refused.");
        }

        var builder = new StringBuilder(_root.AbsoluteUri.TrimEnd('/'));
        builder.Append(":/").Append(relative);
        if (suffix is not null) builder.Append(':').Append(suffix);
        if (query.Length > 0) builder.Append('?').Append(query);
        return EnsureAllowedGraphUri(new Uri(builder.ToString(), UriKind.Absolute));
    }

    private Uri BuildChildrenUri(string folder)
    {
        if (folder.Length == 0)
        {
            return EnsureAllowedGraphUri(new Uri(_root.AbsoluteUri.TrimEnd('/') + "/children", UriKind.Absolute));
        }

        return BuildItemUri(folder, suffix: "/children");
    }

    private static string EscapePathSegments(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.Length > MaxPathLength)
        {
            throw new SyncProviderException("The remote path is implausibly long; the request was refused.");
        }

        var trimmed = path.Trim('/');
        if (trimmed.Length == 0) return string.Empty;

        var segments = trimmed.Split('/');
        if (segments.Length > MaxPathSegments)
        {
            throw new SyncProviderException("The remote path has too many segments; the request was refused.");
        }

        var escaped = new string[segments.Length];
        for (var i = 0; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (segment.Length == 0 || segment is "." or ".." || segment.Contains('\\'))
            {
                throw new SyncProviderException("The remote path contains a segment that is not usable; the request was refused.");
            }

            escaped[i] = Uri.EscapeDataString(segment);
        }

        return string.Join('/', escaped);
    }

    /// <summary>Children of the folder implied by a prefix: a trailing '/' means the prefix <em>is</em> the folder.</summary>
    private static string FolderOfPrefix(string prefix)
    {
        if (prefix.Length > MaxPathLength)
        {
            throw new SyncProviderException("The remote prefix is implausibly long; the request was refused.");
        }

        var endsWithSlash = prefix.EndsWith('/');
        var trimmed = prefix.Trim('/');
        if (trimmed.Length == 0) return string.Empty;
        if (endsWithSlash) return trimmed;

        var lastSlash = trimmed.LastIndexOf('/');
        return lastSlash < 0 ? string.Empty : trimmed[..lastSlash];
    }

    private static StreamContent CreateUploadContent(Stream data, long startPosition)
    {
        data.Position = startPosition;
        var content = new StreamContent(new NonDisposingStream(data));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return content;
    }

    private static void ThrowUnlessSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;
        throw MapFailure(response);
    }

    /// <summary>Maps a non-success status without ever echoing the response body (it can carry names or a signed URL).</summary>
    private static Exception MapFailure(HttpResponseMessage response)
    {
        var status = (int)response.StatusCode;
        return response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => new SyncAuthenticationException(
                "OneDrive rejected the sign-in. Sign in again to keep syncing."),
            HttpStatusCode.Forbidden => new SyncProviderException(
                "OneDrive refused the request (HTTP 403): the app folder permission is missing or was revoked."),
            HttpStatusCode.TooManyRequests => new SyncNetworkException(
                "OneDrive asked the app to slow down (HTTP 429); the sync will retry later."),
            _ when status >= 500 => new SyncNetworkException(
                string.Create(CultureInfo.InvariantCulture, $"OneDrive returned a temporary error (HTTP {status}).")),
            _ => new SyncProviderException(
                string.Create(CultureInfo.InvariantCulture, $"OneDrive rejected the request (HTTP {status}).")),
        };
    }

    private static bool IsRedirect(HttpStatusCode status) => status is
        HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
        or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    private static async Task<OneDriveItem?> ReadItemAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var body = await ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (body is null) return null;
        try
        {
            return JsonSerializer.Deserialize(body, OneDriveJsonContext.Default.OneDriveItem);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>A 2xx upload whose body we cannot read is still a completed write; the ETag is simply unknown.</summary>
    private static async Task<OneDriveItem?> TryReadItemAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            return await ReadItemAsync(response, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SyncProviderException or SyncNetworkException)
        {
            return null;
        }
    }

    private static async Task<OneDriveItemList?> ReadItemListAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var body = await ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (body is null) return null;
        try
        {
            return JsonSerializer.Deserialize(body, OneDriveJsonContext.Default.OneDriveItemList);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads at most <see cref="MaxMetadataResponseBytes"/> of a metadata body. The declared length is checked first and
    /// the stream is cut at the cap, so a hostile endpoint cannot make the app buffer an unbounded response.
    /// </summary>
    private static async Task<byte[]?> ReadBoundedBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is { } declared && declared > MaxMetadataResponseBytes)
        {
            throw new SyncProviderException("OneDrive returned an implausibly large metadata response; it was refused.");
        }

        var buffer = new byte[8 * 1024];
        using var body = new MemoryStream();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        while (true)
        {
            int read;
            try
            {
                read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException)
            {
                throw new SyncNetworkException("The OneDrive response was interrupted.", ex);
            }

            if (read == 0) break;
            if (body.Length + read > MaxMetadataResponseBytes)
            {
                throw new SyncProviderException("OneDrive returned an implausibly large metadata response; it was refused.");
            }

            await body.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        return body.Length == 0 ? null : body.ToArray();
    }

    private static Uri ParseGraphRoot(string graphAppRoot)
    {
        if (!Uri.TryCreate(graphAppRoot, UriKind.Absolute, out var root) || root.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("The OneDrive Graph root must be an absolute https URL.", nameof(graphAppRoot));
        }

        if (root.UserInfo.Length > 0 || root.Query.Length > 0 || root.Fragment.Length > 0 || root.AbsolutePath.Length <= 1)
        {
            throw new ArgumentException(
                "The OneDrive Graph root must be a plain folder URL without credentials, a query or a fragment.",
                nameof(graphAppRoot));
        }

        return root;
    }

    /// <summary>Only a short, printable provider error code is echoed; provider text may quote request data.</summary>
    private static string? SanitizeCode(string? code)
    {
        if (string.IsNullOrEmpty(code)) return null;
        var cleaned = new string(code
            .Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')
            .Take(64)
            .ToArray());
        return cleaned.Length == 0 ? null : cleaned;
    }

    /// <summary>Stops a download once it passes the configured cap, so a lying Content-Length cannot exhaust memory.</summary>
    private sealed class CappedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly HttpResponseMessage _owner;
        private readonly long _limit;
        private long _read;

        public CappedReadStream(Stream inner, HttpResponseMessage owner, long limit)
        {
            _inner = inner;
            _owner = owner;
            _limit = limit;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = _inner.Read(buffer, offset, count);
            Track(read);
            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            var read = _inner.Read(buffer);
            Track(read);
            return read;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            var read = await _inner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
            Track(read);
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            Track(read);
            return read;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
                _owner.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
            _owner.Dispose();
            await base.DisposeAsync().ConfigureAwait(false);
        }

        private void Track(int read)
        {
            if (read <= 0) return;
            _read += read;
            if (_read > _limit)
            {
                throw new SyncProviderException("OneDrive sent more data than the download limit allows; the stream was stopped.");
            }
        }
    }

    /// <summary>The caller owns the upload stream; disposing the request content must not dispose it.</summary>
    private sealed class NonDisposingStream : Stream
    {
        private readonly Stream _inner;

        public NonDisposingStream(Stream inner) => _inner = inner;

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;

        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => _inner.Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override void Flush() => _inner.Flush();

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            // Deliberately does not dispose the wrapped stream.
            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync() => base.DisposeAsync();
    }
}
