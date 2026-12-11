using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Arcon.Sync.OAuth;
using Arcon.Sync.Providers;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>One request the provider sent, so a contract test can assert headers, forms and the absence of secrets.</summary>
internal sealed record FakeRequest(
    HttpMethod Method,
    Uri Uri,
    string? Authorization,
    string? IfMatch,
    string? ContentType,
    string? Body,
    byte[]? BodyBytes,
    IReadOnlyDictionary<string, string> Form);

/// <summary>
/// Fake Microsoft Graph + Entra token endpoint. No network and no real client id: the provider is pointed here through
/// <see cref="OneDriveOptions.GraphAppRoot"/> and <see cref="OneDriveOptions.TokenEndpointOverride"/>. It implements just
/// enough of Graph for docs/04 §2 (metadata, content with a redirect, simple upload with <c>If-Match</c>, delete,
/// children with <c>@odata.nextLink</c>) and records every request.
/// </summary>
internal sealed class FakeOneDriveServer : HttpMessageHandler
{
    public const string GraphRoot = "https://graph.test/v1.0/me/drive/special/approot";
    public const string GraphRootPath = "/v1.0/me/drive/special/approot";
    public const string GraphHost = "graph.test";
    public const string TokenEndpoint = "https://login.test/oauth2/v2.0/token";
    public const string AuthorizationEndpoint = "https://login.test/oauth2/v2.0/authorize";
    public const string ForeignHostUrl = "https://elsewhere.test/steal";

    private const string NotFoundBody = """{"error":{"code":"itemNotFound","message":"not found"}}""";

    private readonly object _gate = new();
    private readonly Dictionary<string, FakeEntry> _files = new(StringComparer.Ordinal);
    private readonly HashSet<string> _folders = new(StringComparer.Ordinal);
    private readonly List<FakeRequest> _requests = new();

    public string AccessTokenMarker { get; set; } = "ACCESS-TOKEN-MARKER";

    public string RefreshToken { get; set; } = "REFRESH-TOKEN-MARKER";

    /// <summary>When set, the token endpoint answers with this OAuth error (e.g. <c>invalid_grant</c>).</summary>
    public string? TokenError { get; set; }

    /// <summary>The next N Graph calls are answered with 401, to drive the refresh-and-retry path.</summary>
    public int UnauthorizedResponses { get; set; }

    /// <summary>When set, <c>GET /content</c> for this path answers with a redirect instead of bytes.</summary>
    public string? MediaRedirectFor { get; set; }

    public string MediaRedirectLocation { get; set; } = "https://cdn.test/download/preauthenticated";

    /// <summary>When positive, a content download ignores the real bytes and returns this many of them without a length.</summary>
    public long UnknownLengthBytes { get; set; }

    /// <summary>Page size for children listings; 0 returns everything in one page.</summary>
    public int PageSize { get; set; }

    /// <summary>Lets one test answer a request itself (hostile nextLink, injected 5xx, ...).</summary>
    public Func<FakeRequest, HttpResponseMessage?>? Interceptor { get; set; }

    public int TokenCalls { get; private set; }

    public int GraphCalls { get; private set; }

    public List<string> IssuedAccessTokens { get; } = new();

    public IReadOnlyList<FakeRequest> Requests
    {
        get
        {
            lock (_gate)
            {
                return new ReadOnlyCollection<FakeRequest>(_requests.ToArray());
            }
        }
    }

    public void Put(string path, byte[] content)
    {
        lock (_gate)
        {
            _files[path] = new FakeEntry
            {
                Content = content.ToArray(),
                ETag = NextETag(),
                Modified = Now(),
            };
        }
    }

    public void AddFolder(string path)
    {
        lock (_gate)
        {
            _folders.Add(path);
        }
    }

    public byte[]? ContentOf(string path)
    {
        lock (_gate)
        {
            return _files.TryGetValue(path, out var entry) ? entry.Content.ToArray() : null;
        }
    }

    public string? ETagOf(string path)
    {
        lock (_gate)
        {
            return _files.TryGetValue(path, out var entry) ? entry.ETag : null;
        }
    }

    public IReadOnlyList<FakeRequest> GraphRequests() =>
        Requests.Where(r => r.Uri.Host == GraphHost).ToList();

    public IReadOnlyList<FakeRequest> TokenRequests() =>
        Requests.Where(r => r.Uri.AbsoluteUri == TokenEndpoint).ToList();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("A request without a URI reached the fake server.");
        var bodyBytes = request.Content is null
            ? null
            : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        var body = bodyBytes is null ? null : Encoding.UTF8.GetString(bodyBytes);

        var recorded = new FakeRequest(
            request.Method,
            uri,
            request.Headers.Authorization?.ToString(),
            request.Headers.TryGetValues("If-Match", out var ifMatch) ? string.Join(",", ifMatch) : null,
            request.Content?.Headers.ContentType?.ToString(),
            body,
            bodyBytes,
            ParseForm(body));

        lock (_gate)
        {
            _requests.Add(recorded);
        }

        if (uri.AbsoluteUri == TokenEndpoint) return TokenResponse();

        lock (_gate)
        {
            GraphCalls++;
        }

        if (Interceptor?.Invoke(recorded) is { } injected) return injected;

        // The pre-authenticated download URL is a different host on purpose: it must work without a bearer token.
        if (uri.AbsoluteUri == MediaRedirectLocation) return MediaResponse();

        if (!string.Equals(uri.Host, GraphHost, StringComparison.Ordinal))
        {
            return Json(HttpStatusCode.NotFound, NotFoundBody);
        }

        if (UnauthorizedResponses > 0)
        {
            UnauthorizedResponses--;
            return Json(HttpStatusCode.Unauthorized, """{"error":{"code":"InvalidAuthenticationToken"}}""");
        }

        if (recorded.Authorization is null || !recorded.Authorization.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            return Json(HttpStatusCode.Unauthorized, """{"error":{"code":"InvalidAuthenticationToken"}}""");
        }

        if (ParseGraphPath(uri.AbsolutePath) is not { } target)
        {
            return Json(HttpStatusCode.NotFound, NotFoundBody);
        }

        var (itemPath, op) = target;
        return op switch
        {
            GraphOperation.Content when request.Method == HttpMethod.Get => DownloadResponse(itemPath),
            GraphOperation.Content when request.Method == HttpMethod.Put => UploadResponse(itemPath, recorded),
            GraphOperation.Children when request.Method == HttpMethod.Get => ChildrenResponse(itemPath, uri.Query),
            GraphOperation.Item when request.Method == HttpMethod.Get => MetadataResponse(itemPath),
            GraphOperation.Item when request.Method == HttpMethod.Delete => DeleteResponse(itemPath),
            _ => Json(HttpStatusCode.MethodNotAllowed, """{"error":{"code":"methodNotAllowed"}}"""),
        };
    }

    private HttpResponseMessage TokenResponse()
    {
        TokenCalls++;
        if (TokenError is not null)
        {
            // The description deliberately quotes a token: the provider must never echo provider text.
            return Json(
                HttpStatusCode.BadRequest,
                $$"""{"error":"{{TokenError}}","error_description":"The refresh token {{RefreshToken}} was revoked."}""");
        }

        var issued = AccessTokenMarker + "-" + TokenCalls.ToString(CultureInfo.InvariantCulture);
        IssuedAccessTokens.Add(issued);
        return Json(
            HttpStatusCode.OK,
            $$"""{"access_token":"{{issued}}","refresh_token":"{{RefreshToken}}","token_type":"Bearer","expires_in":3600,"scope":"Files.ReadWrite.AppFolder offline_access"}""");
    }

    private HttpResponseMessage MetadataResponse(string itemPath)
    {
        lock (_gate)
        {
            return _files.TryGetValue(itemPath, out var entry)
                ? Json(HttpStatusCode.OK, ItemJson(itemPath, entry))
                : Json(HttpStatusCode.NotFound, NotFoundBody);
        }
    }

    private HttpResponseMessage DownloadResponse(string itemPath)
    {
        lock (_gate)
        {
            if (!_files.TryGetValue(itemPath, out var entry)) return Json(HttpStatusCode.NotFound, NotFoundBody);

            if (string.Equals(MediaRedirectFor, itemPath, StringComparison.Ordinal))
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Redirect);
                redirect.Headers.Location = new Uri(MediaRedirectLocation);
                return redirect;
            }

            if (UnknownLengthBytes > 0)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new UnknownLengthContent(UnknownLengthBytes) };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(entry.Content) { Headers = { ContentType = new("application/octet-stream") } },
            };
        }
    }

    private HttpResponseMessage MediaResponse()
    {
        lock (_gate)
        {
            if (MediaRedirectFor is not null && _files.TryGetValue(MediaRedirectFor, out var entry))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(entry.Content) };
            }
        }

        return Json(HttpStatusCode.NotFound, NotFoundBody);
    }

    private HttpResponseMessage UploadResponse(string itemPath, FakeRequest request)
    {
        var bytes = request.BodyBytes ?? [];
        lock (_gate)
        {
            if (_files.TryGetValue(itemPath, out var existing))
            {
                if (request.IfMatch is not null && !string.Equals(request.IfMatch, existing.ETag, StringComparison.Ordinal))
                {
                    return Json(HttpStatusCode.PreconditionFailed, """{"error":{"code":"preconditionFailed"}}""");
                }

                existing.Content = bytes;
                existing.ETag = NextETag();
                existing.Modified = Now();
                return Json(HttpStatusCode.OK, ItemJson(itemPath, existing));
            }

            if (request.IfMatch is not null) return Json(HttpStatusCode.NotFound, NotFoundBody);

            var created = new FakeEntry { Content = bytes, ETag = NextETag(), Modified = Now() };
            _files[itemPath] = created;
            return Json(HttpStatusCode.Created, ItemJson(itemPath, created));
        }
    }

    private HttpResponseMessage DeleteResponse(string itemPath)
    {
        lock (_gate)
        {
            return _files.Remove(itemPath)
                ? new HttpResponseMessage(HttpStatusCode.NoContent)
                : Json(HttpStatusCode.NotFound, NotFoundBody);
        }
    }

    private HttpResponseMessage ChildrenResponse(string folder, string query)
    {
        var skip = ReadSkipToken(query);
        var page = new List<string>();
        int total;

        lock (_gate)
        {
            var files = _files
                .Where(pair => ParentOf(pair.Key) == folder)
                .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                .ToList();
            var folders = _folders
                .Where(path => ParentOf(path) == folder)
                .OrderBy(path => path, StringComparer.Ordinal)
                .ToList();

            total = files.Count + folders.Count;
            var pageSize = PageSize <= 0 ? total : PageSize;
            var entries = new List<string>(total);
            entries.AddRange(folders.Select(path =>
                "{\"name\":\"" + NameOf(path) + "\",\"folder\":{\"childCount\":0}}"));
            entries.AddRange(files.Select(pair => ItemJson(pair.Key, pair.Value)));
            page.AddRange(entries.Skip(skip).Take(pageSize));
        }

        var builder = new StringBuilder("""{"value":[""");
        builder.Append(string.Join(',', page));
        builder.Append(']');
        if (skip + page.Count < total)
        {
            builder.Append(",\"@odata.nextLink\":\"").Append(ChildrenUrl(folder, skip + page.Count)).Append('"');
        }

        builder.Append('}');
        return Json(HttpStatusCode.OK, builder.ToString());
    }

    private static string ChildrenUrl(string folder, int skip)
    {
        var url = folder.Length == 0
            ? GraphRoot + "/children"
            : GraphRoot + ":/" + Escape(folder) + ":/children";
        return url + "?$skiptoken=" + skip.ToString(CultureInfo.InvariantCulture);
    }

    private static string ItemJson(string itemPath, FakeEntry entry) =>
        "{\"id\":\"" + itemPath
        + "\",\"name\":\"" + NameOf(itemPath)
        + "\",\"eTag\":\"" + entry.ETag
        + "\",\"size\":" + entry.Content.LongLength.ToString(CultureInfo.InvariantCulture)
        + ",\"lastModifiedDateTime\":\"" + entry.Modified.ToString("O", CultureInfo.InvariantCulture) + "\"}";

    /// <summary>Parses the app-folder path syntax Graph uses: <c>approot:/a/b</c>, <c>:/a/b:/content</c>, <c>:/a/b:/children</c>.</summary>
    private static (string ItemPath, GraphOperation Operation)? ParseGraphPath(string absolutePath)
    {
        if (!absolutePath.StartsWith(GraphRootPath, StringComparison.Ordinal)) return null;
        var rest = absolutePath[GraphRootPath.Length..];

        if (rest.Length == 0 || rest == "/children")
        {
            return ("/", GraphOperation.Children);
        }

        if (!rest.StartsWith(':')) return null;
        var target = Uri.UnescapeDataString(rest[1..]);

        if (target.EndsWith(":/content", StringComparison.Ordinal))
        {
            return (target[..^":/content".Length], GraphOperation.Content);
        }

        if (target.EndsWith(":/children", StringComparison.Ordinal))
        {
            return (target[..^":/children".Length], GraphOperation.Children);
        }

        return (target, GraphOperation.Item);
    }

    private static string ParentOf(string path)
    {
        var trimmed = path.TrimEnd('/');
        var lastSlash = trimmed.LastIndexOf('/');
        return lastSlash <= 0 ? "/" : trimmed[..lastSlash];
    }

    private static string NameOf(string path) => path[(path.LastIndexOf('/') + 1)..];

    private static string Escape(string folder) =>
        string.Join('/', folder.Trim('/').Split('/').Select(Uri.EscapeDataString));

    private static int ReadSkipToken(string query)
    {
        var trimmed = query.TrimStart('?');
        foreach (var pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            if (Uri.UnescapeDataString(pair[..separator]) != "$skiptoken") continue;
            return int.TryParse(
                Uri.UnescapeDataString(pair[(separator + 1)..]),
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out var skip)
                ? skip
                : 0;
        }

        return 0;
    }

    private static Dictionary<string, string> ParseForm(string? body)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(body) || !body.Contains('=', StringComparison.Ordinal)) return values;

        foreach (var pair in body.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            values[Uri.UnescapeDataString(pair[..separator])] = Uri.UnescapeDataString(pair[(separator + 1)..]);
        }

        return values;
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static DateTimeOffset Now() => new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static string NextETag() => "etag-" + Guid.NewGuid().ToString("N");

    private enum GraphOperation
    {
        Item,
        Content,
        Children,
    }

    private sealed class FakeEntry
    {
        public byte[] Content = [];

        public string ETag = string.Empty;

        public DateTimeOffset Modified;
    }
}

/// <summary>Content that never declares a length, to prove the download cap is enforced while streaming.</summary>
internal sealed class UnknownLengthContent : HttpContent
{
    private readonly long _bytes;

    public UnknownLengthContent(long bytes) => _bytes = bytes;

    public bool WasRead { get; private set; }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        WasRead = true;
        var chunk = new byte[1024];
        var remaining = _bytes;
        while (remaining > 0)
        {
            var count = (int)Math.Min(chunk.Length, remaining);
            stream.Write(chunk, 0, count);
            remaining -= count;
        }

        return Task.CompletedTask;
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}

/// <summary>Content that declares a length but refuses to produce a body, to prove a huge one is rejected unread.</summary>
internal sealed class DeclaredOnlyContent : HttpContent
{
    private readonly long _length;

    public DeclaredOnlyContent(long length) => _length = length;

    public bool WasRead { get; private set; }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        WasRead = true;
        throw new InvalidOperationException("The response body should never have been read.");
    }

    protected override bool TryComputeLength(out long length)
    {
        length = _length;
        return true;
    }
}

/// <summary>
/// The authorization seam, faked: it builds the real PKCE URL (so the contract test can assert S256, state and the
/// least-privilege scopes) but never opens a browser.
/// </summary>
internal sealed class FakeOAuthAuthorizer : IOAuthAuthorizer
{
    public string RedirectUri { get; set; } = "http://127.0.0.1:49152/callback";

    public string Code { get; set; } = "authorization-code-1";

    /// <summary>Set to a value the flow did not issue, to drive the CSRF check.</summary>
    public string? StateOverride { get; set; }

    public string? ErrorCode { get; set; }

    public Uri? LastAuthorizationUrl { get; private set; }

    public int Calls { get; private set; }

    public Task<OAuthAuthorizationResult> AuthorizeAsync(
        OAuthFlow flow,
        string authorizationEndpoint,
        string clientId,
        IReadOnlyList<string> scopes,
        CancellationToken cancellationToken = default)
    {
        Calls++;
        LastAuthorizationUrl = flow.BuildAuthorizationUrl(new OAuthAuthorizationRequest
        {
            AuthorizationEndpoint = authorizationEndpoint,
            ClientId = clientId,
            RedirectUri = RedirectUri,
            Scopes = scopes,
        });

        var state = StateOverride ?? flow.State;
        var callback = ErrorCode is null
            ? new OAuthCallbackResult(Code, state, null)
            : new OAuthCallbackResult(null, state, ErrorCode);
        return Task.FromResult(new OAuthAuthorizationResult(RedirectUri, callback));
    }
}
