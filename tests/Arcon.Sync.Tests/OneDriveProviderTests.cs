using System.Net;
using System.Text;
using System.Text.Json;
using Arcon.Core.Merge;
using Arcon.Sync.OAuth;
using Arcon.Sync.Providers;
using Arcon.Sync.Tests.Fakes;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

/// <summary>
/// Contract tests for <see cref="OneDriveProvider"/> against <see cref="FakeOneDriveServer"/>: no real Microsoft Graph, no
/// real OAuth client id and no browser. They cover docs/04 §2 (the provider surface), §3 (least privilege, PKCE, no
/// client secret), §5 (If-Match and 412) and §7 (a dead token fails closed).
/// </summary>
public sealed class OneDriveProviderTests : IDisposable
{
    private const string VaultId = "00112233445566778899aabbccddeeff";
    private const string ClientId = "11111111-2222-3333-4444-555555555555";
    private const string RemotePath = "/Arcon/" + VaultId + "/vault.arc";
    private const string RefreshMarker = "REFRESH-TOKEN-MARKER";
    private const string AccessMarker = "ACCESS-TOKEN-MARKER";

    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly FakeOneDriveServer _server = new();
    private readonly InMemoryTokenStore _tokens = new();
    private readonly TestClock _clock = new(Now);
    private readonly List<HttpClient> _clients = new();

    public void Dispose()
    {
        foreach (var client in _clients) client.Dispose();
        _server.Dispose();
    }

    private OneDriveProvider CreateProvider(
        IOAuthAuthorizer? authorizer = null,
        long maxUploadBytes = OneDriveOptions.DefaultMaxUploadBytes,
        long maxDownloadBytes = OneDriveOptions.DefaultMaxDownloadBytes)
    {
        var options = new OneDriveOptions
        {
            ClientId = ClientId,
            VaultId = VaultId,
            TokenEndpointOverride = FakeOneDriveServer.TokenEndpoint,
            AuthorizationEndpointOverride = FakeOneDriveServer.AuthorizationEndpoint,
            GraphAppRoot = FakeOneDriveServer.GraphRoot,
            MaxUploadBytes = maxUploadBytes,
            MaxDownloadBytes = maxDownloadBytes,
        };

        var http = new HttpClient(_server, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(10) };
        _clients.Add(http);
        return new OneDriveProvider(options, _tokens, http, _clock, authorizer);
    }

    private async Task SeedRefreshTokenAsync(string token = RefreshMarker)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(
            new OneDriveStoredToken { RefreshToken = token },
            OneDriveJsonContext.Default.OneDriveStoredToken);
        await _tokens.SaveAsync(OneDriveOptions.ProviderId, VaultId, payload);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    public async Task AnUnreadableSavedSignIn_IsForgotten_SoSigningInAgainCanWork(string payload)
    {
        await _tokens.SaveAsync(OneDriveOptions.ProviderId, VaultId, Bytes(payload));
        using var provider = CreateProvider();

        await ThrowsAsync<SyncAuthenticationException>(() => provider.GetInfoAsync(RemotePath));

        (await StoredPayloadAsync()).Should().BeNull();
    }

    private async Task<string?> StoredPayloadAsync()
    {
        var bytes = await _tokens.LoadAsync(OneDriveOptions.ProviderId, VaultId);
        return bytes is null ? null : Encoding.UTF8.GetString(bytes);
    }

    private static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);

    private static async Task<T> ThrowsAsync<T>(Func<Task> act) where T : Exception => (await act.Should().ThrowAsync<T>()).Which;

    private static Dictionary<string, string> ParseQuery(Uri uri)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            values[Uri.UnescapeDataString(pair[..separator])] = Uri.UnescapeDataString(pair[(separator + 1)..]);
        }

        return values;
    }

    // ---------------------------------------------------------------- authentication

    [Fact]
    public async Task AuthenticateAsync_WithoutAClientId_FailsClosedWithoutSendingAnything()
    {
        var options = new OneDriveOptions
        {
            ClientId = string.Empty,
            VaultId = VaultId,
            GraphAppRoot = FakeOneDriveServer.GraphRoot,
        };
        using var http = new HttpClient(_server, disposeHandler: false);
        using var provider = new OneDriveProvider(options, _tokens, http, _clock, authorizer: null);

        var error = await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync());

        error.Message.Should().Contain("not configured");
        _server.Requests.Should().BeEmpty("a half-configured flow must never start");
    }

    [Fact]
    public async Task GetInfoAsync_WithoutAConfiguredClientId_FailsClosedWithoutSendingAnything()
    {
        await SeedRefreshTokenAsync();
        var options = new OneDriveOptions
        {
            ClientId = string.Empty,
            VaultId = VaultId,
            GraphAppRoot = FakeOneDriveServer.GraphRoot,
        };
        using var http = new HttpClient(_server, disposeHandler: false);
        using var provider = new OneDriveProvider(options, _tokens, http, _clock, authorizer: null);

        await ThrowsAsync<SyncAuthenticationException>(() => provider.GetInfoAsync(RemotePath));

        _server.Requests.Should().BeEmpty();
    }

    [Fact]
    public async Task AuthenticateAsync_WithAStoredRefreshToken_RefreshesWithoutAClientSecret()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        (await provider.AuthenticateAsync()).Should().Be(AuthState.Authenticated);

        var tokenRequest = _server.TokenRequests().Should().ContainSingle().Which;
        tokenRequest.Form["grant_type"].Should().Be("refresh_token");
        tokenRequest.Form["refresh_token"].Should().Be(RefreshMarker);
        tokenRequest.Form["client_id"].Should().Be(ClientId);
        tokenRequest.Form.Should().NotContainKey("client_secret", "the app is a public client (docs/04 §3)");
        tokenRequest.Uri.Query.Should().BeEmpty("nothing secret may travel in a URL");

        var stored = await StoredPayloadAsync();
        stored.Should().NotBeNull();
        stored.Should().Contain(RefreshMarker);
        stored.Should().NotContain(AccessMarker, "the access token is memory-only (AGENTS.md rule 9)");
    }

    [Fact]
    public async Task AuthenticateAsync_WithoutAStoredToken_MakesNoNetworkCall()
    {
        using var provider = CreateProvider();

        await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync());

        _server.Requests.Should().BeEmpty("there is no token to refresh, so nothing may be sent anywhere");
    }

    [Fact]
    public async Task AuthenticateAsync_InvalidGrant_DeletesTheStoredTokenAndAsksToSignInAgain()
    {
        await SeedRefreshTokenAsync();
        _server.TokenError = "invalid_grant";
        using var provider = CreateProvider();

        var error = await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync());

        error.Message.Should().Contain("Sign in again");
        _tokens.Contains(OneDriveOptions.ProviderId, VaultId).Should().BeFalse("a dead grant is useless");
        _server.TokenCalls.Should().Be(1, "a dead grant must never be retried in a loop");
    }

    [Fact]
    public async Task AuthenticateAsync_InteractiveFlowUsesPkceAndStoresOnlyTheRefreshToken()
    {
        var authorizer = new FakeOAuthAuthorizer();
        using var provider = CreateProvider(authorizer);

        (await provider.AuthenticateAsync()).Should().Be(AuthState.Authenticated);

        authorizer.Calls.Should().Be(1);
        var query = ParseQuery(authorizer.LastAuthorizationUrl!);
        query["response_type"].Should().Be("code");
        query["client_id"].Should().Be(ClientId);
        query["code_challenge_method"].Should().Be("S256");
        query["code_challenge"].Should().NotBeNullOrEmpty();
        query["scope"].Should().Be("Files.ReadWrite.AppFolder offline_access");
        query.ContainsKey("code_verifier").Should().BeFalse("the verifier never travels through the browser");
        query.ContainsKey("client_secret").Should().BeFalse();

        var form = _server.TokenRequests().Should().ContainSingle().Which.Form;
        form["grant_type"].Should().Be("authorization_code");
        form["code"].Should().Be("authorization-code-1");
        form["code_verifier"].Should().NotBeNullOrEmpty();
        form.Should().NotContainKey("client_secret");

        var stored = await StoredPayloadAsync();
        stored.Should().Contain(RefreshMarker);
        stored.Should().NotContain(AccessMarker);
    }

    [Fact]
    public async Task AuthenticateAsync_RejectsACallbackStateTheFlowDidNotIssue()
    {
        var authorizer = new FakeOAuthAuthorizer { StateOverride = "attacker-supplied-state" };
        using var provider = CreateProvider(authorizer);

        await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync());

        _server.TokenCalls.Should().Be(0, "a code from someone else's request must never be exchanged");
    }

    [Fact]
    public async Task AuthenticateAsync_SurfacesAProviderRefusalWithoutEchoingIt()
    {
        var authorizer = new FakeOAuthAuthorizer { ErrorCode = "access_denied" };
        using var provider = CreateProvider(authorizer);

        var error = await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync());

        error.Message.Should().Contain("access_denied");
        _server.TokenCalls.Should().Be(0);
    }

    [Fact]
    public async Task SignOutAsync_RemovesTheStoredTokenAndSendsNothing()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();
        await provider.AuthenticateAsync();

        await provider.SignOutAsync();

        (await StoredPayloadAsync()).Should().BeNull();
        _server.Requests.Should().OnlyContain(r => r.Uri.AbsoluteUri == FakeOneDriveServer.TokenEndpoint,
            "sign-out is local: no revocation endpoint is called (docs/04 §3)");
    }

    // ---------------------------------------------------------------- GetInfo

    [Fact]
    public async Task GetInfoAsync_ReturnsNullForAMissingFile()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        (await provider.GetInfoAsync(RemotePath)).Should().BeNull();
    }

    [Fact]
    public async Task GetInfoAsync_ParsesETagSizeAndModifiedTime()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("vault-bytes"));
        using var provider = CreateProvider();

        var info = await provider.GetInfoAsync(RemotePath);

        info.Should().NotBeNull();
        info!.Path.Should().Be(RemotePath);
        info.ETag.Should().Be(_server.ETagOf(RemotePath));
        info.Size.Should().Be(11);
        info.ModifiedAt.Should().Be(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

        var request = _server.GraphRequests().Should().ContainSingle().Which;
        request.Method.Should().Be(HttpMethod.Get);
        request.Uri.AbsolutePath.Should().Be(
            FakeOneDriveServer.GraphRootPath + ":/Arcon/" + VaultId + "/vault.arc",
            "the engine path maps onto the Graph app folder (docs/04 §4)");
        request.Uri.Query.Should().Contain("$select=id,name,eTag,size,lastModifiedDateTime");
    }

    [Fact]
    public async Task GetInfoAsync_ServerErrorIsRetryableNetworkFailure()
    {
        await SeedRefreshTokenAsync();
        _server.Interceptor = _ => new HttpResponseMessage(HttpStatusCode.InternalServerError)
        {
            Content = new StringContent("SECRET-BODY", Encoding.UTF8, "text/html"),
        };
        using var provider = CreateProvider();

        var error = await ThrowsAsync<SyncNetworkException>(() => provider.GetInfoAsync(RemotePath));

        error.Message.Should().Contain("500");
        error.Message.Should().NotContain("SECRET-BODY", "a provider body may quote request data");
    }

    [Fact]
    public async Task GetInfoAsync_EscapesEveryPathSegment()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        await provider.GetInfoAsync("/Arcon/" + VaultId + "/vault one#1.arc");

        var request = _server.GraphRequests().Should().ContainSingle().Which;
        request.Uri.AbsolutePath.Should().Contain("vault%20one%231.arc");
    }

    [Fact]
    public async Task GetInfoAsync_RefusesAPathThatWalksOutOfTheFolder()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        await ThrowsAsync<SyncProviderException>(() => provider.GetInfoAsync("/Arcon/" + VaultId + "/../other.arc"));

        _server.Requests.Should().BeEmpty("a traversal must be refused before anything is sent");
    }

    [Fact]
    public void Constructor_RefusesAPlainHttpGraphRoot()
    {
        var options = new OneDriveOptions
        {
            ClientId = ClientId,
            GraphAppRoot = "http://graph.test/v1.0/me/drive/special/approot",
        };
        using var http = new HttpClient(_server, disposeHandler: false);

        var act = () => new OneDriveProvider(options, _tokens, http, _clock, authorizer: null);
        act.Should().Throw<ArgumentException>();
        _server.Requests.Should().BeEmpty();
    }

    // ---------------------------------------------------------------- upload

    [Fact]
    public async Task UploadAsync_WithIfMatch_SendsTheEtagAndReturnsTheNewOne()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("old"));
        var etag = _server.ETagOf(RemotePath);
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("new-bytes"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, etag);

        result.Succeeded.Should().BeTrue();
        result.PreconditionFailed.Should().BeFalse();
        result.ETag.Should().NotBeNull().And.NotBe(etag, "Graph issues a new ETag for every write");
        result.ETag.Should().Be(_server.ETagOf(RemotePath));
        _server.ContentOf(RemotePath).Should().Equal(Bytes("new-bytes"));

        var request = _server.GraphRequests().Should().ContainSingle().Which;
        request.Method.Should().Be(HttpMethod.Put);
        request.IfMatch.Should().Be(etag);
        request.Uri.AbsolutePath.Should().EndWith(":/Arcon/" + VaultId + "/vault.arc:/content");
        request.ContentType.Should().Be("application/octet-stream");
    }

    [Fact]
    public async Task UploadAsync_WithoutIfMatch_CreatesWithoutTheHeader()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("first-bytes"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, ifMatchEtag: null);

        result.Succeeded.Should().BeTrue();
        result.ETag.Should().Be(_server.ETagOf(RemotePath));
        _server.GraphRequests().Should().ContainSingle().Which.IfMatch.Should().BeNull();
    }

    [Fact]
    public async Task UploadAsync_PreconditionFailed_IsAConflict()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("other-device-won"));
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("mine"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, "etag-from-an-older-sync");

        result.Succeeded.Should().BeFalse();
        result.PreconditionFailed.Should().BeTrue();
        _server.ContentOf(RemotePath).Should().Equal(Bytes("other-device-won"), "a 412 must leave the remote untouched");
    }

    [Fact]
    public async Task UploadAsync_MissingFileWithIfMatch_IsAConflict()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("mine"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, "etag-for-a-file-that-is-gone");

        result.Succeeded.Should().BeFalse();
        result.PreconditionFailed.Should().BeTrue();
    }

    [Fact]
    public async Task UploadAsync_RejectsABodyAboveTheLimitWithoutARequest()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider(maxUploadBytes: 16);

        using var data = new MemoryStream(new byte[17], writable: false);
        await ThrowsAsync<SyncProviderException>(() => provider.UploadAsync(RemotePath, data, ifMatchEtag: null));

        _server.Requests.Should().BeEmpty("the size is checked before a single byte is sent");
    }

    [Fact]
    public async Task UploadAsync_RejectsAStreamOfUnknownLengthWithoutARequest()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        using var data = new NonSeekableStream(Bytes("unknown"));
        await ThrowsAsync<SyncProviderException>(() => provider.UploadAsync(RemotePath, data, ifMatchEtag: null));

        _server.Requests.Should().BeEmpty();
    }

    [Fact]
    public async Task UploadAsync_SuccessWithoutAReadableBody_StillReportsTheWrite()
    {
        await SeedRefreshTokenAsync();
        _server.Interceptor = request => request.Method == HttpMethod.Put
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("not json", Encoding.UTF8, "text/plain") }
            : null;
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("bytes"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, ifMatchEtag: null);

        result.Succeeded.Should().BeTrue("the write happened; reporting failure would make the engine roll local data back");
        result.ETag.Should().BeNull();
    }

    [Fact]
    public async Task UploadAsync_RefreshesOnceAfterA401AndRetries()
    {
        await SeedRefreshTokenAsync();
        _server.UnauthorizedResponses = 1;
        using var provider = CreateProvider();

        using var data = new MemoryStream(Bytes("bytes"), writable: false);
        var result = await provider.UploadAsync(RemotePath, data, ifMatchEtag: null);

        result.Succeeded.Should().BeTrue();
        _server.TokenCalls.Should().Be(2);
        var graph = _server.GraphRequests();
        graph.Should().HaveCount(2);
        graph[1].Authorization.Should().Be("Bearer " + AccessMarker + "-2");
        _server.ContentOf(RemotePath).Should().Equal(Bytes("bytes"));
    }

    // ---------------------------------------------------------------- download

    [Fact]
    public async Task DownloadAsync_StreamsTheContent()
    {
        await SeedRefreshTokenAsync();
        var payload = Bytes("opaque-ciphertext");
        _server.Put(RemotePath, payload);
        using var provider = CreateProvider();

        using var stream = await provider.DownloadAsync(RemotePath);
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy);

        copy.ToArray().Should().Equal(payload);
        var request = _server.GraphRequests().Should().ContainSingle().Which;
        request.Method.Should().Be(HttpMethod.Get);
        request.Authorization.Should().NotBeNull("Graph itself needs the bearer token");
        request.Uri.AbsolutePath.Should().EndWith(":/Arcon/" + VaultId + "/vault.arc:/content");
    }

    [Fact]
    public async Task DownloadAsync_HandlesAFileWithoutADeclaredSize()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("x"));
        _server.UnknownLengthBytes = 64;
        using var provider = CreateProvider();

        using var stream = await provider.DownloadAsync(RemotePath);
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy);

        copy.Length.Should().Be(64, "a body with no Content-Length is streamed, not refused");
    }

    [Fact]
    public async Task DownloadAsync_FollowsTheGraphRedirectWithoutSendingTheToken()
    {
        await SeedRefreshTokenAsync();
        var payload = Bytes("redirected-ciphertext");
        _server.Put(RemotePath, payload);
        _server.MediaRedirectFor = RemotePath;
        using var provider = CreateProvider();

        using var stream = await provider.DownloadAsync(RemotePath);
        using var copy = new MemoryStream();
        await stream.CopyToAsync(copy);

        copy.ToArray().Should().Equal(payload);

        var requests = _server.Requests.Where(r => r.Uri.AbsoluteUri != FakeOneDriveServer.TokenEndpoint).ToList();
        requests.Should().HaveCount(2);
        requests[0].Uri.Host.Should().Be(FakeOneDriveServer.GraphHost);
        requests[0].Authorization.Should().NotBeNull();
        var redirect = requests[1];
        redirect.Uri.AbsoluteUri.Should().Be(_server.MediaRedirectLocation);
        redirect.Authorization.Should().BeNull("the pre-authenticated URL is another host and must never see the token");
    }

    [Fact]
    public async Task DownloadAsync_MissingFileIsAClearError()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        var error = await ThrowsAsync<SyncNetworkException>(() => provider.DownloadAsync(RemotePath));
        error.Message.Should().NotBeEmpty();
    }

    [Fact]
    public async Task DownloadAsync_RefusesADeclaredOversizedBodyWithoutReadingIt()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("x"));
        var oversized = new DeclaredOnlyContent(64 * 1024);
        _server.Interceptor = request => request.Uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = oversized }
            : null;
        using var provider = CreateProvider(maxDownloadBytes: 1024);

        await ThrowsAsync<SyncProviderException>(() => provider.DownloadAsync(RemotePath));

        oversized.WasRead.Should().BeFalse("the declared Content-Length is checked before the body is touched");
    }

    [Fact]
    public async Task DownloadAsync_CutsAnUnknownLengthBodyAtTheCap()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("x"));
        _server.UnknownLengthBytes = 8 * 1024;
        using var provider = CreateProvider(maxDownloadBytes: 1024);

        using var stream = await provider.DownloadAsync(RemotePath);
        var act = async () =>
        {
            var buffer = new byte[1024];
            while (await stream.ReadAsync(buffer) > 0)
            {
            }
        };

        await act.Should().ThrowAsync<SyncProviderException>("a lying body must be stopped at the download cap");
    }

    // ---------------------------------------------------------------- listing

    [Fact]
    public async Task ListAsync_FollowsNextLinkAndSkipsFolders()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("vault"));
        _server.Put("/Arcon/" + VaultId + "/extra.arc", Bytes("extra"));
        _server.AddFolder("/Arcon/" + VaultId + "/nested");
        _server.PageSize = 2;
        using var provider = CreateProvider();

        var files = await provider.ListAsync("/Arcon/" + VaultId + "/");

        files.Should().HaveCount(2);
        files.Select(f => f.Path).Should().BeEquivalentTo(
            new[] { RemotePath, "/Arcon/" + VaultId + "/extra.arc" },
            because: "the engine expects absolute paths in its own shape and folders are not blobs");
        files.Should().NotContain(f => f.Path.EndsWith("/nested", StringComparison.Ordinal));

        var requests = _server.GraphRequests();
        requests.Should().HaveCount(2, "the second page is fetched through @odata.nextLink");
        requests[1].Uri.Query.Should().Contain("$skiptoken=");
        requests[1].Uri.Host.Should().Be(FakeOneDriveServer.GraphHost);
    }

    [Fact]
    public async Task ListAsync_RefusesANextLinkOnAnotherHost()
    {
        await SeedRefreshTokenAsync();
        _server.Interceptor = request => request.Method == HttpMethod.Get
                                       && request.Uri.Query.Length == 0
                                       && request.Uri.AbsolutePath.EndsWith(":/children", StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"value":[],"@odata.nextLink":"https://elsewhere.test/steal"}""",
                    Encoding.UTF8,
                    "application/json"),
            }
            : null;
        using var provider = CreateProvider();

        var error = await ThrowsAsync<SyncProviderException>(() => provider.ListAsync("/Arcon/" + VaultId + "/"));

        error.Message.Should().Contain("app folder");
        _server.Requests.Should().NotContain(r => r.Uri.Host == "elsewhere.test");
        _server.Requests.Should().OnlyContain(r => r.Authorization == null || r.Uri.Host == FakeOneDriveServer.GraphHost,
            "the bearer token must never follow a link off the Graph host");
    }

    // ---------------------------------------------------------------- delete

    [Fact]
    public async Task DeleteAsync_RemovesTheFile()
    {
        await SeedRefreshTokenAsync();
        _server.Put(RemotePath, Bytes("vault"));
        using var provider = CreateProvider();

        await provider.DeleteAsync(RemotePath);

        _server.ContentOf(RemotePath).Should().BeNull();
        _server.GraphRequests().Should().ContainSingle().Which.Method.Should().Be(HttpMethod.Delete);
    }

    [Fact]
    public async Task DeleteAsync_MissingFileIsANoOp()
    {
        await SeedRefreshTokenAsync();
        using var provider = CreateProvider();

        await provider.DeleteAsync(RemotePath);

        _server.GraphRequests().Should().ContainSingle();
    }

    // ---------------------------------------------------------------- messages

    [Fact]
    public async Task Errors_NeverContainTokensOrAClientSecret()
    {
        await SeedRefreshTokenAsync();
        var messages = new List<string>();

        _server.TokenError = "invalid_grant";
        using (var provider = CreateProvider())
        {
            messages.Add((await ThrowsAsync<SyncAuthenticationException>(() => provider.AuthenticateAsync())).Message);
        }

        // The dead grant was deleted above; a fresh sign-in must work again, which is the "ask the user" path.
        await SeedRefreshTokenAsync();
        _server.TokenError = null;
        using (var provider = CreateProvider())
        {
            _server.UnauthorizedResponses = 2;
            messages.Add((await ThrowsAsync<SyncAuthenticationException>(() => provider.GetInfoAsync(RemotePath))).Message);

            _server.UnauthorizedResponses = 0;
            _server.Interceptor = _ => new HttpResponseMessage(HttpStatusCode.Forbidden);
            messages.Add((await ThrowsAsync<SyncProviderException>(() => provider.GetInfoAsync(RemotePath))).Message);

            _server.Interceptor = _ => new HttpResponseMessage(HttpStatusCode.PreconditionFailed);
            using var data = new MemoryStream(Bytes("x"), writable: false);
            var conflict = await provider.UploadAsync(RemotePath, data, "etag");
            conflict.PreconditionFailed.Should().BeTrue();
        }

        messages.Should().OnlyContain(m => !m.Contains("ACCESS-TOKEN", StringComparison.Ordinal)
                                           && !m.Contains("REFRESH-TOKEN", StringComparison.Ordinal)
                                           && !m.Contains("client_secret", StringComparison.OrdinalIgnoreCase)
                                           && !m.Contains("Bearer", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Forbidden_IsFatalRatherThanRetried()
    {
        await SeedRefreshTokenAsync();
        _server.Interceptor = _ => new HttpResponseMessage(HttpStatusCode.Forbidden);
        using var provider = CreateProvider();

        await ThrowsAsync<SyncProviderException>(() => provider.GetInfoAsync(RemotePath));
    }

    // ---------------------------------------------------------------- engine integration

    [Fact]
    public async Task SyncEngineOverOneDrive_PushesTheVaultThenReportsNoChanges()
    {
        await SeedRefreshTokenAsync();
        using var vault = SyncTestVault.Create(SyncTestVault.Login("Mail", "pw-1", SyncTestVault.BaseWallMs));
        using var provider = CreateProvider();

        var clock = new TestClock(Now);
        using var engine = new SyncEngine(
            provider,
            vault.Keys,
            new InMemorySyncStateStore(),
            new SyncOptions
            {
                LocalVaultPath = vault.Path,
                Retry = new RetryPolicy { MaxAttempts = 1, AddJitter = false },
            },
            delay: new TestAsyncDelay(),
            clock: clock,
            hlcClock: new HlcClock(clock, SyncTestVault.DeviceId));

        var first = await engine.SynchronizeAsync();

        first.Status.Should().Be(SyncStatus.PushedLocal);
        first.RemoteETag.Should().NotBeNull();
        var remotePath = "/Arcon/" + vault.Header.VaultIdHex + "/vault.arc";
        _server.ContentOf(remotePath).Should().NotBeNull("the engine uploads to /Arcon/<vault_id>/vault.arc");
        _server.ETagOf(remotePath).Should().Be(first.RemoteETag);

        var second = await engine.SynchronizeAsync();

        second.Status.Should().Be(SyncStatus.NoChanges, "the ETag and the local file are unchanged");
    }

    /// <summary>A stream that cannot report its length, like a network or pipe source.</summary>
    private sealed class NonSeekableStream : Stream
    {
        private readonly MemoryStream _inner;

        public NonSeekableStream(byte[] content) => _inner = new MemoryStream(content, writable: false);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => _inner.Read(buffer);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
