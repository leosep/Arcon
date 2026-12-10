using System.Net;
using Arcon.Sync.OAuth;
using Arcon.Sync.Tests.Fakes;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

public sealed class OAuthFlowTests
{
    /// <summary>Mirrors <c>OAuthFlow.MaxTokenResponseBytes</c> (private by design).</summary>
    private const int MaxBodyBytes = 64 * 1024;
    private const string AuthorizationEndpoint = "https://login.example.com/oauth2/v2.0/authorize";
    private const string TokenEndpoint = "https://login.example.com/oauth2/v2.0/token";
    private const string ClientId = "public-client-id";
    private const string RedirectUri = "http://127.0.0.1:49152/callback";

    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static OAuthFlow NewFlow(StubHttpMessageHandler handler, TestClock? clock = null) =>
        new(new HttpClient(handler), clock ?? new TestClock(Now));

    private static OAuthAuthorizationRequest Request(params string[] scopes) => new()
    {
        AuthorizationEndpoint = AuthorizationEndpoint,
        ClientId = ClientId,
        RedirectUri = RedirectUri,
        Scopes = scopes,
    };

    private static Dictionary<string, string> ParseQuery(Uri uri)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var query = uri.Query.TrimStart('?');
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            values[Uri.UnescapeDataString(pair[..separator])] = Uri.UnescapeDataString(pair[(separator + 1)..]);
        }

        return values;
    }

    [Fact]
    public void BuildAuthorizationUrl_ContainsPkceStateAndLeastPrivilegeScopes()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        var url = flow.BuildAuthorizationUrl(Request("Files.ReadWrite.AppFolder", "offline_access"));

        url.Scheme.Should().Be("https");
        url.Host.Should().Be("login.example.com");
        var query = ParseQuery(url);
        query["response_type"].Should().Be("code");
        query["client_id"].Should().Be(ClientId);
        query["redirect_uri"].Should().Be(RedirectUri);
        query["scope"].Should().Be("Files.ReadWrite.AppFolder offline_access");
        query["state"].Should().Be(flow.State);
        query["code_challenge"].Should().Be(flow.Challenge);
        query["code_challenge_method"].Should().Be("S256");
        query.Should().NotContainKey("code_verifier", "the verifier never travels through the browser");
        url.Query.Should().NotContain("client_secret");
        flow.Challenge.Should().Be(OAuthPkce.CreateChallenge(flow.Verifier));
    }

    [Fact]
    public void BuildAuthorizationUrl_AppendsExtraParameters()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        var request = Request("drive.appdata") with
        {
            ExtraParameters = new Dictionary<string, string> { ["prompt"] = "consent", ["access_type"] = "offline" },
        };

        var query = ParseQuery(flow.BuildAuthorizationUrl(request));
        query["prompt"].Should().Be("consent");
        query["access_type"].Should().Be("offline");
    }

    [Theory]
    [InlineData("state")]
    [InlineData("code_challenge")]
    [InlineData("code_challenge_method")]
    [InlineData("client_secret")]
    [InlineData("redirect_uri")]
    [InlineData("scope")]
    public void BuildAuthorizationUrl_RefusesToOverrideSecurityParameters(string name)
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        var request = Request("drive.appdata") with
        {
            ExtraParameters = new Dictionary<string, string> { [name] = "attacker-chosen" },
        };

        var act = () => flow.BuildAuthorizationUrl(request);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void BuildAuthorizationUrl_RejectsPlainHttpEndpointsAndNonLoopbackHttpRedirects()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));

        var plainHttp = () => flow.BuildAuthorizationUrl(Request("drive.appdata") with
        {
            AuthorizationEndpoint = "http://login.example.com/authorize",
        });
        plainHttp.Should().Throw<ArgumentException>();

        var nonLoopback = () => flow.BuildAuthorizationUrl(Request("drive.appdata") with
        {
            RedirectUri = "http://example.com/callback",
        });
        nonLoopback.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void BuildAuthorizationUrl_AllowsMobileCustomSchemeRedirect()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        var redirect = OAuthRedirect.BuildCustomSchemeRedirectUri("arcon", "oauth", "/callback");

        var query = ParseQuery(flow.BuildAuthorizationUrl(Request("drive.appdata") with { RedirectUri = redirect }));
        query["redirect_uri"].Should().Be("arcon://oauth/callback");
    }

    [Fact]
    public void ValidateCallback_AcceptsOnlyTheExactState()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));

        flow.ValidateCallback(flow.State + "x").Should().BeFalse();
        flow.ValidateCallback(flow.State[..^1]).Should().BeFalse();
        flow.ValidateCallback(null).Should().BeFalse();
        flow.ValidateCallback(string.Empty).Should().BeFalse();
        flow.ValidateCallback("an attacker supplied state that is long enough").Should().BeFalse();
        flow.ValidateCallback(flow.State).Should().BeTrue("a wrong value must not consume the real state");
    }

    [Fact]
    public void ValidateCallback_IsSingleUse()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));

        flow.ValidateCallback(flow.State).Should().BeTrue();
        flow.ValidateCallback(flow.State).Should().BeFalse("a state value is valid for exactly one callback");
    }

    [Fact]
    public void Endpoints_MustUseTls_UnlessTheFlowOptsIntoALoopbackTestServer()
    {
        OAuthRedirect.IsAllowedEndpoint("https://login.example.com/token").Should().BeTrue();
        OAuthRedirect.IsAllowedEndpoint("http://127.0.0.1:5000/token").Should().BeFalse("plain http is opt-in only");
        OAuthRedirect.IsAllowedEndpoint("http://127.0.0.1:5000/token", allowInsecureLoopback: true).Should().BeTrue();
        OAuthRedirect.IsAllowedEndpoint("http://example.com/token", allowInsecureLoopback: true).Should().BeFalse();

        var strict = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        var localRequest = Request("drive.appdata") with { AuthorizationEndpoint = "http://127.0.0.1:5000/authorize" };
        var act = () => strict.BuildAuthorizationUrl(localRequest);
        act.Should().Throw<ArgumentException>("the composition root must never talk plain http to a provider");

        var relaxed = new OAuthFlow(new HttpClient(new StubHttpMessageHandler(HttpStatusCode.OK, "{}")), allowInsecureLoopbackEndpoints: true);
        relaxed.BuildAuthorizationUrl(localRequest).Scheme.Should().Be("http");
    }

    [Fact]
    public async Task WaitForCallbackAsync_ReturnsTheCodeOnlyForTheStateItIssued()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = flow.WaitForCallbackAsync(listener);
        using var response = await http.GetAsync(listener.RedirectUri + "?code=code-9&state=" + Uri.EscapeDataString(flow.State));
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        (await waiting).Should().Be("code-9");
    }

    [Fact]
    public async Task WaitForCallbackAsync_RejectsACallbackStateItDidNotIssue()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = flow.WaitForCallbackAsync(listener);
        using var response = await http.GetAsync(listener.RedirectUri + "?code=attacker-code&state=attacker-state");
        response.StatusCode.Should().Be(HttpStatusCode.OK, "the worker page is answered before validation");

        var act = async () => await waiting;
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;
        error.RequiresReauthentication.Should().BeTrue();
        error.Message.Should().NotContain("attacker-code");
    }

    [Fact]
    public async Task WaitForCallbackAsync_SurfacesAProviderErrorWithoutEchoingIt()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, "{}"));
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = flow.WaitForCallbackAsync(listener);
        using var response = await http.GetAsync(
            listener.RedirectUri + "?error=access_denied&error_description=SECRET-VALUE&state=" + Uri.EscapeDataString(flow.State));
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var act = async () => await waiting;
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;
        error.ErrorCode.Should().Be("access_denied");
        error.RequiresReauthentication.Should().BeTrue();
        error.Message.Should().NotContain("SECRET-VALUE");
    }

    [Fact]
    public async Task ExchangeCodeAsync_SendsPkceVerifierAndParsesTokens()
    {
        var handler = new StubHttpMessageHandler(
            HttpStatusCode.OK,
            """{"access_token":"access-1","refresh_token":"refresh-1","token_type":"Bearer","expires_in":3600,"scope":"drive.appdata"}""");
        var clock = new TestClock(Now);
        var flow = NewFlow(handler, clock);

        var tokens = await flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "authorization-code");

        handler.Calls.Should().Be(1);
        handler.LastUri!.AbsoluteUri.Should().Be(TokenEndpoint);
        handler.LastUri.Query.Should().BeEmpty("nothing secret may be placed in the URL");
        handler.LastForm["grant_type"].Should().Be("authorization_code");
        handler.LastForm["code"].Should().Be("authorization-code");
        handler.LastForm["redirect_uri"].Should().Be(RedirectUri);
        handler.LastForm["client_id"].Should().Be(ClientId);
        handler.LastForm["code_verifier"].Should().Be(flow.Verifier);
        handler.LastForm.Should().NotContainKey("client_secret");

        tokens.AccessToken.Should().Be("access-1");
        tokens.RefreshToken.Should().Be("refresh-1");
        tokens.ExpiresAt.Should().Be(Now.AddHours(1));
        tokens.IsExpired(Now).Should().BeFalse();
        tokens.IsExpired(Now.AddHours(1)).Should().BeTrue();
        tokens.ToString().Should().NotContain("access-1").And.NotContain("refresh-1");
    }

    [Fact]
    public async Task ExchangeCodeAsync_RequiresAClientId()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, """{"access_token":"a"}"""));

        var act = () => flow.ExchangeCodeAsync(TokenEndpoint, string.Empty, RedirectUri, "code");
        await act.Should().ThrowAsync<ArgumentException>();
        flow.ValidateCallback(flow.State).Should().BeTrue("an input error must not consume the flow");
    }

    [Fact]
    public async Task ExchangeCodeAsync_IsSingleUse()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.OK, """{"access_token":"a"}"""));

        await flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code-1");

        var again = () => flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code-1");
        await again.Should().ThrowAsync<OAuthException>();
        flow.ValidateCallback(flow.State).Should().BeFalse("the flow is finished");
    }

    [Fact]
    public async Task ExchangeCodeAsync_InvalidGrant_RequiresReauthentication_AndLeaksNothing()
    {
        var handler = new StubHttpMessageHandler(
            HttpStatusCode.BadRequest,
            """{"error":"invalid_grant","error_description":"refresh token for SECRET-VALUE was revoked"}""");
        var flow = NewFlow(handler);

        var act = () => flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code");
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;

        error.ErrorCode.Should().Be("invalid_grant");
        error.RequiresReauthentication.Should().BeTrue();
        error.StatusCode.Should().Be(400);
        error.Message.Should().NotContain("SECRET-VALUE");
        error.Message.ToLowerInvariant().Should().NotContain("token for");
    }

    [Fact]
    public async Task ExchangeCodeAsync_NonJsonBody_FailsClosedWithoutEchoingIt()
    {
        var flow = NewFlow(new StubHttpMessageHandler(HttpStatusCode.InternalServerError, "<html>access_token=SECRET-VALUE</html>"));

        var act = () => flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code");
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;

        error.Message.Should().NotContain("SECRET-VALUE");
        error.StatusCode.Should().Be(500);
    }

    [Fact]
    public async Task RefreshAsync_SendsRefreshGrant_AndKeepsTheOldTokenWhenNotRotated()
    {
        var handler = new StubHttpMessageHandler(HttpStatusCode.OK, """{"access_token":"access-2","expires_in":60}""");
        var clock = new TestClock(Now);
        var flow = NewFlow(handler, clock);

        var tokens = await flow.RefreshAsync(TokenEndpoint, ClientId, "refresh-old");

        handler.LastForm["grant_type"].Should().Be("refresh_token");
        handler.LastForm["refresh_token"].Should().Be("refresh-old");
        handler.LastForm["client_id"].Should().Be(ClientId);
        handler.LastForm.Should().NotContainKey("client_secret");
        tokens.AccessToken.Should().Be("access-2");
        tokens.RefreshToken.Should().Be("refresh-old", "providers may keep the same refresh token");
        tokens.ExpiresAt.Should().Be(Now.AddSeconds(60));
    }

    [Fact]
    public async Task RefreshAsync_StoresRotatedRefreshToken()
    {
        var handler = new StubHttpMessageHandler(
            HttpStatusCode.OK,
            """{"access_token":"access-3","refresh_token":"refresh-new","expires_in":60}""");
        var flow = NewFlow(handler);

        var tokens = await flow.RefreshAsync(TokenEndpoint, ClientId, "refresh-old");

        tokens.RefreshToken.Should().Be("refresh-new");
    }

    [Fact]
    public async Task ExchangeCodeAsync_RejectsADeclaredOversizedBody_WithoutReadingIt()
    {
        var content = new RecordingContent((MaxBodyBytes + 1), declaresLength: true);
        var flow = NewFlow(new StubHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = content }));

        var act = () => flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code");
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;

        error.StatusCode.Should().Be(200);
        content.Serialized.Should().BeFalse("the declared Content-Length is checked before the body is read");
    }

    [Fact]
    public async Task ExchangeCodeAsync_AbortsAStreamedBodyAtTheCap()
    {
        var content = new RecordingContent(MaxBodyBytes * 4L, declaresLength: false);
        var flow = NewFlow(new StubHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = content }));

        var act = () => flow.ExchangeCodeAsync(TokenEndpoint, ClientId, RedirectUri, "code");
        await act.Should().ThrowAsync<OAuthException>("an unknown-length body must be cut at the cap");

        content.Serialized.Should().BeTrue("an unknown-length body has to be streamed, but never past the cap");
    }

    [Fact]
    public void RedirectRules_AcceptLoopbackAndCustomSchemesOnly()
    {
        OAuthRedirect.IsAllowedRedirectUri("http://127.0.0.1:1234/callback").Should().BeTrue();
        OAuthRedirect.IsAllowedRedirectUri("https://app.example.com/callback").Should().BeTrue();
        OAuthRedirect.IsAllowedRedirectUri("arcon://oauth/callback").Should().BeTrue();
        OAuthRedirect.IsAllowedRedirectUri("http://example.com/callback").Should().BeFalse();
        OAuthRedirect.IsAllowedRedirectUri("file:///tmp/callback").Should().BeFalse();

        OAuthRedirect.BuildLoopbackRedirectUri(49152).Should().Be("http://127.0.0.1:49152/callback");
        OAuthRedirect.BuildCustomSchemeRedirectUri("arcon").Should().Be("arcon://oauth/callback");

        var bad = () => OAuthRedirect.BuildCustomSchemeRedirectUri("https");
        bad.Should().Throw<ArgumentException>();
    }
}

/// <summary>
/// A response body that can declare (or hide) its length and records whether anything tried to serialize it. Used to
/// prove the token response is rejected before a hostile body is buffered.
/// </summary>
internal sealed class RecordingContent : HttpContent
{
    private readonly long _bytes;
    private readonly bool _declaresLength;

    public RecordingContent(long bytes, bool declaresLength)
    {
        _bytes = bytes;
        _declaresLength = declaresLength;
    }

    public bool Serialized { get; private set; }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        Serialized = true;
        var chunk = new byte[4096];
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
        length = _declaresLength ? _bytes : 0;
        return _declaresLength;
    }
}

