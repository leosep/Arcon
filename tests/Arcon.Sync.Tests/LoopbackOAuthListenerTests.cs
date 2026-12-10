using System.Net;
using Arcon.Sync.OAuth;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

public sealed class LoopbackOAuthListenerTests
{
    private const string State = "state-value-from-the-flow";

    [Fact]
    public async Task Listener_Binds127001OnAnEphemeralPortAndServesOneCallback()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();

        listener.Port.Should().BeInRange(1024, 65535);
        listener.RedirectUri.Should().Be($"http://127.0.0.1:{listener.Port}/callback");

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        var waiting = listener.WaitForCallbackAsync();
        using var response = await http.GetAsync(listener.RedirectUri + "?code=code-1&state=" + Uri.EscapeDataString(State));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).Should().NotContain("code-1", "the code must not be echoed into the page");

        var result = await waiting;
        result.Code.Should().Be("code-1");
        result.State.Should().Be(State);
        result.HasError.Should().BeFalse();

        var second = () => listener.WaitForCallbackAsync();
        await second.Should().ThrowAsync<InvalidOperationException>("the listener is single-use");
    }

    [Fact]
    public async Task Listener_IgnoresOtherPaths_AndStillDeliversTheCallback()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = listener.WaitForCallbackAsync();
        using var favicon = await http.GetAsync($"http://127.0.0.1:{listener.Port}/favicon.ico");
        favicon.StatusCode.Should().Be(HttpStatusCode.NotFound);

        using var callback = await http.GetAsync(listener.RedirectUri + "?code=code-2&state=" + Uri.EscapeDataString(State));
        callback.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await waiting;
        result.Code.Should().Be("code-2");
        result.State.Should().Be(State);
    }

    [Fact]
    public async Task Listener_TimesOut_WithATypedError()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromMilliseconds(250));
        listener.Start();

        var act = () => listener.WaitForCallbackAsync();
        var error = (await act.Should().ThrowAsync<OAuthException>()).Which;
        error.RequiresReauthentication.Should().BeTrue();
        error.Message.Should().NotContain("127.0.0.1");
    }

    [Fact]
    public async Task Listener_PropagatesCallerCancellation()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var cts = new CancellationTokenSource();
        var waiting = listener.WaitForCallbackAsync(cts.Token);
        cts.CancelAfter(50);

        var act = async () => await waiting;
        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public void ParseCallback_KeepsOnlyCodeStateAndError()
    {
        var result = LoopbackOAuthListener.ParseCallback(
            "code=abc%2F123&state=xyz&scope=a+b&token_type=Bearer&error=access_denied&code_verifier=leaked");

        result.Code.Should().Be("abc/123");
        result.State.Should().Be("xyz");
        result.Error.Should().Be("access_denied");
        result.HasError.Should().BeTrue();
    }

    [Fact]
    public void ParseCallback_DropsOversizedValues()
    {
        var result = LoopbackOAuthListener.ParseCallback("code=" + new string('a', 5000) + "&state=ok");
        result.Code.Should().BeNull();
        result.State.Should().Be("ok");
    }

    [Fact]
    public void ParseCallback_ToleratesMalformedEscapes()
    {
        var result = LoopbackOAuthListener.ParseCallback("code=%zz&state=ok");
        result.Code.Should().NotBeNull("a broken escape from a local page must not abort sign-in");
        result.State.Should().Be("ok");
    }

    [Fact]
    public void Listener_RequiresStartBeforeRedirectUri()
    {
        using var listener = new LoopbackOAuthListener();
        var act = () => listener.RedirectUri;
        act.Should().Throw<InvalidOperationException>();
    }
}
