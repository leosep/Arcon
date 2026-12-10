using System.Net;
using System.Net.Sockets;
using System.Text;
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
    public void Listener_BindsTheLoopbackAddressOnly()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();

        // The previous test asserted the *string* in RedirectUri, which is built from a constant and would stay green
        // if the socket were bound to 0.0.0.0. Read the real endpoint instead.
        var endpoint = listener.LocalEndPoint;
        endpoint.AddressFamily.Should().Be(AddressFamily.InterNetwork);
        endpoint.Address.Should().Be(IPAddress.Loopback, "binding any other address would expose the code on the LAN");
        endpoint.Port.Should().Be(listener.Port);
    }

    [Fact]
    public async Task Listener_RefusesConnectionsFromANonLoopbackAddress()
    {
        var remote = Dns.GetHostAddresses(Dns.GetHostName())
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
        if (remote is null) return; // Offline machine with no IPv4: nothing to probe.

        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();

        using var client = new TcpClient();
        var connect = client.ConnectAsync(remote, listener.Port);
        var completed = await Task.WhenAny(connect, Task.Delay(TimeSpan.FromSeconds(5)));
        if (completed == connect)
        {
            var failed = connect.IsFaulted || connect.IsCanceled;
            if (!failed) client.Connected.Should().BeFalse("the listener must not accept traffic on a routable address");
        }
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
    public async Task Listener_HandlesARequestHeadLargerThanTwoKiB_AndStillWaitsForTheCallback()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = listener.WaitForCallbackAsync();

        // Regression: the read buffer used to be 2 KiB under a 16 KiB bound, so this threw instead of answering.
        var oversized = "GET /junk?" + new string('a', 3000) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        var response = await SendRawAsync(listener.Port, oversized);
        response.Should().StartWith("HTTP/1.1 404");

        using var callback = await http.GetAsync(listener.RedirectUri + "?code=code-3&state=" + Uri.EscapeDataString(State));
        callback.StatusCode.Should().Be(HttpStatusCode.OK);

        (await waiting).Code.Should().Be("code-3");
    }

    [Fact]
    public async Task Listener_AnswersAMalformedRequestWith400_AndStillWaitsForTheCallback()
    {
        using var listener = new LoopbackOAuthListener(TimeSpan.FromSeconds(10));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = listener.WaitForCallbackAsync();

        var response = await SendRawAsync(listener.Port, "GET\r\n\r\n");
        response.Should().StartWith("HTTP/1.1 400");

        using var callback = await http.GetAsync(listener.RedirectUri + "?code=code-4&state=" + Uri.EscapeDataString(State));
        callback.StatusCode.Should().Be(HttpStatusCode.OK);

        (await waiting).Code.Should().Be("code-4");
    }

    [Fact]
    public async Task Listener_AStalledLocalClient_DoesNotBlockTheRealCallback()
    {
        using var listener = new LoopbackOAuthListener(
            TimeSpan.FromSeconds(10),
            connectionTimeout: TimeSpan.FromMilliseconds(200));
        listener.Start();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        var waiting = listener.WaitForCallbackAsync();

        // Connect and never write: without a per-connection deadline this would hold the flow until it times out.
        using var stalled = new TcpClient();
        await stalled.ConnectAsync(IPAddress.Loopback, listener.Port);

        using var callback = await http.GetAsync(listener.RedirectUri + "?code=code-5&state=" + Uri.EscapeDataString(State));
        callback.StatusCode.Should().Be(HttpStatusCode.OK);

        (await waiting).Code.Should().Be("code-5");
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

    /// <summary>Sends one raw HTTP request on a plain socket and returns whatever the listener wrote back.</summary>
    private static async Task<string> SendRawAsync(int port, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
        await stream.FlushAsync();

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var response = new MemoryStream();
        var chunk = new byte[1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk.AsMemory(), deadline.Token);
            if (read == 0) break;
            response.Write(chunk, 0, read);
        }

        return Encoding.ASCII.GetString(response.ToArray());
    }
}
