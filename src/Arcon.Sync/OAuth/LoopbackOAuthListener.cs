using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Arcon.Sync.OAuth;

/// <summary>
/// Desktop redirect handler for the OAuth authorization code (docs/04 §3, ADR 0008): a raw <see cref="TcpListener"/>
/// bound to 127.0.0.1 only, on an ephemeral port, serving exactly one callback and then stopping. A raw TCP listener is
/// used instead of <c>HttpListener</c> because HTTP.sys prefixes other than localhost need an administrator URL
/// reservation, which would break a per-user install. The listener never parses secrets beyond the one code/state pair,
/// has a hard timeout, and answers other paths (favicon, prefetch) with 404 without ending the flow.
/// </summary>
public sealed class LoopbackOAuthListener : IDisposable
{
    /// <summary>Requests other than the callback path are ignored; this bounds that loop.</summary>
    private const int MaxIgnoredRequests = 8;

    private const int MaxRequestBytes = 16 * 1024;

    private readonly TcpListener _listener;
    private readonly string _callbackPath;
    private readonly TimeSpan _timeout;
    private bool _started;
    private int _completed;

    public LoopbackOAuthListener(TimeSpan? timeout = null, string callbackPath = OAuthRedirect.CallbackPath)
    {
        if (string.IsNullOrEmpty(callbackPath) || !callbackPath.StartsWith('/'))
        {
            throw new ArgumentException("The callback path must start with '/'.", nameof(callbackPath));
        }

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _callbackPath = callbackPath;
        _timeout = timeout ?? TimeSpan.FromMinutes(5);
        if (_timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout), "The timeout must be positive.");
    }

    /// <summary>Bound port, available after <see cref="Start"/>.</summary>
    public int Port { get; private set; }

    /// <summary>The redirect URI to register with the provider for this one flow.</summary>
    public string RedirectUri
    {
        get
        {
            if (!_started) throw new InvalidOperationException("Start the listener before reading its redirect URI.");
            return OAuthRedirect.BuildLoopbackRedirectUri(Port, _callbackPath);
        }
    }

    /// <summary>Binds 127.0.0.1 with an ephemeral port. Call once per flow.</summary>
    public void Start()
    {
        if (_started) throw new InvalidOperationException("The listener was already started.");
        _listener.Start(backlog: 1);
        _started = true;
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
    }

    /// <summary>
    /// Waits for the browser redirect and returns the code/state/error exactly as sent, <b>unvalidated</b>. Internal on
    /// purpose: callers must go through <see cref="OAuthFlow.WaitForCallbackAsync"/>, which checks <c>state</c> before
    /// the code can reach a token exchange. The listener stops after the first callback or on timeout.
    /// </summary>
    internal async Task<OAuthCallbackResult> WaitForCallbackAsync(CancellationToken cancellationToken = default)
    {
        if (!_started) throw new InvalidOperationException("Start the listener before waiting for the callback.");
        if (Interlocked.Exchange(ref _completed, 1) != 0)
        {
            throw new InvalidOperationException("The listener already served its single callback.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_timeout);
        try
        {
            for (var served = 0; served <= MaxIgnoredRequests; served++)
            {
                using var client = await _listener.AcceptTcpClientAsync(timeoutCts.Token).ConfigureAwait(false);
                var stream = client.GetStream();
                var target = await ReadRequestTargetAsync(stream, timeoutCts.Token).ConfigureAwait(false);
                if (target is null)
                {
                    await WriteResponseAsync(stream, 400, "Bad request.", timeoutCts.Token).ConfigureAwait(false);
                    continue;
                }

                var queryIndex = target.IndexOf('?', StringComparison.Ordinal);
                var path = queryIndex < 0 ? target : target[..queryIndex];
                if (!string.Equals(path, _callbackPath, StringComparison.Ordinal))
                {
                    // Browsers ask for /favicon.ico and may prefetch: ignore those without ending the flow.
                    await WriteResponseAsync(stream, 404, "Not found.", timeoutCts.Token).ConfigureAwait(false);
                    continue;
                }

                var result = ParseCallback(queryIndex < 0 ? string.Empty : target[(queryIndex + 1)..]);
                await WriteResponseAsync(stream, 200, "Sign-in finished. You can close this window and return to Arcón.", timeoutCts.Token)
                    .ConfigureAwait(false);
                Stop();
                return result;
            }

            Stop();
            throw new OAuthException("Too many requests reached the loopback sign-in listener; start signing in again.", requiresReauthentication: true);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Stop();
            throw new OAuthException("The sign-in timed out before the browser returned a response. Start again.", requiresReauthentication: true);
        }
        catch
        {
            Stop();
            throw;
        }
    }

    /// <summary>Stops the listener; safe to call more than once.</summary>
    public void Stop()
    {
        try
        {
            _listener.Stop();
        }
        catch (SocketException)
        {
            // Already stopped.
        }
    }

    public void Dispose() => Stop();

    /// <summary>Extracts only the handful of parameters the flow needs; unknown parameters are dropped.</summary>
    internal static OAuthCallbackResult ParseCallback(string query)
    {
        string? code = null;
        string? state = null;
        string? error = null;

        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            var key = pair[..separator];
            var value = Unescape(pair[(separator + 1)..]);
            switch (key)
            {
                case "code" when value.Length <= 4096:
                    code = value;
                    break;
                case "state" when value.Length <= 512:
                    state = value;
                    break;
                case "error" when value.Length <= 64:
                    error = value;
                    break;
            }
        }

        return new OAuthCallbackResult(code, state, error);
    }

    /// <summary>A hostile local page can send a broken escape; that must not abort sign-in, so keep the raw text.</summary>
    private static string Unescape(string value)
    {
        try
        {
            return Uri.UnescapeDataString(value);
        }
        catch (UriFormatException)
        {
            return value;
        }
    }

    private static async Task<string?> ReadRequestTargetAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[2048];
        var total = 0;
        while (total < MaxRequestBytes)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
            if (read == 0) return null;
            total += read;

            var end = buffer.AsSpan(0, total).IndexOf("\r\n\r\n"u8);
            if (end < 0) continue;

            var head = Encoding.ASCII.GetString(buffer, 0, end);
            var firstLine = head.Split("\r\n", StringSplitOptions.None)[0];
            var parts = firstLine.Split(' ');
            if (parts.Length < 2 || parts[0] != "GET" || parts[1].Length == 0) return null;
            return parts[1];
        }

        return null;
    }

    private static async Task WriteResponseAsync(NetworkStream stream, int status, string message, CancellationToken cancellationToken)
    {
        var body = Encoding.UTF8.GetBytes(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Arcón</title></head><body><p>"
            + WebUtility.HtmlEncode(message)
            + "</p></body></html>");
        var reason = status == 200 ? "OK" : status == 404 ? "Not Found" : "Bad Request";
        var head = string.Create(
            CultureInfo.InvariantCulture,
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {body.Length}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n");

        await stream.WriteAsync(Encoding.ASCII.GetBytes(head), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
