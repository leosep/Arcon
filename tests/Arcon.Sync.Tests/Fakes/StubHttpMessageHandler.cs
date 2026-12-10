using System.Net;
using System.Text;
using Arcon.Core.Merge;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>A clock frozen at a chosen instant so token expiry and HLC stamps are deterministic.</summary>
internal sealed class TestClock : IClock
{
    public TestClock(DateTimeOffset now) => UtcNow = now;

    public DateTimeOffset UtcNow { get; set; }
}

/// <summary>
/// Fake HTTP endpoint: records the last request (URI and body) and returns a canned response. Used instead of a real
/// provider so the token exchange contract is asserted without any network access.
/// </summary>
internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, string, HttpResponseMessage> _responder;

    public StubHttpMessageHandler(Func<HttpRequestMessage, string, HttpResponseMessage> responder) => _responder = responder;

    public StubHttpMessageHandler(HttpStatusCode status, string body)
        : this((_, _) => new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") })
    {
    }

    public Uri? LastUri { get; private set; }

    public string? LastBody { get; private set; }

    public Dictionary<string, string> LastForm { get; } = new(StringComparer.Ordinal);

    public int Calls { get; private set; }

    public static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        LastUri = request.RequestUri;
        LastBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        LastForm.Clear();
        if (LastBody is { Length: > 0 })
        {
            foreach (var pair in LastBody.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var separator = pair.IndexOf('=', StringComparison.Ordinal);
                var key = Uri.UnescapeDataString(separator < 0 ? pair : pair[..separator]);
                var value = separator < 0 ? string.Empty : Uri.UnescapeDataString(pair[(separator + 1)..]);
                LastForm[key] = value;
            }
        }

        return _responder(request, LastBody ?? string.Empty);
    }
}
