using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcon.Core.Merge;

namespace Arcon.Sync.OAuth;

/// <summary>
/// One OAuth 2.0 authorization-code + PKCE flow for a public client (docs/04 §3): no client secret is ever sent or
/// stored, <c>state</c> is CSPRNG-generated and compared in constant time, and the verifier/state are single-use.
/// The <see cref="HttpClient"/> is injected so tests can drive a fake server and so no static client is shared.
/// </summary>
public sealed class OAuthFlow
{
    /// <summary>Upper bound for a token endpoint response; anything larger is not a token response.</summary>
    private const int MaxTokenResponseBytes = 64 * 1024;

    /// <summary>Parameters the caller may never override: they carry the security properties of the flow.</summary>
    private static readonly HashSet<string> ReservedParameters = new(StringComparer.Ordinal)
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
        "code_verifier",
        "client_secret",
        "grant_type",
        "code",
        "refresh_token",
    };

    private readonly HttpClient _httpClient;
    private readonly IClock _clock;
    private readonly string _verifier;
    private readonly bool _allowInsecureLoopbackEndpoints;
    private int _consumed;
    private int _callbackValidated;

    public OAuthFlow(HttpClient httpClient, IClock? clock = null, bool allowInsecureLoopbackEndpoints = false)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
        _clock = clock ?? SystemClock.Instance;
        _allowInsecureLoopbackEndpoints = allowInsecureLoopbackEndpoints;

        Span<byte> state = stackalloc byte[32];
        RandomNumberGenerator.Fill(state);
        try
        {
            State = OAuthPkce.Base64UrlEncode(state);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(state);
        }

        _verifier = OAuthPkce.CreateVerifier();
        Challenge = OAuthPkce.CreateChallenge(_verifier);
    }

    /// <summary>CSPRNG state value that must come back unchanged from the provider.</summary>
    public string State { get; }

    /// <summary>BASE64URL(SHA-256(verifier)); sent instead of the verifier.</summary>
    public string Challenge { get; }

    /// <summary>
    /// The single-use code verifier. Exposed only so a platform auth session can be driven outside this assembly;
    /// never log it and never put it in a URL.
    /// </summary>
    public string Verifier => _verifier;

    /// <summary>Builds the browser URL. The URL contains no secret: only the public client id, the challenge and state.</summary>
    public Uri BuildAuthorizationUrl(OAuthAuthorizationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!OAuthRedirect.IsAllowedEndpoint(request.AuthorizationEndpoint, _allowInsecureLoopbackEndpoints))
        {
            throw new ArgumentException("The authorization endpoint must use https.", nameof(request));
        }

        if (!OAuthRedirect.IsAllowedRedirectUri(request.RedirectUri))
        {
            throw new ArgumentException("The redirect URI must be https, loopback http, or an app custom scheme.", nameof(request));
        }

        ArgumentException.ThrowIfNullOrEmpty(request.ClientId);

        var scopes = request.Scopes.Count == 0 ? string.Empty : string.Join(' ', ValidateScopes(request.Scopes));
        var parameters = new List<string>
        {
            "response_type=code",
            "client_id=" + Uri.EscapeDataString(request.ClientId),
            "redirect_uri=" + Uri.EscapeDataString(request.RedirectUri),
            "scope=" + Uri.EscapeDataString(scopes),
            "state=" + Uri.EscapeDataString(State),
            "code_challenge=" + Uri.EscapeDataString(Challenge),
            "code_challenge_method=" + OAuthPkce.Method,
        };

        if (request.ExtraParameters is not null)
        {
            foreach (var (key, value) in request.ExtraParameters)
            {
                if (string.IsNullOrEmpty(key) || ReservedParameters.Contains(key))
                {
                    throw new ArgumentException("The extra parameters may not override OAuth security parameters.", nameof(request));
                }

                parameters.Add(Uri.EscapeDataString(key) + "=" + Uri.EscapeDataString(value));
            }
        }

        var separator = request.AuthorizationEndpoint.Contains('?') ? '&' : '?';
        return new Uri(request.AuthorizationEndpoint + separator + string.Join('&', parameters), UriKind.Absolute);
    }

    /// <summary>
    /// Constant-time check of the <c>state</c> returned by the provider. A state value is valid for exactly one callback:
    /// the first successful check consumes it, so a replayed callback (or a second call) is refused.
    /// </summary>
    public bool ValidateCallback(string? returnedState)
    {
        if (Volatile.Read(ref _consumed) != 0 ||
            Volatile.Read(ref _callbackValidated) != 0 ||
            returnedState is null)
        {
            return false;
        }

        var expected = Encoding.UTF8.GetBytes(State);
        var actual = Encoding.UTF8.GetBytes(returnedState);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(expected, actual)) return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }

        return Interlocked.Exchange(ref _callbackValidated, 1) == 0;
    }

    /// <summary>
    /// Waits for the desktop loopback redirect and validates <c>state</c> before the code is exposed. This is the only
    /// public way to obtain an authorization code from <see cref="LoopbackOAuthListener"/>: the raw callback stays
    /// internal, so a provider cannot accidentally skip the CSRF check and hand an attacker's code to
    /// <see cref="ExchangeCodeAsync"/>.
    /// </summary>
    public async Task<string> WaitForCallbackAsync(LoopbackOAuthListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var callback = await listener.WaitForCallbackAsync(cancellationToken).ConfigureAwait(false);

        if (!ValidateCallback(callback.State))
        {
            throw new OAuthException(
                "The sign-in response did not belong to this authorization request. Start signing in again.",
                requiresReauthentication: true);
        }

        if (callback.HasError)
        {
            var errorCode = SanitizeCode(callback.Error);
            throw new OAuthException(
                $"The provider refused the authorization request ({errorCode ?? "unknown error"}).",
                errorCode,
                requiresReauthentication: true);
        }

        if (string.IsNullOrEmpty(callback.Code))
        {
            throw new OAuthException(
                "The provider did not return an authorization code. Start signing in again.",
                requiresReauthentication: true);
        }

        return callback.Code;
    }

    /// <summary>
    /// Exchanges an authorization code for tokens. The verifier and state are consumed whether this succeeds or not:
    /// a failed exchange must restart from <see cref="BuildAuthorizationUrl"/>, never replay the old code.
    /// </summary>
    public async Task<OAuthTokens> ExchangeCodeAsync(
        string tokenEndpoint,
        string clientId,
        string redirectUri,
        string authorizationCode,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(authorizationCode);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        if (!OAuthRedirect.IsAllowedRedirectUri(redirectUri))
        {
            throw new ArgumentException("The redirect URI must be https, loopback http, or an app custom scheme.", nameof(redirectUri));
        }

        if (Interlocked.Exchange(ref _consumed, 1) != 0)
        {
            throw new OAuthException("This authorization response was already used. Start signing in again.", requiresReauthentication: true);
        }

        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "authorization_code"),
            new("code", authorizationCode),
            new("redirect_uri", redirectUri),
            new("client_id", clientId),
            new("code_verifier", _verifier),
        };

        return await PostTokenRequestAsync(tokenEndpoint, form, previousRefreshToken: null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Refreshes an access token. <c>invalid_grant</c> is surfaced as
    /// <see cref="OAuthException.RequiresReauthentication"/> and must never be retried in a loop.
    /// </summary>
    public async Task<OAuthTokens> RefreshAsync(
        string tokenEndpoint,
        string clientId,
        string refreshToken,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(refreshToken);
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken),
            new("client_id", clientId),
        };

        return await PostTokenRequestAsync(tokenEndpoint, form, refreshToken, cancellationToken).ConfigureAwait(false);
    }

    private async Task<OAuthTokens> PostTokenRequestAsync(
        string tokenEndpoint,
        List<KeyValuePair<string, string>> form,
        string? previousRefreshToken,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(tokenEndpoint);
        if (!OAuthRedirect.IsAllowedEndpoint(tokenEndpoint, _allowInsecureLoopbackEndpoints))
        {
            throw new ArgumentException("The token endpoint must use https.", nameof(tokenEndpoint));
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        var status = (int)response.StatusCode;
        var body = await ReadBoundedBodyAsync(response.Content, status, cancellationToken).ConfigureAwait(false);
        try
        {
            if (body.Length == 0)
            {
                throw new OAuthException(
                    Format($"The token endpoint returned an unusable response (HTTP {status})."),
                    statusCode: status);
            }

            TokenEndpointResponse? parsed;
            try
            {
                parsed = JsonSerializer.Deserialize(body, SyncJsonContext.Default.TokenEndpointResponse);
            }
            catch (JsonException ex)
            {
                throw new OAuthException(
                    Format($"The token endpoint returned a response that is not JSON (HTTP {status})."),
                    errorCode: null,
                    requiresReauthentication: false,
                    statusCode: status,
                    inner: ex);
            }

            if (parsed is null)
            {
                throw new OAuthException(
                    Format($"The token endpoint returned an empty response (HTTP {status})."),
                    statusCode: status);
            }

            var errorCode = SanitizeCode(parsed.Error);
            if (errorCode is not null)
            {
                throw new OAuthException(
                    $"The provider rejected the token request ({errorCode}).",
                    errorCode,
                    requiresReauthentication: errorCode == "invalid_grant",
                    statusCode: (int)response.StatusCode);
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new OAuthException(
                    Format($"The provider rejected the token request (HTTP {status})."),
                    statusCode: status);
            }

            if (string.IsNullOrEmpty(parsed.AccessToken))
            {
                throw new OAuthException("The token endpoint did not return an access token.", statusCode: status);
            }

            return new OAuthTokens
            {
                AccessToken = parsed.AccessToken,
                RefreshToken = parsed.RefreshToken,
                TokenType = parsed.TokenType,
                ExpiresAt = parsed.ExpiresIn is { } seconds ? _clock.UtcNow.Add(ClampLifetime(seconds)) : null,
                Scope = parsed.Scope,
            }.WithRefreshTokenFallback(previousRefreshToken);
        }
        finally
        {
            // The body carried the tokens; do not leave them around in a buffer longer than necessary.
            CryptographicOperations.ZeroMemory(body);
        }
    }

    /// <summary>
    /// Reads at most <see cref="MaxTokenResponseBytes"/> from the response. The declared length is checked before the
    /// body is touched and the stream is abandoned the moment the cap is crossed, so a hostile or broken endpoint cannot
    /// make the app buffer an unbounded body.
    /// </summary>
    private static async Task<byte[]> ReadBoundedBodyAsync(HttpContent content, int status, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is { } declared && declared > MaxTokenResponseBytes)
        {
            throw new OAuthException(
                Format($"The token endpoint returned an unusable response (HTTP {status})."),
                statusCode: status);
        }

        var chunk = new byte[8 * 1024];
        using var buffer = new MemoryStream();
        try
        {
            await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            while (true)
            {
                var read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                if (buffer.Length + read > MaxTokenResponseBytes)
                {
                    throw new OAuthException(
                        Format($"The token endpoint returned an unusable response (HTTP {status})."),
                        statusCode: status);
                }

                await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            return buffer.ToArray();
        }
        finally
        {
            // Both buffers held token text: zero the chunks and the stream's backing array, not only the copy returned.
            CryptographicOperations.ZeroMemory(chunk);
            CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
        }
    }

    private static TimeSpan ClampLifetime(long seconds) =>
        TimeSpan.FromSeconds(Math.Clamp(seconds, 0, 30L * 24 * 60 * 60));

    private static IEnumerable<string> ValidateScopes(IReadOnlyList<string> scopes)
    {
        foreach (var scope in scopes)
        {
            if (string.IsNullOrWhiteSpace(scope) || scope.Any(char.IsWhiteSpace))
            {
                throw new ArgumentException("Each OAuth scope must be one non-empty token without spaces.", nameof(scopes));
            }
        }

        return scopes;
    }

    /// <summary>Only a short, printable error code is ever echoed; provider text is dropped (it may quote request data).</summary>
    private static string? SanitizeCode(string? code)
    {
        if (string.IsNullOrEmpty(code)) return null;
        var cleaned = new string(code
            .Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')
            .Take(64)
            .ToArray());
        return cleaned.Length == 0 ? null : cleaned;
    }

    private static string Format(FormattableString value) => value.ToString(CultureInfo.InvariantCulture);
}
