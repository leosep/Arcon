using System.Text.Json.Serialization;
using Arcon.Core;

namespace Arcon.Sync.OAuth;

/// <summary>
/// Tokens returned by a provider's token endpoint. They are held as <see cref="string"/> because they arrive as JSON
/// text and are handed to HTTP headers; they are never logged, never written outside the token store and never placed
/// in a URL. <see cref="ToString"/> is redacted on purpose so they cannot leak through debugging output.
/// </summary>
public sealed class OAuthTokens
{
    public string AccessToken { get; init; } = string.Empty;

    public string? RefreshToken { get; init; }

    public string? TokenType { get; init; }

    public DateTimeOffset? ExpiresAt { get; init; }

    public string? Scope { get; init; }

    public bool HasRefreshToken => !string.IsNullOrEmpty(RefreshToken);

    /// <summary>True when the access token is missing, already expired, or expires within <paramref name="skew"/>.</summary>
    public bool IsExpired(DateTimeOffset now, TimeSpan? skew = null) =>
        ExpiresAt is null || ExpiresAt.Value <= now + (skew ?? TimeSpan.FromMinutes(5));

    /// <summary>Keeps the old refresh token when the provider did not rotate it (RFC 6749 §6).</summary>
    public OAuthTokens WithRefreshTokenFallback(string? previousRefreshToken) =>
        HasRefreshToken || string.IsNullOrEmpty(previousRefreshToken)
            ? this
            : new OAuthTokens
            {
                AccessToken = AccessToken,
                RefreshToken = previousRefreshToken,
                TokenType = TokenType,
                ExpiresAt = ExpiresAt,
                Scope = Scope,
            };

    public override string ToString() => "OAuthTokens(redacted)";
}

/// <summary>Typed OAuth failure. Messages and <see cref="ErrorCode"/> never contain tokens (AGENTS.md rule 3).</summary>
public sealed class OAuthException : ArconException
{
    public OAuthException(
        string message,
        string? errorCode = null,
        bool requiresReauthentication = false,
        int? statusCode = null)
        : base(message)
    {
        ErrorCode = errorCode;
        RequiresReauthentication = requiresReauthentication;
        StatusCode = statusCode;
    }

    public OAuthException(
        string message,
        string? errorCode,
        bool requiresReauthentication,
        int? statusCode,
        Exception inner)
        : base(message, inner)
    {
        ErrorCode = errorCode;
        RequiresReauthentication = requiresReauthentication;
        StatusCode = statusCode;
    }

    /// <summary>Sanitized OAuth <c>error</c> value, e.g. <c>invalid_grant</c>.</summary>
    public string? ErrorCode { get; }

    /// <summary>True for <c>invalid_grant</c>: the grant is dead and the user must sign in again; never retry in a loop.</summary>
    public bool RequiresReauthentication { get; }

    public int? StatusCode { get; }
}

/// <summary>Everything needed to start an authorization-code + PKCE flow. Scopes are least-privilege per provider.</summary>
public sealed record OAuthAuthorizationRequest
{
    public required string AuthorizationEndpoint { get; init; }

    public required string ClientId { get; init; }

    public required string RedirectUri { get; init; }

    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, string>? ExtraParameters { get; init; }
}

/// <summary>What the loopback listener (or a platform auth session) handed back for one authorization request.</summary>
public sealed record OAuthCallbackResult(string? Code, string? State, string? Error)
{
    public bool HasError => !string.IsNullOrEmpty(Error);
}

/// <summary>Token endpoint response body (RFC 6749 §5.1 / §5.2). Never logged as a whole.</summary>
internal sealed class TokenEndpointResponse
{
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; set; }

    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; set; }

    [JsonPropertyName("token_type")]
    public string? TokenType { get; set; }

    [JsonPropertyName("expires_in")]
    public long? ExpiresIn { get; set; }

    [JsonPropertyName("scope")]
    public string? Scope { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("error_description")]
    public string? ErrorDescription { get; set; }
}
