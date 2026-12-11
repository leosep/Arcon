using System.Globalization;

namespace Arcon.Sync.Providers;

/// <summary>
/// Everything the OneDrive provider needs that is not a secret. The OAuth client id of a **public client** (PKCE) is a
/// public value, like a website's URL: no client secret exists, and none may ever be embedded (docs/04 §3).
/// </summary>
public sealed class OneDriveOptions
{
    public const string ProviderId = "onedrive";

    /// <summary>The app folder root of Microsoft Graph (docs/04 §3: <c>/drive/special/approot</c>).</summary>
    public const string DefaultGraphAppRoot = "https://graph.microsoft.com/v1.0/me/drive/special/approot";

    /// <summary>Microsoft Graph refuses a simple upload above 250 MiB; stay well below it.</summary>
    public const long DefaultMaxUploadBytes = 200L * 1024 * 1024;

    /// <summary>
    /// Upper bound for a downloaded blob. The engine refuses a bigger vault container anyway; the provider enforces the
    /// limit earlier so a hostile Content-Length cannot make it buffer an unbounded body.
    /// </summary>
    public const long DefaultMaxDownloadBytes = 256L * 1024 * 1024;

    /// <summary>
    /// The client id of the app registration (public client, PKCE, "allow public client flows"). Empty until the
    /// developer registers it, and an empty id fails closed instead of starting a half-configured flow.
    /// </summary>
    public required string ClientId { get; init; }

    /// <summary>Entra tenant: <c>common</c>, <c>consumers</c>, <c>organizations</c> or a tenant id.</summary>
    public string Tenant { get; init; } = "common";

    /// <summary>Test seam: point the token endpoint at a fake server. Production never sets it.</summary>
    public string? TokenEndpointOverride { get; init; }

    /// <summary>Test seam, like <see cref="TokenEndpointOverride"/>.</summary>
    public string? AuthorizationEndpointOverride { get; init; }

    /// <summary>Test seam for the Graph root. Production keeps <see cref="DefaultGraphAppRoot"/>.</summary>
    public string GraphAppRoot { get; init; } = DefaultGraphAppRoot;

    /// <summary>Least privilege (docs/04 §3): the app folder only, plus an offline refresh token.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = ["Files.ReadWrite.AppFolder", "offline_access"];

    public long MaxUploadBytes { get; init; } = DefaultMaxUploadBytes;

    public long MaxDownloadBytes { get; init; } = DefaultMaxDownloadBytes;

    public string AuthorizationEndpoint => AuthorizationEndpointOverride ?? string.Create(
        CultureInfo.InvariantCulture,
        $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/authorize");

    public string TokenEndpoint => TokenEndpointOverride ?? string.Create(
        CultureInfo.InvariantCulture,
        $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/token");

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(ClientId)
        && ClientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_')
        && MaxUploadBytes > 0
        && MaxDownloadBytes > 0;

    /// <summary>The store key for this provider's token. A null vault id means "provider-wide".</summary>
    public string? VaultId { get; init; }
}

/// <summary>
/// A provider refused an operation for a reason retrying cannot fix (size limit, wrong item kind, unusable stream).
/// The message never contains a path derived from user data beyond what the caller already passed in.
/// </summary>
public sealed class SyncProviderException : Arcon.Core.ArconException
{
    public SyncProviderException(string message) : base(message)
    {
    }

    public SyncProviderException(string message, Exception inner) : base(message, inner)
    {
    }
}
