using System.Security.Cryptography;
using Arcon.Core;

namespace Arcon.Sync;

/// <summary>Metadata of one remote blob. ETag is the provider's opaque optimistic-concurrency token.</summary>
public sealed record RemoteFileInfo(string Path, string? ETag, long Size, DateTimeOffset ModifiedAt);

/// <summary>
/// Result of an upload. Providers map HTTP 412 / Dropbox <c>conflict</c> / an <c>If-Match</c> mismatch to
/// <see cref="Conflict"/>; anything indistinguishable from success must not be reported as success.
/// </summary>
public sealed record UploadResult(bool Succeeded, string? ETag, bool PreconditionFailed)
{
    public static UploadResult Ok(string? etag) => new(true, etag, false);

    public static UploadResult Conflict() => new(false, null, true);
}

public enum AuthState
{
    NotAuthenticated = 0,
    Authenticated = 1,
    ReauthenticationRequired = 2,
}

/// <summary>
/// A cloud provider is a dumb, opaque blob store (docs/04 §2): it never sees keys, plaintext, titles or item counts.
/// Every implementation must support conditional writes (ETag / revision / If-Match) or emulate them.
/// </summary>
public interface ISyncProvider
{
    string Id { get; }

    Task<AuthState> AuthenticateAsync(CancellationToken cancellationToken = default);

    Task SignOutAsync(CancellationToken cancellationToken = default);

    Task<RemoteFileInfo?> GetInfoAsync(string path, CancellationToken cancellationToken = default);

    Task<Stream> DownloadAsync(string path, CancellationToken cancellationToken = default);

    Task<UploadResult> UploadAsync(string path, Stream data, string? ifMatchEtag, CancellationToken cancellationToken = default);

    Task DeleteAsync(string path, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<RemoteFileInfo>> ListAsync(string prefix, CancellationToken cancellationToken = default);
}

/// <summary>The provider token is missing, revoked or invalid. Do not retry; ask the user to sign in again.</summary>
public sealed class SyncAuthenticationException : ArconException
{
    public SyncAuthenticationException(string message) : base(message)
    {
    }

    public SyncAuthenticationException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>A transient transport failure (offline, 5xx, timeout). Safe to retry with backoff.</summary>
public sealed class SyncNetworkException : ArconException
{
    public SyncNetworkException(string message) : base(message)
    {
    }

    public SyncNetworkException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>The remote blob changed while syncing (precondition failed). Re-download and retry (docs/04 §5 step 4).</summary>
public sealed class SyncConflictException : ArconException
{
    public SyncConflictException(string message) : base(message)
    {
    }

    public SyncConflictException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>
/// The local vault file changed while a sync was running (the user saved an edit). Pushing the snapshot the sync started
/// from would silently throw that edit away, so the sync fails closed instead. Not retryable: start a new sync, which
/// reads the current bytes.
/// </summary>
public sealed class LocalVaultChangedException : ArconException
{
    public LocalVaultChangedException(string message) : base(message)
    {
    }
}

/// <summary>Injected delay so retry/backoff tests are instant and deterministic (no Thread.Sleep).</summary>
public interface IAsyncDelay
{
    Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken = default);
}

public sealed class TaskAsyncDelay : IAsyncDelay
{
    public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken = default) =>
        Task.Delay(delay, cancellationToken);
}

/// <summary>
/// Bounded retry policy for docs/04 §5 step 4: at most five attempts, exponential backoff with jitter. Jitter comes from
/// the OS CSPRNG because AGENTS.md rule 2 forbids <see cref="System.Random"/> anywhere; tests disable it.
/// </summary>
public sealed class RetryPolicy
{
    public const int MaximumAttemptsAllowed = 5;

    public int MaxAttempts { get; init; } = MaximumAttemptsAllowed;

    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromMilliseconds(300);

    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(10);

    public bool AddJitter { get; init; } = true;

    internal void Validate()
    {
        if (MaxAttempts is < 1 or > MaximumAttemptsAllowed)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxAttempts), "Sync retries are limited to 1-5 attempts (docs/04 §5).");
        }

        if (BaseDelay < TimeSpan.Zero || MaxDelay < BaseDelay)
        {
            throw new ArgumentOutOfRangeException(nameof(BaseDelay), "The retry delays are invalid.");
        }
    }

    internal TimeSpan DelayFor(int attempt)
    {
        var factor = Math.Pow(2, Math.Max(0, attempt - 1));
        var milliseconds = Math.Min(BaseDelay.TotalMilliseconds * factor, MaxDelay.TotalMilliseconds);
        if (AddJitter)
        {
            // Up to +50%: spreads retries without ever shortening the backoff.
            milliseconds *= 1 + RandomNumberGenerator.GetInt32(0, 501) / 1000.0;
        }

        return TimeSpan.FromMilliseconds(milliseconds);
    }
}

/// <summary>What the engine needs to sync one local vault against one provider replica.</summary>
public sealed class SyncOptions
{
    /// <summary>Full path of the local <c>vault.arc</c> container. Already-encrypted bytes only.</summary>
    public required string LocalVaultPath { get; init; }

    /// <summary>Remote blob path; defaults to <c>/Arcon/&lt;vault_id&gt;/vault.arc</c> (docs/04 §4).</summary>
    public string? RemotePath { get; init; }

    /// <summary>Optional assertion: refuse to sync if the local file is not this vault id (hex).</summary>
    public string? ExpectedVaultId { get; init; }

    public RetryPolicy Retry { get; init; } = new();
}

public enum SyncStatus
{
    NoChanges = 0,
    PushedLocal = 1,
    PulledRemote = 2,
    Merged = 3,
}

/// <summary>
/// One item that diverged on both sides. The winner is in the vault and the loser's password is preserved in the item's
/// history (ADR 0010); this record is what a UI lists. <see cref="Title"/> is secret (docs/02 §1): never log it, never
/// persist it and never send it to a provider.
/// </summary>
public sealed record SyncConflictInfo(string ItemId, string Title);

/// <summary>
/// Outcome of one verified sync. Revisions, the ETag and the attempt count are non-secret. The <see cref="Conflicts"/>
/// entries carry item titles, which are secret: keep them in memory for the UI only, never in logs or telemetry.
/// </summary>
public sealed record SyncOutcome(
    SyncStatus Status,
    ulong LocalRevision,
    ulong RemoteRevision,
    string? RemoteETag,
    int Attempts,
    IReadOnlyList<SyncConflictInfo> Conflicts);
