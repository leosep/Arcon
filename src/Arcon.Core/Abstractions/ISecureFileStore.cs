namespace Arcon.Core.Abstractions;

/// <summary>
/// App-private file storage (docs/01 §3). Implementations must write atomically (temp + fsync + rename) and never
/// leave plaintext temporary files behind.
/// </summary>
public interface ISecureFileStore
{
    Task<bool> ExistsAsync(string path, CancellationToken cancellationToken = default);

    Task<byte[]?> ReadAsync(string path, CancellationToken cancellationToken = default);

    /// <summary>Writes <paramref name="data"/> atomically: same-directory temp file, flush to disk, then rename.</summary>
    Task WriteAtomicAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    Task MoveAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default);

    Task CopyAsync(string sourcePath, string destinationPath, bool overwrite, CancellationToken cancellationToken = default);

    Task DeleteAsync(string path, CancellationToken cancellationToken = default);

    /// <summary>Best-effort overwrite-then-delete for files that held secrets.</summary>
    Task SecureDeleteAsync(string path, CancellationToken cancellationToken = default);
}

/// <summary>
/// Protects small local metadata with an OS facility (DPAPI on Windows, Keychain/Keystore elsewhere).
/// The rolled-back-revision marker lives here so a local attacker cannot forge it by editing a JSON file.
/// </summary>
public interface ILocalSecretProtector
{
    bool IsAvailable { get; }

    byte[] Protect(ReadOnlySpan<byte> data);

    byte[] Unprotect(ReadOnlySpan<byte> data);
}

/// <summary>Used on platforms where no OS protector is wired up yet; documented in docs/KNOWN-UNVERIFIED.md.</summary>
public sealed class NullLocalSecretProtector : ILocalSecretProtector
{
    public bool IsAvailable => false;

    public byte[] Protect(ReadOnlySpan<byte> data) => data.ToArray();

    public byte[] Unprotect(ReadOnlySpan<byte> data) => data.ToArray();
}
