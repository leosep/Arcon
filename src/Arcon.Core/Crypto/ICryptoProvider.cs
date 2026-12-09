namespace Arcon.Core.Crypto;

/// <summary>
/// The only crypto surface the rest of the app may use (docs/03 §1, docs/01 §3).
/// Swappable for tests and for a future vetted native backend.
/// </summary>
public interface ICryptoProvider
{
    /// <summary>Argon2id password hashing (RFC 9106).</summary>
    byte[] DeriveArgon2id(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2Parameters parameters, int outputLength);

    /// <summary>HKDF-SHA-256 (RFC 5869) key derivation / separation.</summary>
    byte[] Hkdf(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int outputLength);

    /// <summary>AES-256-GCM encryption. Returns ciphertext and tag in separate buffers.</summary>
    void AeadEncrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        Span<byte> ciphertext,
        Span<byte> tag);

    /// <summary>AES-256-GCM decryption. Throws <see cref="AuthenticationFailedException"/> on tag mismatch.</summary>
    void AeadDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        Span<byte> plaintext);

    /// <summary>Fills the buffer with CSPRNG output (<see cref="System.Security.Cryptography.RandomNumberGenerator"/> only).</summary>
    void FillRandom(Span<byte> destination);

    /// <summary>SHA-256 over the concatenated data.</summary>
    byte[] Sha256(ReadOnlySpan<byte> data);

    /// <summary>Constant-time equality for secrets and MACs.</summary>
    bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right);
}
