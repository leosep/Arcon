using System.Security.Cryptography;
using Arcon.Core;
using Konscious.Security.Cryptography;

namespace Arcon.Core.Crypto;

/// <summary>
/// Default provider: BCL AES-256-GCM, BCL HKDF-SHA-256, BCL SHA-256, OS CSPRNG and managed Argon2id
/// (Konscious.Security.Cryptography.Argon2, pinned; see ADR 0002). No native binaries: runs on
/// Windows, macOS, Linux, Android and iOS (AOT) from the same code.
/// </summary>
public sealed class BclCryptoProvider : ICryptoProvider
{
    public const int KeyLength = 32;
    public const int NonceLength = 12;
    public const int TagLength = 16;

    public byte[] DeriveArgon2id(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2Parameters parameters, int outputLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(outputLength);
        if (!parameters.IsSane())
        {
            throw new ArgumentOutOfRangeException(nameof(parameters), "Argon2id parameters are outside the accepted range.");
        }

        // Argon2id from Konscious needs arrays; copy and wipe as soon as possible.
        var passwordBytes = password.ToArray();
        var saltBytes = salt.ToArray();
        try
        {
            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = saltBytes,
                DegreeOfParallelism = parameters.Parallelism,
                Iterations = (int)parameters.Iterations,
                MemorySize = checked((int)parameters.MemoryKib),
            };
            return argon2.GetBytes(outputLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(saltBytes);
        }
    }

    public byte[] Hkdf(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int outputLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(outputLength);
        var output = new byte[outputLength];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, output, salt, info);
        return output;
    }

    public void AeadEncrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        Span<byte> ciphertext,
        Span<byte> tag)
    {
        if (key.Length != KeyLength) throw new ArgumentException("AES-256-GCM requires a 32-byte key.", nameof(key));
        if (nonce.Length != NonceLength) throw new ArgumentException("AES-GCM requires a 12-byte nonce.", nameof(nonce));
        if (tag.Length != TagLength) throw new ArgumentException("AES-GCM requires a 16-byte tag.", nameof(tag));
        if (ciphertext.Length != plaintext.Length) throw new ArgumentException("Ciphertext buffer must match the plaintext length.", nameof(ciphertext));

        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
    }

    public void AeadDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        Span<byte> plaintext)
    {
        if (key.Length != KeyLength) throw new ArgumentException("AES-256-GCM requires a 32-byte key.", nameof(key));
        if (nonce.Length != NonceLength) throw new ArgumentException("AES-GCM requires a 12-byte nonce.", nameof(nonce));
        if (tag.Length != TagLength) throw new ArgumentException("AES-GCM requires a 16-byte tag.", nameof(tag));
        if (plaintext.Length != ciphertext.Length) throw new ArgumentException("Plaintext buffer must match the ciphertext length.", nameof(plaintext));

        using var aes = new AesGcm(key, TagLength);
        try
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        }
        catch (CryptographicException ex)
        {
            throw new AuthenticationFailedException("Vault data failed authentication (wrong key, or the file was modified).") { Source = ex.Source };
        }
    }

    public void FillRandom(Span<byte> destination) => RandomNumberGenerator.Fill(destination);

    public byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right) =>
        CryptographicOperations.FixedTimeEquals(left, right);
}
