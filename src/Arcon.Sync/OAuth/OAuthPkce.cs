using System.Security.Cryptography;
using System.Text;

namespace Arcon.Sync.OAuth;

/// <summary>
/// OAuth 2.0 PKCE (RFC 7636) primitives. S256 only: the "plain" method is never produced or accepted, because it
/// gives no protection to a public client (docs/04 §3, cloud-oauth-sync skill).
/// </summary>
public static class OAuthPkce
{
    /// <summary>RFC 7636 §4.2 method name. There is deliberately no constant for "plain".</summary>
    public const string Method = "S256";

    public const int MinimumVerifierLength = 43;
    public const int MaximumVerifierLength = 128;

    /// <summary>32 random bytes -> 43 base64url characters, the shortest legal RFC 7636 verifier.</summary>
    private const int VerifierBytes = 32;

    /// <summary>Creates a code verifier from the OS CSPRNG (<see cref="RandomNumberGenerator"/> only).</summary>
    public static string CreateVerifier()
    {
        Span<byte> bytes = stackalloc byte[VerifierBytes];
        RandomNumberGenerator.Fill(bytes);
        try
        {
            return Base64UrlEncode(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>code_challenge = BASE64URL(SHA-256(ASCII(code_verifier))).</summary>
    public static string CreateChallenge(string codeVerifier)
    {
        ValidateVerifier(codeVerifier);
        var ascii = Encoding.ASCII.GetBytes(codeVerifier);
        var hash = SHA256.HashData(ascii);
        try
        {
            return Base64UrlEncode(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(ascii);
        }
    }

    /// <summary>RFC 7636 §4.1: 43 to 128 characters from the unreserved set.</summary>
    public static void ValidateVerifier(string codeVerifier)
    {
        ArgumentException.ThrowIfNullOrEmpty(codeVerifier);
        if (codeVerifier.Length is < MinimumVerifierLength or > MaximumVerifierLength)
        {
            throw new ArgumentException("The PKCE code verifier must be 43 to 128 characters long.", nameof(codeVerifier));
        }

        foreach (var c in codeVerifier)
        {
            if (!IsUnreserved(c))
            {
                throw new ArgumentException("The PKCE code verifier contains a character outside the unreserved set.", nameof(codeVerifier));
            }
        }
    }

    /// <summary>base64url without padding (RFC 4648 §5).</summary>
    public static string Base64UrlEncode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool IsUnreserved(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_' or '~';
}
