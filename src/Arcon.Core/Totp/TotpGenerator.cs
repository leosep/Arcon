using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Arcon.Core.Totp;

public enum TotpAlgorithm
{
    Sha1 = 1,
    Sha256 = 2,
    Sha512 = 3,
}

/// <summary>A parsed TOTP configuration (RFC 6238), optionally read from an <c>otpauth://</c> URI.</summary>
public sealed record TotpConfig(string SecretBase32, int Digits = 6, int PeriodSeconds = 30, TotpAlgorithm Algorithm = TotpAlgorithm.Sha1, string? Issuer = null, string? Account = null)
{
    public static TotpConfig Parse(string value)
    {
        // Malformed *user input* is a format problem, not a programming error: callers (the item editor) catch
        // FormatException and show "invalid secret", so an empty/whitespace value must not escape as ArgumentException.
        ArgumentNullException.ThrowIfNull(value);
        var trimmed = value.Trim();
        if (trimmed.Length == 0)
        {
            throw new FormatException("The TOTP secret is empty.");
        }
        if (!trimmed.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            return new TotpConfig(NormalizeSecret(trimmed));
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Host, "totp", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("Only otpauth://totp/ links are supported.");
        }

        var query = ParseQuery(uri.Query);
        if (!query.TryGetValue("secret", out var secret) || string.IsNullOrWhiteSpace(secret))
        {
            throw new FormatException("The otpauth link has no secret.");
        }

        var digits = ReadNumber(query, "digits", 6);
        if (digits is not (6 or 8)) throw new FormatException("TOTP digits must be 6 or 8.");

        var period = ReadNumber(query, "period", 30);
        if (period is < 1 or > 300) throw new FormatException("TOTP period is out of range.");

        var algorithm = query.TryGetValue("algorithm", out var algorithmText)
            ? algorithmText.ToUpperInvariant() switch
            {
                "SHA1" => TotpAlgorithm.Sha1,
                "SHA256" => TotpAlgorithm.Sha256,
                "SHA512" => TotpAlgorithm.Sha512,
                _ => throw new FormatException("Unsupported TOTP algorithm."),
            }
            : TotpAlgorithm.Sha1;

        var label = Uri.UnescapeDataString(uri.AbsolutePath.Trim('/'));
        var separator = label.IndexOf(':', StringComparison.Ordinal);
        var issuer = query.TryGetValue("issuer", out var issuerText) ? issuerText : separator > 0 ? label[..separator] : null;
        var account = separator > 0 ? label[(separator + 1)..] : label.Length > 0 ? label : null;

        return new TotpConfig(NormalizeSecret(secret), digits, period, algorithm, issuer, account);
    }

    /// <summary>An absent value has a default; a present but unreadable one is an error, not the default.</summary>
    private static int ReadNumber(Dictionary<string, string> query, string name, int fallback)
    {
        if (!query.TryGetValue(name, out var text)) return fallback;
        return int.TryParse(text, CultureInfo.InvariantCulture, out var number)
            ? number
            : throw new FormatException($"The otpauth link has an unreadable {name} value.");
    }

    private static string NormalizeSecret(string secret)
    {
        var builder = new StringBuilder(secret.Length);
        foreach (var c in secret)
        {
            if (c is '-' or '=' || char.IsWhiteSpace(c)) continue;
            var upper = char.ToUpperInvariant(c);
            if (upper is >= 'A' and <= 'Z' or >= '2' and <= '7')
            {
                builder.Append(upper);
                continue;
            }

            // Dropping the character would silently turn a typo (0/O, 1/I, 8/B) into codes that never work.
            throw new FormatException("The TOTP secret contains a character that is not Base32.");
        }

        if (builder.Length == 0) throw new FormatException("The TOTP secret is empty.");
        var normalized = builder.ToString();

        // Fail at entry, not at the first code: a secret too short to form a key would show the same code everywhere.
        _ = TotpGenerator.DecodeBase32(normalized);
        return normalized;
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0) continue;
            result[Uri.UnescapeDataString(pair[..separator])] = Uri.UnescapeDataString(pair[(separator + 1)..]);
        }

        return result;
    }
}

/// <summary>RFC 6238 TOTP, RFC 4226 HOTP.</summary>
public static class TotpGenerator
{
    public const int DefaultPeriodSeconds = 30;
    public const int DefaultDigits = 6;

    public static string Generate(TotpConfig config, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(config);
        var counter = Math.Floor(at.ToUnixTimeSeconds() / (double)config.PeriodSeconds);
        if (counter < 0) throw new ArgumentOutOfRangeException(nameof(at));
        var code = Hotp(DecodeBase32(config.SecretBase32), (ulong)counter, config.Digits, config.Algorithm);
        return code.ToString(CultureInfo.InvariantCulture).PadLeft(config.Digits, '0');
    }

    public static string Generate(string secret, DateTimeOffset at) => Generate(new TotpConfig(secret), at);

    /// <summary>Seconds until the current code rolls over.</summary>
    public static int SecondsRemaining(TotpConfig config, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(config);
        var seconds = at.ToUnixTimeSeconds();
        var elapsed = seconds % config.PeriodSeconds;
        return (int)(config.PeriodSeconds - elapsed);
    }

    /// <summary>Constant-time code check with a +/- window (default one period) for clock drift.</summary>
    public static bool Verify(TotpConfig config, string code, DateTimeOffset at, int windowSteps = 1)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (string.IsNullOrWhiteSpace(code)) return false;
        var normalized = code.Trim().Replace(" ", string.Empty, StringComparison.Ordinal);
        if (normalized.Length != config.Digits || !normalized.All(char.IsAsciiDigit)) return false;

        var counter = (long)Math.Floor(at.ToUnixTimeSeconds() / (double)config.PeriodSeconds);
        for (var offset = -windowSteps; offset <= windowSteps; offset++)
        {
            var candidateCounter = counter + offset;
            if (candidateCounter < 0) continue;
            var candidate = Hotp(DecodeBase32(config.SecretBase32), (ulong)candidateCounter, config.Digits, config.Algorithm)
                .ToString(CultureInfo.InvariantCulture)
                .PadLeft(config.Digits, '0');
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(candidate), Encoding.ASCII.GetBytes(normalized)))
            {
                return true;
            }
        }

        return false;
    }

    [SuppressMessage(
        "Security",
        "CA5350:Do Not Use Weak Cryptographic Algorithms",
        Justification = "RFC 6238/4226 interoperability fixes HMAC-SHA1 for TOTP; this is not used for vault confidentiality.")]
    public static int Hotp(ReadOnlySpan<byte> key, ulong counter, int digits, TotpAlgorithm algorithm)
    {
        if (digits is < 6 or > 8) throw new ArgumentOutOfRangeException(nameof(digits));

        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(counterBytes, counter);

        Span<byte> hash = stackalloc byte[64];
        int hashLength;
        switch (algorithm)
        {
            case TotpAlgorithm.Sha1:
                HMACSHA1.HashData(key, counterBytes, hash);
                hashLength = 20;
                break;
            case TotpAlgorithm.Sha256:
                HMACSHA256.HashData(key, counterBytes, hash);
                hashLength = 32;
                break;
            case TotpAlgorithm.Sha512:
                HMACSHA512.HashData(key, counterBytes, hash);
                hashLength = 64;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        var offset = hash[hashLength - 1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
                     | (hash[offset + 1] << 16)
                     | (hash[offset + 2] << 8)
                     | hash[offset + 3];
        var modulus = (int)Math.Pow(10, digits);
        return binary % modulus;
    }

    /// <summary>RFC 4648 Base32 (A-Z, 2-7), padding optional.</summary>
    public static byte[] DecodeBase32(string encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded)) throw new FormatException("The Base32 secret is empty.");

        var output = new List<byte>(encoded.Length * 5 / 8 + 1);
        var bits = 0;
        var value = 0;
        foreach (var raw in encoded)
        {
            if (raw is '=' or ' ') continue;
            var c = char.ToUpperInvariant(raw);
            int digit = c switch
            {
                >= 'A' and <= 'Z' => c - 'A',
                >= '2' and <= '7' => c - '2' + 26,
                _ => throw new FormatException("The Base32 secret contains an invalid character."),
            };
            value = (value << 5) | digit;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output.Add((byte)((value >> bits) & 0xFF));
            }
        }

        // 5 bits cannot fill one byte: the key would be empty and every code would be the same 30-second constant.
        if (output.Count == 0) throw new FormatException("The Base32 secret is too short to make a key.");

        return output.ToArray();
    }
}
