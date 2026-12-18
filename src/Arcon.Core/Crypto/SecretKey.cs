using System.Security.Cryptography;
using System.Text;

namespace Arcon.Core.Crypto;

/// <summary>
/// 128-bit device-held Secret Key (docs/03 §1, §2). Displayed as
/// <c>A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX</c> (Base32 Crockford, 26 data chars + 1 checksum char).
/// The Secret Key never leaves the device and is never uploaded: only its HKDF output is used locally.
/// </summary>
public sealed class SecretKey : IDisposable
{
    public const string Prefix = "A3";
    public const int KeyLengthBytes = 16;
    public const int EncodedLength = 26;
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int GroupTotal = 27;

    private readonly SecureBuffer _key;

    private SecretKey(SecureBuffer key) => _key = key;

    public ReadOnlySpan<byte> Bytes => _key.ReadOnlySpan;

    public static SecretKey Generate(ICryptoProvider crypto)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        var buffer = new SecureBuffer(KeyLengthBytes);
        try
        {
            crypto.FillRandom(buffer.Span);
            return new SecretKey(buffer);
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>Renders the canonical, printable form of the key.</summary>
    public string ToDisplayString()
    {
        var checksum = ChecksumChar(_key.ReadOnlySpan);
        var full = Base32Encode(_key.ReadOnlySpan) + checksum;
        var grouped = new StringBuilder(Prefix, full.Length + 7);
        grouped.Append('-');
        var index = 0;
        foreach (var group in new[] { 6, 6, 5, 5, 5 })
        {
            grouped.Append(full.AsSpan(index, group));
            index += group;
            if (index < full.Length) grouped.Append('-');
        }

        return grouped.ToString();
    }

    /// <summary>Parses a user-supplied Secret Key. Tolerates dashes/spaces and Crockford look-alikes (O→0, I/L→1).</summary>
    public static SecretKey Parse(string text)
    {
        if (!TryParse(text, out var key, out var error))
        {
            throw new FormatException(error);
        }

        return key!;
    }

    public static bool TryParse(string? text, out SecretKey? key, out string error)
    {
        key = null;
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = "The Secret Key is empty.";
            return false;
        }

        var cleaned = new StringBuilder(text.Length);
        foreach (var raw in text)
        {
            if (raw == '-' || char.IsWhiteSpace(raw)) continue;
            var c = char.ToUpperInvariant(raw);
            c = c switch
            {
                'O' => '0',
                'I' => '1',
                'L' => '1',
                'U' => 'V',
                _ => c,
            };
            if (Alphabet.IndexOf(c) < 0)
            {
                error = "The Secret Key contains an invalid character.";
                return false;
            }

            cleaned.Append(c);
        }

        if (!cleaned.ToString().StartsWith(Prefix, StringComparison.Ordinal))
        {
            error = "The Secret Key must start with A3.";
            return false;
        }

        cleaned.Remove(0, Prefix.Length);
        if (cleaned.Length != GroupTotal)
        {
            error = "The Secret Key must contain 27 characters after A3.";
            return false;
        }

        var payloadChars = cleaned.ToString().AsSpan(0, EncodedLength);
        var checksumChar = cleaned[GroupTotal - 1];

        var buffer = new SecureBuffer(KeyLengthBytes);
        try
        {
            if (!Base32Decode(payloadChars, buffer.Span))
            {
                buffer.Dispose();
                error = "The Secret Key is not valid Base32.";
                return false;
            }

            var expected = ChecksumChar(buffer.ReadOnlySpan);
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(expected.ToString()),
                    Encoding.ASCII.GetBytes(checksumChar.ToString())))
            {
                buffer.Dispose();
                error = "The Secret Key checksum does not match (it was probably mistyped).";
                return false;
            }

            key = new SecretKey(buffer);
            return true;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    private static char ChecksumChar(ReadOnlySpan<byte> key)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(key, hash);
        return Alphabet[hash[0] & 0x1F];
    }

    internal static string Base32Encode(ReadOnlySpan<byte> data)
    {
        var chars = new char[(data.Length * 8 + 4) / 5];
        var bits = 0;
        var value = 0;
        var index = 0;
        foreach (var b in data)
        {
            value = (value << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                chars[index++] = Alphabet[(value >> bits) & 0x1F];
            }
        }

        if (bits > 0) chars[index++] = Alphabet[(value << (5 - bits)) & 0x1F];
        return new string(chars, 0, index);
    }

    internal static bool Base32Decode(ReadOnlySpan<char> encoded, Span<byte> destination)
    {
        var bits = 0;
        var value = 0;
        var index = 0;
        foreach (var c in encoded)
        {
            var digit = Alphabet.IndexOf(char.ToUpperInvariant(c));
            if (digit < 0) return false;
            value = (value << 5) | digit;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                if (index >= destination.Length) return false;
                destination[index++] = (byte)((value >> bits) & 0xFF);
            }
        }

        return index == destination.Length;
    }

    public void Dispose() => _key.Dispose();
}
