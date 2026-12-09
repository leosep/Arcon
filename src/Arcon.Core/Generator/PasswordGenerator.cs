using System.Globalization;
using Arcon.Core.Crypto;

namespace Arcon.Core.Generator;

public sealed record PasswordGeneratorOptions
{
    public int Length { get; init; } = 20;

    public bool UseUppercase { get; init; } = true;

    public bool UseLowercase { get; init; } = true;

    public bool UseDigits { get; init; } = true;

    public bool UseSymbols { get; init; } = true;

    public bool AvoidAmbiguous { get; init; }

    public string? ExtraSymbols { get; init; }

    public const int MinimumLength = 8;
    public const int MaximumLength = 256;

    public bool IsValid => Length is >= MinimumLength and <= MaximumLength && (UseUppercase || UseLowercase || UseDigits || UseSymbols);
}

/// <summary>
/// CSPRNG password generator. Uses unbiased rejection sampling and guarantees at least one character from every
/// selected class, then shuffles with the same CSPRNG (docs/00 §3.1).
/// </summary>
public static class PasswordGenerator
{
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{};:,.?/";
    private const string Ambiguous = "Il1O0oB8S5Z2";

    public static string Generate(ICryptoProvider crypto, PasswordGeneratorOptions options)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.IsValid) throw new ArgumentException("Invalid password generator options.", nameof(options));

        var classes = new List<string>(4);
        if (options.UseUppercase) classes.Add(Filter(Upper, options.AvoidAmbiguous));
        if (options.UseLowercase) classes.Add(Filter(Lower, options.AvoidAmbiguous));
        if (options.UseDigits) classes.Add(Filter(Digits, options.AvoidAmbiguous));
        if (options.UseSymbols) classes.Add(Filter(Symbols + (options.ExtraSymbols ?? string.Empty), options.AvoidAmbiguous));

        var alphabet = string.Concat(classes);
        if (alphabet.Length == 0) throw new ArgumentException("The selected character classes are empty.", nameof(options));
        if (options.Length < classes.Count) throw new ArgumentException("Password length is shorter than the number of character classes.", nameof(options));

        var chars = new char[options.Length];
        for (var i = 0; i < classes.Count; i++)
        {
            chars[i] = classes[i][SecureRandom(crypto, classes[i].Length)];
        }

        for (var i = classes.Count; i < chars.Length; i++)
        {
            chars[i] = alphabet[SecureRandom(crypto, alphabet.Length)];
        }

        // Fisher-Yates with CSPRNG so the mandatory characters are not always first.
        for (var i = chars.Length - 1; i > 0; i--)
        {
            var j = SecureRandom(crypto, i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }

    private static string Filter(string input, bool avoidAmbiguous) =>
        avoidAmbiguous ? new string(input.Where(c => !Ambiguous.Contains(c, StringComparison.Ordinal)).ToArray()) : input;

    /// <summary>Unbiased random integer in [0, max) using rejection sampling.</summary>
    internal static int SecureRandom(ICryptoProvider crypto, int max)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(max);
        Span<byte> buffer = stackalloc byte[4];
        var limit = uint.MaxValue - (uint.MaxValue % (uint)max);
        while (true)
        {
            crypto.FillRandom(buffer);
            var value = BitConverter.ToUInt32(buffer);
            if (value < limit) return (int)(value % (uint)max);
        }
    }
}

/// <summary>Word-based passphrase generator backed by the EFF large wordlist (7776 words, 12.9 bits each).</summary>
public static class PassphraseGenerator
{
    public const int WordListSize = 7776;
    private static readonly string[] Words = LoadWordList();

    public static string Generate(ICryptoProvider crypto, int wordCount = 5, string separator = "-", bool capitalize = false, bool includeNumber = false)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        if (wordCount is < 3 or > 12) throw new ArgumentOutOfRangeException(nameof(wordCount), "Use between 3 and 12 words.");

        var parts = new string[wordCount];
        for (var i = 0; i < wordCount; i++)
        {
            var word = Words[PasswordGenerator.SecureRandom(crypto, Words.Length)];
            parts[i] = capitalize ? char.ToUpperInvariant(word[0]) + word[1..] : word;
        }

        var passphrase = string.Join(separator ?? "-", parts);
        if (includeNumber)
        {
            passphrase += separator + PasswordGenerator.SecureRandom(crypto, 1000).ToString("D3", CultureInfo.InvariantCulture);
        }

        return passphrase;
    }

    public static double EntropyBits(int wordCount) => wordCount * Math.Log2(WordListSize);

    private static string[] LoadWordList()
    {
        var assembly = typeof(PassphraseGenerator).Assembly;
        using var stream = assembly.GetManifestResourceStream("Arcon.Core.Generator.Data.eff_large_wordlist.txt")
            ?? throw new InvalidOperationException("The EFF wordlist resource is missing.");
        using var reader = new StreamReader(stream);
        var words = new List<string>(WordListSize);
        while (reader.ReadLine() is { } line)
        {
            var separator = line.IndexOf('\t', StringComparison.Ordinal);
            var word = separator >= 0 ? line[(separator + 1)..] : line;
            word = word.Trim();
            if (word.Length > 0) words.Add(word);
        }

        if (words.Count != WordListSize)
        {
            throw new InvalidOperationException($"The EFF wordlist is corrupt: expected {WordListSize} words, found {words.Count}.");
        }

        return words.ToArray();
    }
}
