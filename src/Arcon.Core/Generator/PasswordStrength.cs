namespace Arcon.Core.Generator;

public enum StrengthScore
{
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Strong = 3,
    Excellent = 4,
}

/// <summary>
/// Culture-free strength level so the UI can localize the label itself. Values mirror <see cref="StrengthScore"/>;
/// <see cref="StrengthReport.Label"/> is kept for compatibility but is English.
/// </summary>
public enum PasswordStrengthLevel
{
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Strong = 3,
    Excellent = 4,
}

public sealed record StrengthReport(StrengthScore Score, double EntropyBits, IReadOnlyList<string> Warnings)
{
    public string Label => Score switch
    {
        StrengthScore.VeryWeak => "Very weak",
        StrengthScore.Weak => "Weak",
        StrengthScore.Fair => "Fair",
        StrengthScore.Strong => "Strong",
        _ => "Excellent",
    };

    public PasswordStrengthLevel Level => (PasswordStrengthLevel)(int)Score;

    public bool IsAcceptable => Score >= StrengthScore.Fair;
}

/// <summary>
/// Lightweight, offline strength estimator (a small zxcvbn-style heuristic: entropy from length and character
/// classes, penalised for words, repeats, sequences and dates). Never sends anything anywhere.
/// </summary>
public static class PasswordStrength
{
    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "password1", "password123", "123456", "12345678", "123456789", "1234567890", "qwerty",
        "qwerty123", "abc123", "letmein", "monkey", "dragon", "iloveyou", "admin", "welcome", "login",
        "passw0rd", "p@ssw0rd", "trustno1", "sunshine", "master", "football", "baseball", "shadow", "superman",
        "batman", "starwars", "whatever", "freedom", "hello", "charlie", "donald", "secret", "summer",
        "winter", "spring", "autumn", "hunter2", "zaq12wsx", "qazwsx", "1q2w3e4r", "asdfghjkl", "aaaaaaaa",
    };

    private static readonly string[] Sequences =
    {
        "abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm",
    };

    private static readonly string[] CommonWords =
    {
        "password", "admin", "welcome", "secret", "dragon", "monkey", "summer", "winter", "football", "baseball",
        "princess", "sunshine", "master", "shadow", "superman", "batman", "trust", "login", "access", "security",
        "company", "internet", "computer", "windows", "google", "facebook", "amazon", "arcon",
    };

    private static readonly string[] EmptyPasswordWarnings = { "The password is empty." };

    public static StrengthReport Evaluate(string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return new StrengthReport(StrengthScore.VeryWeak, 0, EmptyPasswordWarnings);
        }

        var warnings = new List<string>();
        var pool = 0;
        var hasLower = password.Any(char.IsAsciiLetterLower);
        var hasUpper = password.Any(char.IsAsciiLetterUpper);
        var hasDigit = password.Any(char.IsAsciiDigit);
        var hasSymbol = password.Any(c => !char.IsLetterOrDigit(c));
        var classes = 0;
        if (hasLower) { pool += 26; classes++; }
        if (hasUpper) { pool += 26; classes++; }
        if (hasDigit) { pool += 10; classes++; }
        if (hasSymbol) { pool += 32; classes++; }

        // Cyrillic, Greek, CJK...: without this the pool is empty and a long passphrase scores 0 bits. Counted like one
        // lowercase alphabet, and only when there are no ASCII letters, so an accent never inflates the estimate.
        if (!hasLower && !hasUpper && password.Any(c => !char.IsAscii(c) && char.IsLetterOrDigit(c)))
        {
            pool += 26;
            classes++;
        }

        var bits = password.Length * Math.Log2(pool == 0 ? 1 : pool);

        // Repeats: "aaaa", "abab".
        var distinct = password.Distinct().Count();
        if (distinct <= 4 && password.Length > 6)
        {
            bits *= 0.5;
            warnings.Add("It uses very few distinct characters.");
        }
        else if (HasRepeatRun(password, 3))
        {
            bits *= 0.75;
            warnings.Add("It contains repeated characters.");
        }

        // Sequences: "abcd", "1234", reversed keyboards.
        foreach (var sequence in Sequences)
        {
            if (ContainsSubsequence(password, sequence, 4))
            {
                bits *= 0.6;
                warnings.Add("It contains a keyboard or alphabet sequence.");
                break;
            }
        }

        if (CommonPasswords.Contains(password))
        {
            bits = Math.Min(bits, 8);
            warnings.Add("This is one of the most common passwords in the world.");
        }

        foreach (var word in CommonWords)
        {
            if (password.Contains(word, StringComparison.OrdinalIgnoreCase))
            {
                bits -= 8;
                warnings.Add("It contains a common word.");
                break;
            }
        }

        if (password.Length < 12) warnings.Add("It is shorter than 12 characters.");
        if (classes == 1) warnings.Add("It uses only one character class.");
        if (LooksLikeDate(password))
        {
            bits -= 6;
            warnings.Add("It looks like a date or a year.");
        }

        bits = Math.Max(0, bits);
        var score = bits switch
        {
            < 28 => StrengthScore.VeryWeak,
            < 40 => StrengthScore.Weak,
            < 60 => StrengthScore.Fair,
            < 80 => StrengthScore.Strong,
            _ => StrengthScore.Excellent,
        };

        return new StrengthReport(score, Math.Round(bits, 1), warnings.Distinct(StringComparer.Ordinal).ToArray());
    }

    private static bool HasRepeatRun(string value, int runLength)
    {
        var streak = 1;
        for (var i = 1; i < value.Length; i++)
        {
            streak = value[i] == value[i - 1] ? streak + 1 : 1;
            if (streak >= runLength) return true;
        }

        return false;
    }

    private static bool ContainsSubsequence(string value, string sequence, int length)
    {
        var lower = value.ToLowerInvariant();
        for (var i = 0; i + length <= sequence.Length; i++)
        {
            var window = sequence.Substring(i, length);
            if (lower.Contains(window, StringComparison.Ordinal)) return true;
            if (lower.Contains(new string(window.Reverse().ToArray()), StringComparison.Ordinal)) return true;
        }

        return false;
    }

    private static bool LooksLikeDate(string value)
    {
        var digits = new string(value.Where(char.IsAsciiDigit).ToArray());
        if (digits.Length < 4) return false;
        for (var year = 1900; year <= 2100; year++)
        {
            if (digits.Contains(year.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal)) return true;
        }

        return false;
    }
}

/// <summary>Why a master password was rejected. Culture-free so the UI can localize the message itself.</summary>
public enum MasterPasswordIssue
{
    Missing,
    TooShort,
    TooLong,
    WhitespaceOnly,
    TooWeak,
}

/// <summary>Master-password rules (docs/00 §3.2): minimum length plus a strength gate.</summary>
public static class MasterPasswordPolicy
{
    public const int MinimumLength = 12;
    public const int MaximumLength = 1024;

    public static IReadOnlyList<string> Validate(string? password)
    {
        var errors = new List<string>();
        foreach (var issue in ValidateIssues(password))
        {
            errors.Add(issue switch
            {
                MasterPasswordIssue.Missing => "Enter a master password.",
                MasterPasswordIssue.TooShort => $"Use at least {MinimumLength} characters.",
                MasterPasswordIssue.TooLong => $"Use at most {MaximumLength} characters.",
                MasterPasswordIssue.WhitespaceOnly => "The master password cannot be only whitespace.",
                _ => "This master password is too easy to guess. Use a longer passphrase.",
            });
        }

        return errors;
    }

    /// <summary>
    /// The same rules as <see cref="Validate"/> but as structured issues, so the UI can show them in the user's
    /// language. Core itself stays English and culture-free.
    /// </summary>
    public static IReadOnlyList<MasterPasswordIssue> ValidateIssues(string? password)
    {
        var issues = new List<MasterPasswordIssue>();
        if (string.IsNullOrEmpty(password))
        {
            issues.Add(MasterPasswordIssue.Missing);
            return issues;
        }

        if (password.Length < MinimumLength) issues.Add(MasterPasswordIssue.TooShort);
        if (password.Length > MaximumLength) issues.Add(MasterPasswordIssue.TooLong);
        if (password.Trim().Length == 0) issues.Add(MasterPasswordIssue.WhitespaceOnly);
        if (!PasswordStrength.Evaluate(password).IsAcceptable) issues.Add(MasterPasswordIssue.TooWeak);

        return issues;
    }
}
