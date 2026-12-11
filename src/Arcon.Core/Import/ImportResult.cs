using Arcon.Core.Models;

namespace Arcon.Core.Import;

/// <summary>Outcome of parsing an import file. Never contains secrets, only counts and non-sensitive warnings.</summary>
public sealed class ImportResult
{
    /// <summary>Upper bound so a hostile file cannot grow the warning list without limit.</summary>
    public const int MaxWarnings = 20;

    public List<ItemPayload> Items { get; } = new();

    public List<string> Warnings { get; } = new();

    public int Skipped { get; set; }

    /// <summary>Warnings dropped after <see cref="MaxWarnings"/>; surfaced as a single summary line.</summary>
    public int SuppressedWarnings { get; private set; }

    public int Total => Items.Count + Skipped;

    public void Warn(string message)
    {
        if (Warnings.Count < MaxWarnings)
        {
            Warnings.Add(message);
        }
        else
        {
            SuppressedWarnings++;
        }
    }
}

/// <summary>
/// Limits that keep a malicious import file from exhausting memory (docs/02 T16).
/// </summary>
public static class ImportLimits
{
    public const int MaxFileBytes = 32 * 1024 * 1024;
    public const int MaxItems = 20_000;
    public const int MaxJsonDepth = 64;
    public const int MaxFieldLength = 64 * 1024;

    public static void EnsureSize(int byteCount)
    {
        if (byteCount > MaxFileBytes)
        {
            // A file the user picked is user input, not a programming error: the UI catches FormatException and shows
            // this message. An ArgumentOutOfRangeException here would escape the import command and crash the screen.
            throw new FormatException("The import file is larger than the 32 MiB limit.");
        }
    }
}
