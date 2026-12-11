using Arcon.Core.Crypto;
using Arcon.Core.Import;
using Arcon.Core.Totp;
using Arcon.Core.Vault;
using FluentAssertions;
using FsCheck;
using FsCheck.Xunit;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// Fuzzing half of docs/06 roadmap 6.6: every parser here eats attacker-controlled bytes (docs/02 T16), so the contract
/// is "fail closed with a documented error, never leak, never hang, never grow without limit". A property test is what
/// turns that sentence into something that runs: any other exception type escaping is a bug, and so is a result that
/// exceeds the documented limits.
/// </summary>
public sealed class ParserFuzzTests
{
    /// <summary>Exceptions a parser may legitimately raise for malformed input. Anything else is a defect.</summary>
    private static void ShouldOnlyFailClosed(Action parse)
    {
        try
        {
            parse();
        }
        catch (FormatException)
        {
            // Documented: the file is not what the parser expects, or it exceeds ImportLimits.MaxFileBytes.
        }
        catch (ArconException)
        {
            // Documented: a vault-format error (corrupt / unsupported / re-keyed).
        }
        catch (Exception ex)
        {
            throw new Xunit.Sdk.XunitException(
                $"Parser leaked {ex.GetType().Name} for adversarial input: {ex.Message}");
        }
    }

    [Property(MaxTest = 200)]
    public void Csv_OnlyFailsClosed(string csv)
    {
        ShouldOnlyFailClosed(() => CsvImporter.Parse(csv));
    }

    [Property(MaxTest = 200)]
    public void Bitwarden_OnlyFailsClosed(string json)
    {
        ShouldOnlyFailClosed(() => BitwardenJsonImporter.Parse(json));
    }

    [Property(MaxTest = 200)]
    public void Csv_ResultStaysWithinDocumentedLimits(string csv)
    {
        ImportResult? result = null;
        try
        {
            result = CsvImporter.Parse(csv);
        }
        catch (FormatException)
        {
        }

        if (result is null) return;

        result.Items.Count.Should().BeLessThanOrEqualTo(ImportLimits.MaxItems);
        result.Warnings.Count.Should().BeLessThanOrEqualTo(ImportResult.MaxWarnings);
        result.Items.Should().OnlyContain(item => item.Title.Length <= ImportLimits.MaxFieldLength);
    }

    [Property(MaxTest = 200)]
    public void Bitwarden_ResultStaysWithinDocumentedLimits(string json)
    {
        ImportResult? result = null;
        try
        {
            result = BitwardenJsonImporter.Parse(json);
        }
        catch (FormatException)
        {
        }

        if (result is null) return;

        result.Items.Count.Should().BeLessThanOrEqualTo(ImportLimits.MaxItems);
        result.Warnings.Count.Should().BeLessThanOrEqualTo(ImportResult.MaxWarnings);
    }

    [Property(MaxTest = 200)]
    public void Totp_ParsesOrRejectsWithoutLeaking(byte[] bytes, string text)
    {
        // Random Base32 (including the real otpauth:// shape) must never do more than reject.
        ShouldOnlyFailClosed(() => TotpGenerator.DecodeBase32(text));
        ShouldOnlyFailClosed(() => TotpConfig.Parse(text));
        ShouldOnlyFailClosed(() => TotpConfig.Parse("otpauth://totp/label?secret=" + text));
        ShouldOnlyFailClosed(() => TotpConfig.Parse("otpauth://totp/" + text + "?secret=JBSWY3DPEHPK3PXP"));

        // Whatever decodes must be non-empty: an empty key would make every code identical.
        try
        {
            TotpGenerator.DecodeBase32(text).Should().NotBeEmpty();
        }
        catch (FormatException)
        {
        }

        bytes.Should().NotBeNull();
    }

    [Property(MaxTest = 200)]
    public void SecretKey_TryParseNeverThrows(string text)
    {
        var parsed = SecretKey.TryParse(text, out var key, out var error);
        if (parsed)
        {
            key.Should().NotBeNull();
            error.Should().BeEmpty();
        }
        else
        {
            key.Should().BeNull();
            error.Should().NotBeNullOrWhiteSpace();
        }
    }

    [Property(MaxTest = 200)]
    public void VaultHeader_RejectsRandomBytesWithoutLeaking(byte[] bytes)
    {
        VaultHeader? header = null;
        ShouldOnlyFailClosed(() => header = VaultContainer.ReadHeader(bytes));

        // Whatever survives the parser must still be an Arcon header: no other magic exists.
        header?.HeaderHash.Should().HaveCount(32);
    }
}
