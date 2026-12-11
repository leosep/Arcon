using Arcon.Core.Generator;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Totp;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

public sealed class TotpTests
{
    // RFC 6238 Appendix B: secret is ASCII "12345678901234567890".
    private const string RfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1111111111, "14050471")]
    [InlineData(1234567890, "89005924")]
    [InlineData(2000000000, "69279037")]
    [InlineData(20000000000, "65353130")]
    public void MatchesRfc6238Vectors(long unixTime, string expected)
    {
        var config = new TotpConfig(RfcSecret, Digits: 8);
        TotpGenerator.Generate(config, DateTimeOffset.FromUnixTimeSeconds(unixTime)).Should().Be(expected);
    }

    [Fact]
    public void SixDigitCode_IsTheTruncatedEightDigitCode()
    {
        var config = new TotpConfig(RfcSecret);
        TotpGenerator.Generate(config, DateTimeOffset.FromUnixTimeSeconds(59)).Should().Be("287082");
    }

    [Fact]
    public void Verify_AcceptsAdjacentStepsAndRejectsFarOnes()
    {
        var config = new TotpConfig(RfcSecret);
        var at = DateTimeOffset.FromUnixTimeSeconds(1111111109);
        var code = TotpGenerator.Generate(config, at);

        TotpGenerator.Verify(config, code, at).Should().BeTrue();
        TotpGenerator.Verify(config, code, at.AddSeconds(30), windowSteps: 1).Should().BeTrue();
        TotpGenerator.Verify(config, code, at.AddSeconds(120), windowSteps: 1).Should().BeFalse();
        TotpGenerator.Verify(config, "000000", at).Should().BeFalse();
        TotpGenerator.Verify(config, "abcdef", at).Should().BeFalse();
    }

    [Fact]
    public void SecondsRemaining_CountsDownWithinThePeriod()
    {
        var config = new TotpConfig(RfcSecret);
        TotpGenerator.SecondsRemaining(config, DateTimeOffset.FromUnixTimeSeconds(59)).Should().Be(1);
        TotpGenerator.SecondsRemaining(config, DateTimeOffset.FromUnixTimeSeconds(60)).Should().Be(30);
    }

    [Fact]
    public void ParsesOtpauthUris()
    {
        var config = TotpConfig.Parse("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60&algorithm=SHA256");
        config.SecretBase32.Should().Be("JBSWY3DPEHPK3PXP");
        config.Digits.Should().Be(8);
        config.PeriodSeconds.Should().Be(60);
        config.Algorithm.Should().Be(TotpAlgorithm.Sha256);
        config.Issuer.Should().Be("GitHub");
        config.Account.Should().Be("octocat");
    }

    [Fact]
    public void RejectsMalformedSecrets()
    {
        var act = () => TotpGenerator.Generate(new TotpConfig("NOT-BASE32-1!"), DateTimeOffset.UtcNow);
        act.Should().Throw<FormatException>();
        var parse = () => TotpConfig.Parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP");
        parse.Should().Throw<FormatException>();
    }

    /// <summary>
    /// Regression for the fuzz pass (roadmap 6.6): an empty secret typed in the item editor escapes the editor's
    /// <c>catch (FormatException)</c> if it is reported as an ArgumentException, and a one-character secret decodes to a
    /// zero-byte HMAC key, i.e. every item in the vault would show the same 30-second code.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\n")]
    [InlineData("A")]
    [InlineData("- -")]
    public void RejectsEmptyAndDegenerateTotpSecretsAsFormatErrors(string secret)
    {
        var parse = () => TotpConfig.Parse(secret);
        parse.Should().Throw<FormatException>();
    }
}

public sealed class GeneratorTests
{
    [Fact]
    public void Password_HasRequestedLengthAndEveryClass()
    {
        var options = new PasswordGeneratorOptions { Length = 32 };
        var password = PasswordGenerator.Generate(TestVault.Crypto, options);

        password.Should().HaveLength(32);
        password.Any(char.IsAsciiLetterUpper).Should().BeTrue();
        password.Any(char.IsAsciiLetterLower).Should().BeTrue();
        password.Any(char.IsAsciiDigit).Should().BeTrue();
        password.Any(c => !char.IsLetterOrDigit(c)).Should().BeTrue();
    }

    [Fact]
    public void Password_AvoidsAmbiguousCharactersWhenAsked()
    {
        var options = new PasswordGeneratorOptions { Length = 200, AvoidAmbiguous = true };
        var password = PasswordGenerator.Generate(TestVault.Crypto, options);
        password.Should().NotContainAny("Il1O0oB8S5Z2");
    }

    [Fact]
    public void Password_RespectsDisabledClasses()
    {
        var options = new PasswordGeneratorOptions
        {
            Length = 40,
            UseSymbols = false,
            UseUppercase = false,
            UseDigits = false,
        };
        var password = PasswordGenerator.Generate(TestVault.Crypto, options);
        password.All(char.IsAsciiLetterLower).Should().BeTrue();
    }

    [Fact]
    public void Password_IsNotDeterministic()
    {
        var options = new PasswordGeneratorOptions { Length = 24 };
        PasswordGenerator.Generate(TestVault.Crypto, options)
            .Should().NotBe(PasswordGenerator.Generate(TestVault.Crypto, options));
    }

    [Fact]
    public void Password_RejectsInvalidOptions()
    {
        var act = () => PasswordGenerator.Generate(TestVault.Crypto, new PasswordGeneratorOptions { Length = 4 });
        act.Should().Throw<ArgumentException>();
        act = () => PasswordGenerator.Generate(TestVault.Crypto, new PasswordGeneratorOptions
        {
            UseUppercase = false,
            UseLowercase = false,
            UseDigits = false,
            UseSymbols = false,
        });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Passphrase_UsesTheRequestedNumberOfEffWords()
    {
        var passphrase = PassphraseGenerator.Generate(TestVault.Crypto, wordCount: 6, separator: ".", capitalize: true, includeNumber: true);
        var parts = passphrase.Split('.');
        parts.Should().HaveCount(7, "six words plus the number");
        parts[^1].Should().MatchRegex("^[0-9]{3}$");
        parts[^1].Length.Should().Be(3);
        PassphraseGenerator.EntropyBits(6).Should().BeApproximately(77.5, 0.1);
    }

    [Fact]
    public void Passphrase_IsNotDeterministic()
    {
        PassphraseGenerator.Generate(TestVault.Crypto).Should().NotBe(PassphraseGenerator.Generate(TestVault.Crypto));
    }
}

public sealed class StrengthTests
{
    [Theory]
    [InlineData("password")]
    [InlineData("password123")]
    [InlineData("1234567890")]
    [InlineData("qwertyuiop")]
    [InlineData("aaaaaaaaaaaa")]
    public void CommonPasswords_AreRejected(string password)
    {
        var report = PasswordStrength.Evaluate(password);
        report.IsAcceptable.Should().BeFalse();
        report.Warnings.Should().NotBeEmpty();
    }

    [Theory]
    [InlineData("correct-horse-battery-staple-7f")]
    [InlineData("Vq7$mZ!pL2#xR9@w")]
    [InlineData("cobalt lantern pebble orchard velvet")]
    public void StrongPasswords_Pass(string password)
    {
        PasswordStrength.Evaluate(password).IsAcceptable.Should().BeTrue();
    }

    [Fact]
    public void MasterPasswordPolicy_EnforcesMinimumLengthAndStrength()
    {
        MasterPasswordPolicy.Validate("short").Should().NotBeEmpty();
        MasterPasswordPolicy.Validate(null).Should().NotBeEmpty();
        MasterPasswordPolicy.Validate("correct-horse-battery-staple-7f").Should().BeEmpty();
    }
}

public sealed class HlcTests
{
    private sealed class FrozenClock : IClock
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeMilliseconds(1_000);

        public DateTimeOffset UtcNow => Now;
    }

    [Fact]
    public void Next_IsStrictlyIncreasing_EvenWhenTheWallClockStalls()
    {
        var clock = new FrozenClock();
        var hlc = new HlcClock(clock, "0123456789abcdef");

        var first = hlc.Next();
        var second = hlc.Next();
        clock.Now = clock.Now.AddSeconds(-5);
        var third = hlc.Next();

        second.Should().BeGreaterThan(first);
        third.Should().BeGreaterThan(second);
    }

    [Fact]
    public void Observe_RemoteFuture_ForcesLocalEditsToWin()
    {
        var clock = new FrozenClock();
        var hlc = new HlcClock(clock, "0123456789abcdef");
        var remote = new HlcStamp(9_999, 3, "ffffffffffffffff");

        var observed = hlc.Observe(remote);
        var next = hlc.Next();

        observed.WallMs.Should().Be(9_999);
        next.Should().BeGreaterThan(remote);
    }
}
