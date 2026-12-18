using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Generator;
using Arcon.Core.Import;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Totp;
using Arcon.Core.Vault;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>Regressions found in the 2026-12 robustness audit (docs/adr/0014).</summary>
public sealed class RobustnessTests
{
    private const string NewPassword = "an even better passphrase 2026!";

    private sealed class FixedClock(long wallMs) : IClock
    {
        public DateTimeOffset UtcNow { get; } = DateTimeOffset.FromUnixTimeMilliseconds(wallMs);
    }

    [Fact]
    public void PasswordChange_Keep_LeavesTheSecretKeyTheUserHasOnPaper()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        using var secretKey = created.TakeSecretKey()!;

        using var keys = Change(created.Header, secretKey.Bytes, SecretKeyChange.Keep, out var header, out var generated);

        generated.Should().BeNull("nothing new exists that would have to be shown");
        header.SecretKeyEnabled.Should().BeTrue();
        using var unlocked = VaultFactory.Unlock(TestVault.Crypto, header, NewPassword, secretKey.Bytes);
        unlocked.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
    }

    [Theory]
    [InlineData(true, SecretKeyChange.Remove)]
    [InlineData(false, SecretKeyChange.Keep)]
    public void PasswordChange_WithoutSecretKeyAfterwards_OpensWithThePasswordAlone(bool hadSecretKey, SecretKeyChange change)
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, hadSecretKey);
        using var secretKey = created.TakeSecretKey();
        var current = secretKey?.Bytes.ToArray() ?? Array.Empty<byte>();

        using var keys = Change(created.Header, current, change, out var header, out var generated);

        generated.Should().BeNull();
        header.SecretKeyEnabled.Should().BeFalse();
        using var unlocked = VaultFactory.Unlock(TestVault.Crypto, header, NewPassword, ReadOnlySpan<byte>.Empty);
        unlocked.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
    }

    private static VaultKeySet Change(
        VaultHeader current,
        ReadOnlySpan<byte> secretKey,
        SecretKeyChange change,
        out VaultHeader header,
        out SecretKey? generated) =>
        VaultFactory.ChangeMasterPassword(
            TestVault.Crypto, current, TestVault.Password, secretKey, NewPassword, TestVault.Kdf, change, out header, out generated);

    [Fact]
    public void HlcClock_AnExhaustedCounter_MovesForwardInsteadOfWrapping()
    {
        var clock = new HlcClock(new FixedClock(1000), "0123456789abcdef");
        var remote = new HlcStamp(5000, uint.MaxValue, "fedcba9876543210");

        var observed = clock.Observe(remote);

        (observed > remote).Should().BeTrue();
        (clock.Next() > observed).Should().BeTrue();
    }

    [Fact]
    public void LatestStamp_CoversEditsAndDeletions()
    {
        var edited = TestVault.Login("a", "x", counter: 7);
        var deleted = TestVault.Login("b", "y", counter: 1);
        deleted.Deleted = TestVault.Stamp with { Counter = 9 };

        TestVault.Document(edited, deleted).LatestStamp().Counter.Should().Be(9);
        TestVault.Document(edited).LatestStamp().Counter.Should().Be(7);
    }

    [Theory]
    [InlineData("1700000000", "1700000001", true)]
    [InlineData("1700000000", "1699999971", true)]
    [InlineData("1700000000", "1700000300", false)]
    [InlineData("boot-a", "boot-a", true)]
    [InlineData("boot-a", "boot-b", false)]
    [InlineData("1700000000", "boot-a", false)]
    public void IsSameBoot_ToleratesClockCorrectionsButNotAReboot(string first, string second, bool same) =>
        SystemBootSession.IsSameBoot(first, second).Should().Be(same);

    [Theory]
    [InlineData("JBSWY3DPEHPK3PX0")]
    [InlineData("JBSWY3DPEHPK3PX!")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=six")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=")]
    public void Totp_AnUnreadableValue_IsAnErrorInsteadOfWrongCodes(string value)
    {
        var parse = () => TotpConfig.Parse(value);
        parse.Should().Throw<FormatException>();
    }

    [Fact]
    public void Totp_SpacesDashesAndPadding_AreStillAccepted() =>
        TotpConfig.Parse("jbsw y3dp-ehpk 3pxp====").SecretBase32.Should().Be("JBSWY3DPEHPK3PXP");

    [Fact]
    public void Strength_ALongNonLatinPassphrase_IsNotZeroBits()
    {
        PasswordStrength.Evaluate("правильная лошадь батарея скрепка").EntropyBits.Should().BeGreaterThan(60);
        PasswordStrength.Evaluate("contraseña").EntropyBits
            .Should().BeLessThanOrEqualTo(PasswordStrength.Evaluate("contrasena").EntropyBits, "an accent must not inflate it");
    }

    [Fact]
    public void SecretKey_PastedWithLineBreaks_IsAccepted()
    {
        using var key = SecretKey.Generate(TestVault.Crypto);
        using var parsed = SecretKey.Parse("\r\n " + key.ToDisplayString().Replace("-", "-\r\n", StringComparison.Ordinal) + "\n");
        parsed.Bytes.ToArray().Should().Equal(key.Bytes.ToArray());
    }

    [Fact]
    public void Csv_HeaderAliasesAndByteOrderMark_AreUnderstood()
    {
        var result = CsvImporter.Parse(
            "\uFEFFTitle,Login Name,Password,Web Site,otpauth\nMail,me,s3cret,https://example.com,JBSWY3DPEHPK3PXP\n");

        var item = result.Items.Should().ContainSingle().Subject;
        item.Title.Should().Be("Mail");
        item.Login!.Username.Should().Be("me");
        item.Login.Password.Should().Be("s3cret");
        item.Login.Urls.Should().Equal("https://example.com");
        item.Login.TotpSecret.Should().NotBeNullOrEmpty();
    }

    [Theory]
    [InlineData("""{"items":[{"type":"1","name":"x"}]}""")]
    [InlineData("""{"items":[{"type":1,"name":5,"login":[]}]}""")]
    [InlineData("""{"items":[{"type":1,"name":"x","login":{"uris":["a",3]},"fields":["b"]}]}""")]
    [InlineData("""{"items":[7,null]}""")]
    public void Bitwarden_WrongJsonKinds_NeverEscapeAsACrash(string json)
    {
        var parse = () => BitwardenJsonImporter.Parse(json);
        try
        {
            parse();
        }
        catch (FormatException)
        {
            // The documented way to refuse a file.
        }
    }
}
