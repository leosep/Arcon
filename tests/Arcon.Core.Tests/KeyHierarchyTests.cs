using System.Text;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Vault;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

public sealed class SecretKeyTests
{
    [Fact]
    public void Generate_ProducesParseableCanonicalDisplay()
    {
        using var key = SecretKey.Generate(TestVault.Crypto);
        var text = key.ToDisplayString();

        text.Should().StartWith("A3-");
        text.Replace("-", string.Empty, StringComparison.Ordinal).Length.Should().Be(2 + 27);

        using var parsed = SecretKey.Parse(text);
        parsed.Bytes.ToArray().Should().Equal(key.Bytes.ToArray());
    }

    [Fact]
    public void Parse_ToleratesDashesSpacesAndCrockfordLookAlikes()
    {
        using var key = SecretKey.Generate(TestVault.Crypto);
        var canonical = key.ToDisplayString();
        var noisy = "  " + canonical.ToLowerInvariant().Replace('0', 'o').Replace('1', 'l') + "  ";

        using var parsed = SecretKey.Parse(noisy);
        parsed.Bytes.ToArray().Should().Equal(key.Bytes.ToArray());
    }

    [Fact]
    public void Parse_RejectsWrongChecksum()
    {
        using var key = SecretKey.Generate(TestVault.Crypto);
        var text = key.ToDisplayString();
        var last = text[^1];
        var broken = text[..^1] + (last == 'Z' ? 'Y' : 'Z');

        var act = () => SecretKey.Parse(broken);
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void TryParse_ReportsErrorsWithoutSecrets()
    {
        SecretKey.TryParse("A3-ABC", out var key, out var error).Should().BeFalse();
        key.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
        SecretKey.TryParse(null, out _, out _).Should().BeFalse();
    }

    [Fact]
    public void Generate_IsRandom()
    {
        using var first = SecretKey.Generate(TestVault.Crypto);
        using var second = SecretKey.Generate(TestVault.Crypto);
        first.Bytes.ToArray().Should().NotEqual(second.Bytes.ToArray());
    }
}

public sealed class KeyHierarchyTests
{
    [Fact]
    public void CreateAndUnlock_WithSecretKey_RoundTrips()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        created.SecretKey.Should().NotBeNull();

        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, created.SecretKey!.Bytes);
        keys.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
    }

    [Fact]
    public void CreateAndUnlock_WithoutSecretKey_RoundTrips()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: false);
        created.SecretKey.Should().BeNull();

        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);
        keys.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
    }

    [Fact]
    public void WrongPassword_FailsClosed()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: false);
        var act = () =>
        {
            using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, "not the password", ReadOnlySpan<byte>.Empty);
        };
        act.Should().Throw<AuthenticationFailedException>();
    }

    [Fact]
    public void CorrectPasswordWithoutSecretKey_FailsClosed()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        var act = () =>
        {
            using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);
        };
        act.Should().Throw<AuthenticationFailedException>();
    }

    [Fact]
    public void WrongSecretKey_WithCorrectPassword_FailsClosed()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        using var other = SecretKey.Generate(TestVault.Crypto);

        var act = () =>
        {
            using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, other.Bytes);
        };
        act.Should().Throw<AuthenticationFailedException>();
    }

    [Fact]
    public void MasterPasswordChange_RewrapsWithoutReencryptingItems()
    {
        const string newPassword = "an even better passphrase 2026!";
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        using var secretKey = SecretKey.Parse(created.SecretKey!.ToDisplayString());

        using var newKeys = VaultFactory.ChangeMasterPassword(
            TestVault.Crypto,
            created.Header,
            TestVault.Password,
            secretKey.Bytes,
            newPassword,
            TestVault.Kdf,
            SecretKeyChange.Rotate,
            out var newHeader,
            out var newSecretKey);

        newKeys.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
        newSecretKey.Should().NotBeNull();

        // Old password no longer opens the new header; the new credentials do.
        using var rotatedSecret = newSecretKey!;
        var act = () =>
        {
            using var keys = VaultFactory.Unlock(TestVault.Crypto, newHeader, TestVault.Password, rotatedSecret.Bytes);
        };
        act.Should().Throw<AuthenticationFailedException>();

        using var unlocked = VaultFactory.Unlock(TestVault.Crypto, newHeader, newPassword, rotatedSecret.Bytes);
        unlocked.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
        newHeader.WrappedVaultKey.Should().NotEqual(created.Header.WrappedVaultKey);
        newHeader.KdfSalt.Should().NotEqual(created.Header.KdfSalt);
    }

    [Fact]
    public void PasswordNormalization_IsNfkdInsensitiveToCombiningCharacters()
    {
        const string composed = "contrase\u00f1a segura y larga 1!";
        const string decomposed = "contrasen\u0303a segura y larga 1!";

        using var created = VaultFactory.Create(TestVault.Crypto, composed, TestVault.Kdf, useSecretKey: false);
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, decomposed, ReadOnlySpan<byte>.Empty);
        keys.VaultKey.ToArray().Should().Equal(created.Keys.VaultKey.ToArray());
    }

    [Fact]
    public void Header_TamperingAnyByte_IsDetected()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: false);
        var headerBytes = created.Header.ToBytes();

        for (var i = 0; i < headerBytes.Length; i++)
        {
            var tampered = (byte[])headerBytes.Clone();
            tampered[i] ^= 0x01;
            var act = () => VaultHeader.Parse(tampered);
            act.Should().Throw<ArconException>($"byte {i} is inside the authenticated header");
        }
    }

    [Fact]
    public void Header_WithDowngradedKdfBelowFloor_IsRejected()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: false);
        var headerBytes = created.Header.ToBytes();

        // Rewrite m_kib to 8 MiB. The header hash will no longer match, so this must fail (never silently downgrade).
        headerBytes[23] = 0x00;
        headerBytes[24] = 0x20;
        var act = () => VaultHeader.Parse(headerBytes);
        act.Should().Throw<ArconException>();
    }

    [Fact]
    public void Header_RoundTripPreservesFields()
    {
        using var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: true);
        var parsed = VaultHeader.Parse(created.Header.ToBytes());

        parsed.VaultId.Should().Equal(created.Header.VaultId);
        parsed.Kdf.Should().Be(created.Header.Kdf);
        parsed.KdfSalt.Should().Equal(created.Header.KdfSalt);
        parsed.SecretKeyEnabled.Should().BeTrue();
        parsed.Epoch.Should().Be(VaultFactory.InitialEpoch);
        parsed.WrappedVaultKey.Should().Equal(created.Header.WrappedVaultKey);
    }
}
