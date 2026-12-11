using System.Security.Cryptography;
using System.Text;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Desktop.Platform;
using FluentAssertions;
using Xunit;

namespace Arcon.App.Tests;

/// <summary>
/// The quick-unlock device key (docs/03 §6) and the DPAPI protector for local metadata are the only platform services that
/// touch a Windows API with no in-memory equivalent. Every other test fakes the keystore, so these run against the real
/// DPAPI on Windows and are skipped elsewhere (the same pattern as the WindowsDpapiTokenStore tests).
/// </summary>
public sealed class DpapiPlatformTests : IDisposable
{
    private static readonly byte[] Aad = "vault-id:0123456789abcdef"u8.ToArray();

    private readonly string _directory = Path.Combine(
        Path.GetTempPath(), "arcon-dpapi-tests", Guid.NewGuid().ToString("N"));

    public DpapiPlatformTests()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_directory);
        }
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // A leaked temp directory must not fail the suite.
        }
    }

    private string KeyPath => Path.Combine(_directory, "device-key.dat");

    [Fact]
    public async Task EnsureKey_IsIdempotentAndKeepsTheSameDpapiKey()
    {
        if (!OperatingSystem.IsWindows()) return;

        var first = new DpapiKeystore(KeyPath);
        (await first.EnsureKeyAsync()).Should().BeTrue();
        var protectedFile = await File.ReadAllBytesAsync(KeyPath);
        protectedFile.Should().NotBeEmpty().And.HaveCountLessThanOrEqualTo(4096);

        // Second call must not regenerate the key: a fresh instance still unwraps what the first one wrapped.
        (await first.EnsureKeyAsync()).Should().BeTrue();
        var wrapped = await first.WrapAsync(new byte[32], Aad);

        using var second = new DpapiKeystore(KeyPath);
        (await second.EnsureKeyAsync()).Should().BeTrue();
        (await second.UnwrapAsync(wrapped, Aad)).Should().Equal(new byte[32]);
    }

    [Fact]
    public async Task WrapUnwrap_RoundTripsTheVaultKey()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var keystore = new DpapiKeystore(KeyPath);
        await keystore.EnsureKeyAsync();
        var vaultKey = RandomNumberGenerator.GetBytes(32);

        var wrapped = await keystore.WrapAsync(vaultKey, Aad);

        wrapped.Should().HaveCount(12 + 32 + 16, "nonce || ciphertext || tag");
        wrapped.Should().NotContainInOrder(vaultKey, "the vault key itself must never reach the file or the wrap");
        (await keystore.UnwrapAsync(wrapped, Aad)).Should().Equal(vaultKey);

        // Two wraps of the same key differ: the nonce is random every time (docs/02 T12).
        (await keystore.WrapAsync(vaultKey, Aad)).Should().NotEqual(wrapped);
        CryptographicOperations.ZeroMemory(vaultKey);
    }

    [Fact]
    public async Task Unwrap_RequiresTheSameAssociatedData()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var keystore = new DpapiKeystore(KeyPath);
        await keystore.EnsureKeyAsync();
        var wrapped = await keystore.WrapAsync(RandomNumberGenerator.GetBytes(32), Aad);

        var act = () => keystore.UnwrapAsync(wrapped, "another-vault"u8.ToArray());

        await act.Should().ThrowAsync<KeystoreException>()
            .WithMessage("*authenticate*", "AAD binds the wrap to one vault (docs/03 §6)");
    }

    [Fact]
    public async Task Unwrap_TamperedBlob_FailsClosed()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var keystore = new DpapiKeystore(KeyPath);
        await keystore.EnsureKeyAsync();
        var wrapped = await keystore.WrapAsync(RandomNumberGenerator.GetBytes(32), Aad);
        wrapped[^1] ^= 0x01;

        var act = () => keystore.UnwrapAsync(wrapped, Aad);

        await act.Should().ThrowAsync<KeystoreException>();
    }

    [Fact]
    public async Task DeleteKey_MakesWrappingUnavailableUntilAKeyIsCreatedAgain()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var keystore = new DpapiKeystore(KeyPath);
        await keystore.EnsureKeyAsync();
        var wrapped = await keystore.WrapAsync(RandomNumberGenerator.GetBytes(32), Aad);

        await keystore.DeleteKeyAsync();
        File.Exists(KeyPath).Should().BeFalse("signing out of quick unlock removes the device key");

        var unavailable = () => keystore.WrapAsync(new byte[32], Aad);
        await unavailable.Should().ThrowAsync<KeystoreUnavailableException>();

        // A new key is a different key: the old wrap must not decrypt (biometric set change / key reset).
        (await keystore.EnsureKeyAsync()).Should().BeTrue();
        var stale = () => keystore.UnwrapAsync(wrapped, Aad);
        await stale.Should().ThrowAsync<KeystoreException>();
    }

    [Fact]
    public async Task TamperedKeyFile_IsReplacedAndOldWrapsStayUnreadable()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var keystore = new DpapiKeystore(KeyPath);
        await keystore.EnsureKeyAsync();
        var wrapped = await keystore.WrapAsync(RandomNumberGenerator.GetBytes(32), Aad);

        await File.WriteAllBytesAsync(KeyPath, RandomNumberGenerator.GetBytes(64));

        (await keystore.EnsureKeyAsync()).Should().BeTrue("a corrupt device key file is regenerated, not trusted");
        var stale = () => keystore.UnwrapAsync(wrapped, Aad);
        await stale.Should().ThrowAsync<KeystoreException>();
    }

    [Fact]
    public void LocalSecretProtector_RoundTripsAndRejectsAForeignBlob()
    {
        if (!OperatingSystem.IsWindows()) return;

        var protector = new DpapiLocalSecretProtector();
        protector.IsAvailable.Should().BeTrue();
        var marker = "revision:42|device:0123456789abcdef"u8.ToArray();

        var protectedBytes = protector.Protect(marker);

        protectedBytes.Should().NotEqual(marker);
        Encoding.ASCII.GetString(protectedBytes).Should().NotContain("revision", "the rollback marker must not be readable on disk");
        protector.Unprotect(protectedBytes).Should().Equal(marker);

        var act = () => protector.Unprotect(RandomNumberGenerator.GetBytes(64));
        act.Should().Throw<CryptographicException>("a foreign or tampered blob fails closed");
    }
}
