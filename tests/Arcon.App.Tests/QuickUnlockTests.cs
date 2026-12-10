using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.Core;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Vault;
using Avalonia.Headless.XUnit;
using FluentAssertions;
using Xunit;

namespace Arcon.App.Tests;

/// <summary>
/// Quick unlock (docs/03 §6): the device keystore wraps the Vault Key, the OS prompt gates it, and every invalidation
/// rule of docs/00 §3.2 sends the user back to the master password. The tests use an in-memory AES-GCM keystore and a
/// scripted prompt; no OS facility is touched.
/// </summary>
public sealed class QuickUnlockTests
{
    private const string Password = "correct horse battery staple 42";
    private const string NewPassword = "an entirely different passphrase 2026";
    private const string AadLabel = "arc/quickunlock/v1";

    [AvaloniaFact]
    public async Task Enabling_WrapsTheVaultKey_AndNeverStoresIt()
    {
        var keystore = new FakeKeystore();
        var biometrics = new FakeBiometrics();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: biometrics);

        var vault = await CreateVaultAsync(environment);
        var settings = await EnableQuickUnlockAsync(environment, vault);

        settings.IsQuickUnlockEnabled.Should().BeTrue();
        settings.HasError.Should().BeFalse();
        environment.QuickUnlock.IsConfigured.Should().BeTrue();
        keystore.HasKey.Should().BeTrue("the device key is created on first use");

        File.Exists(environment.Paths.QuickUnlockFile).Should().BeTrue();
        var fileText = File.ReadAllText(environment.Paths.QuickUnlockFile);
        var vaultKey = environment.Shell.Vault.Current!.Keys.VaultKey.ToArray();

        fileText.Should().NotContain(Password, "the master password is never written anywhere");
        fileText.Should().NotContain(
            Convert.ToBase64String(vaultKey),
            "the Vault Key must only ever exist inside the keystore's AEAD envelope");

        using var document = JsonDocument.Parse(fileText);
        var root = document.RootElement;
        var wrapped = Convert.FromBase64String(root.GetProperty("wrappedKey").GetString()!);

        // The wrap is bound to the vault id and epoch (AAD), so the same device key cannot unwrap it elsewhere.
        var unwrapped = await keystore.UnwrapAsync(wrapped, Aad(environment.Shell.Vault.Current!.Header));
        unwrapped.Should().Equal(vaultKey, "the wrap carries the Vault Key under the device key");

        var wrongEpoch = environment.Shell.Vault.Current!.Header.Epoch + 1;
        Func<Task> act = () => keystore.UnwrapAsync(wrapped, Aad(environment.Shell.Vault.Current!.Header, wrongEpoch));
        await act.Should().ThrowAsync<KeystoreException>("a different epoch must not authenticate");

        CryptographicOperations.ZeroMemory(vaultKey);
    }

    [AvaloniaFact]
    public async Task QuickUnlock_OpensTheVault_AndDisablingRemovesTheWrapAndTheDeviceKey()
    {
        var keystore = new FakeKeystore();
        var biometrics = new FakeBiometrics();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: biometrics);

        var vault = await CreateVaultAsync(environment);
        var settings = await EnableQuickUnlockAsync(environment, vault);

        environment.Shell.Lock();
        environment.Shell.Vault.IsUnlocked.Should().BeFalse();

        var unlock = environment.Shell.Current.Should().BeOfType<UnlockViewModel>().Subject;
        await unlock.QuickUnlockAvailability;
        unlock.ShowQuickUnlock.Should().BeTrue("the feature is enabled and the device can do it");

        await unlock.QuickUnlockCommand.ExecuteAsync(null);

        environment.Shell.Vault.IsUnlocked.Should().BeTrue();
        environment.Shell.Current.Should().BeOfType<VaultViewModel>();
        biometrics.PromptCount.Should().Be(1, "the OS prompt gates the unwrap");
        unlock.ErrorMessage.Should().BeEmpty();

        var vaultView = (VaultViewModel)environment.Shell.Current!;
        var reopened = new SettingsViewModel(environment.Shell, vaultView);
        await reopened.QuickUnlockLoad;
        reopened.IsQuickUnlockEnabled.Should().BeTrue();

        await reopened.DisableQuickUnlockCommand.ExecuteAsync(null);

        reopened.IsQuickUnlockEnabled.Should().BeFalse();
        environment.QuickUnlock.IsConfigured.Should().BeFalse();
        keystore.HasKey.Should().BeFalse("turning it off destroys the device key");
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task FiveFailedBiometrics_DeleteTheWrap_AndTheMasterPasswordStillWorks()
    {
        var keystore = new FakeKeystore();
        var biometrics = new FakeBiometrics();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: biometrics);

        var vault = await CreateVaultAsync(environment);
        await EnableQuickUnlockAsync(environment, vault);

        biometrics.NextResult = BiometricResult.Failed;
        environment.Shell.Lock();
        var unlock = environment.Shell.Current.Should().BeOfType<UnlockViewModel>().Subject;
        await unlock.QuickUnlockAvailability;

        for (var attempt = 1; attempt <= QuickUnlockService.MaxFailedAttempts; attempt++)
        {
            await unlock.QuickUnlockCommand.ExecuteAsync(null);

            environment.Shell.Vault.IsUnlocked.Should().BeFalse($"attempt {attempt} must not open the vault");
            biometrics.PromptCount.Should().Be(attempt, "each attempt must reach the OS prompt");
        }

        environment.QuickUnlock.IsConfigured.Should().BeFalse("five failures turn the feature off");
        keystore.HasKey.Should().BeFalse();
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();

        unlock.ShowQuickUnlock.Should().BeFalse();
        unlock.HasError.Should().BeTrue();

        unlock.MasterPassword = Password;
        await unlock.UnlockCommand.ExecuteAsync(null);
        environment.Shell.Vault.IsUnlocked.Should().BeTrue("the master password is always the way back");
    }

    [AvaloniaFact]
    public async Task ExpiredWrap_IsPruned_AndReportedAsExpired()
    {
        var clock = new FakeClock();
        var keystore = new FakeKeystore();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: new FakeBiometrics(), clock: clock);

        var vault = await CreateVaultAsync(environment);
        await EnableQuickUnlockAsync(environment, vault);

        clock.Advance(TimeSpan.FromDays(QuickUnlockService.DefaultLifetimeDays + 1));

        // A restart re-reads the file instead of trusting the in-process cache.
        var afterRestart = NewService(environment, keystore);
        afterRestart.GetStatus().BlockReason.Should().Be(QuickUnlockBlockReason.Expired);

        await afterRestart.PruneInvalidAsync(environment.Shell.Vault.Current!.Header);

        afterRestart.IsConfigured.Should().BeFalse();
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
        keystore.HasKey.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task Reboot_InvalidatesTheWrap()
    {
        var boot = new FakeBootSession();
        var keystore = new FakeKeystore();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: new FakeBiometrics(), boot: boot);

        var vault = await CreateVaultAsync(environment);
        await EnableQuickUnlockAsync(environment, vault);

        boot.CurrentBootId = "boot-2";

        var afterRestart = NewService(environment, keystore, boot: boot);
        afterRestart.GetStatus().BlockReason.Should().Be(QuickUnlockBlockReason.DeviceChanged);

        await afterRestart.PruneInvalidAsync(environment.Shell.Vault.Current!.Header);

        afterRestart.IsConfigured.Should().BeFalse();
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task WrapFromAnotherEpoch_IsPruned()
    {
        var keystore = new FakeKeystore();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: new FakeBiometrics());

        var vault = await CreateVaultAsync(environment);
        await EnableQuickUnlockAsync(environment, vault);

        var epoch = environment.Shell.Vault.Current!.Header.Epoch;
        RewriteState(environment.Paths.QuickUnlockFile, "\"epoch\"\\s*:\\s*\\d+", $"\"epoch\": {epoch + 1}");

        var afterRestart = NewService(environment, keystore);
        afterRestart.IsConfigured.Should().BeTrue("only the vault/epoch binding is broken, not the wrap itself");

        await afterRestart.PruneInvalidAsync(environment.Shell.Vault.Current!.Header);

        afterRestart.IsConfigured.Should().BeFalse("the wrap belongs to a previous key generation");
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
        keystore.HasKey.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task TamperedWrap_FailsClosed_AndIsDeleted()
    {
        var keystore = new FakeKeystore();
        var biometrics = new FakeBiometrics();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: biometrics);

        var vault = await CreateVaultAsync(environment);
        await EnableQuickUnlockAsync(environment, vault);

        var original = ReadWrappedKey(environment.Paths.QuickUnlockFile);
        var tampered = (byte[])original.Clone();
        tampered[^1] ^= 0xFF;
        RewriteState(
            environment.Paths.QuickUnlockFile,
            "\"wrappedKey\"\\s*:\\s*\"[^\"]*\"",
            $"\"wrappedKey\": \"{Convert.ToBase64String(tampered)}\"");

        var afterRestart = NewService(environment, keystore, biometrics);
        var header = environment.Shell.Vault.Current!.Header;

        Func<Task> attempt = () => afterRestart.UnlockAsync("Unlock your Arcon vault", header);
        var failure = await attempt.Should().ThrowAsync<QuickUnlockException>();
        failure.Which.Reason.Should().Be(QuickUnlockBlockReason.Tampered);

        afterRestart.IsConfigured.Should().BeFalse("an unauthenticated wrap is never retried");
        keystore.HasKey.Should().BeFalse();
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task MissingBiometrics_HidesTheAffordance_AndCannotBeEnabled()
    {
        var keystore = new FakeKeystore();
        var biometrics = new FakeBiometrics { IsAvailable = false };
        using var environment = new TestEnvironment(keystore: keystore, biometrics: biometrics);

        var vault = await CreateVaultAsync(environment);
        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.QuickUnlockLoad;
        settings.IsQuickUnlockSupported.Should().BeFalse();

        settings.QuickUnlockPassword = Password;
        await settings.EnableQuickUnlockCommand.ExecuteAsync(null);

        settings.HasError.Should().BeTrue();
        settings.IsQuickUnlockEnabled.Should().BeFalse();
        environment.QuickUnlock.IsConfigured.Should().BeFalse();
        keystore.HasKey.Should().BeFalse("no keystore key is created for a feature that cannot work");

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        await unlock.QuickUnlockAvailability;
        unlock.ShowQuickUnlock.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task MissingKeystore_HidesTheAffordance()
    {
        var keystore = new FakeKeystore { IsAvailable = false };
        using var environment = new TestEnvironment(keystore: keystore);

        var vault = await CreateVaultAsync(environment);
        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.QuickUnlockLoad;

        settings.IsQuickUnlockSupported.Should().BeFalse();
        settings.ShowQuickUnlockSection.Should().BeFalse();
        environment.QuickUnlock.IsConfigured.Should().BeFalse();

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        await unlock.QuickUnlockAvailability;
        unlock.ShowQuickUnlock.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task WrongMasterPassword_DoesNotEnableQuickUnlock()
    {
        var keystore = new FakeKeystore();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: new FakeBiometrics());
        environment.QuickUnlock.LifetimeDays = QuickUnlockService.DefaultLifetimeDays;

        var vault = await CreateVaultAsync(environment);
        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.QuickUnlockLoad;
        settings.IsQuickUnlockSupported.Should().BeTrue("the feature is available; only the password is wrong");

        settings.QuickUnlockPassword = "this is not the master password";
        await settings.EnableQuickUnlockCommand.ExecuteAsync(null);

        settings.HasError.Should().BeTrue("enabling requires re-authentication");
        environment.QuickUnlock.IsConfigured.Should().BeFalse();
        keystore.HasKey.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task ChangingTheMasterPassword_TurnsQuickUnlockOff()
    {
        var keystore = new FakeKeystore();
        using var environment = new TestEnvironment(keystore: keystore, biometrics: new FakeBiometrics());

        var vault = await CreateVaultAsync(environment);
        var settings = await EnableQuickUnlockAsync(environment, vault);
        settings.IsQuickUnlockEnabled.Should().BeTrue();

        settings.CurrentPassword = Password;
        settings.NewPassword = NewPassword;
        settings.ConfirmPassword = NewPassword;
        await settings.ChangeMasterPasswordCommand.ExecuteAsync(null);

        settings.HasError.Should().BeFalse(settings.ErrorMessage);
        environment.QuickUnlock.IsConfigured.Should().BeFalse("a re-wrapped Vault Key must not keep the old bypass");
        keystore.HasKey.Should().BeFalse();
        File.Exists(environment.Paths.QuickUnlockFile).Should().BeFalse();
    }

    private static async Task<VaultViewModel> CreateVaultAsync(TestEnvironment environment)
    {
        await environment.Shell.InitializeAsync();
        var setup = environment.Shell.Current.Should().BeOfType<SetupViewModel>().Subject;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;
        await setup.CreateCommand.ExecuteAsync(null);
        return environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;
    }

    private static async Task<SettingsViewModel> EnableQuickUnlockAsync(
        TestEnvironment environment,
        VaultViewModel vault)
    {
        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.QuickUnlockLoad;
        settings.QuickUnlockPassword = Password;
        await settings.EnableQuickUnlockCommand.ExecuteAsync(null);
        return settings;
    }

    /// <summary>A second service instance over the same files, as if the app had restarted.</summary>
    private static QuickUnlockService NewService(
        TestEnvironment environment,
        IKeystore keystore,
        IBiometricAuth? biometrics = null,
        IBootSession? boot = null) =>
        new(
            environment.Paths.QuickUnlockFile,
            keystore,
            biometrics ?? new FakeBiometrics(),
            environment.Clock,
            boot ?? new FakeBootSession());

    /// <summary>Mirrors the production AAD: label || vault id || epoch (LE).</summary>
    private static byte[] Aad(VaultHeader header, uint? epoch = null)
    {
        var label = System.Text.Encoding.UTF8.GetBytes(AadLabel);
        var aad = new byte[label.Length + header.VaultId.Length + sizeof(uint)];
        label.CopyTo(aad, 0);
        header.VaultId.CopyTo(aad, label.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(label.Length + header.VaultId.Length), epoch ?? header.Epoch);
        return aad;
    }

    private static byte[] ReadWrappedKey(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        return Convert.FromBase64String(document.RootElement.GetProperty("wrappedKey").GetString()!);
    }

    private static void RewriteState(string path, string pattern, string replacement)
    {
        var text = File.ReadAllText(path);
        var updated = Regex.Replace(text, pattern, replacement);
        updated.Should().NotBe(text, "the test must actually change the stored state");
        File.WriteAllText(path, updated);
    }
}
