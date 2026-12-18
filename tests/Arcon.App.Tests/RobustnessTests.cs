using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Arcon.App.ViewModels;
using Arcon.Core.Models;
using Avalonia.Headless.XUnit;
using FluentAssertions;
using Xunit;

namespace Arcon.App.Tests;

/// <summary>Regressions for data loss, lock-out and crash paths found in the December 2026 robustness audit.</summary>
public sealed class RobustnessTests
{
    private const string Password = "correct horse battery staple 42";
    private const string NewPassword = "an entirely different passphrase 2026";

    /// <summary>The default choice used to mint a new Secret Key and destroy it: the vault could never be opened again.</summary>
    [AvaloniaFact]
    public async Task ChangingThePassword_KeepingTheSecretKey_StillOpensWithTheSameSecretKey()
    {
        using var environment = new TestEnvironment();
        var (vault, secretKey) = await CreateVaultAsync(environment, useSecretKey: true);

        var settings = new SettingsViewModel(environment.Shell, vault)
        {
            CurrentPassword = Password,
            CurrentSecretKey = secretKey,
            NewPassword = NewPassword,
            ConfirmPassword = NewPassword,
        };
        settings.KeepSecretKey.Should().BeTrue("this is the default the user gets");
        await settings.ChangeMasterPasswordCommand.ExecuteAsync(null);
        settings.ErrorMessage.Should().BeEmpty();

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = NewPassword;
        unlock.SecretKeyText = secretKey;
        await unlock.UnlockCommand.ExecuteAsync(null);

        unlock.ErrorMessage.Should().BeEmpty();
        environment.Shell.Vault.IsUnlocked.Should().BeTrue();
    }

    [AvaloniaFact]
    public async Task ChangingThePassword_OfAVaultWithoutSecretKey_DoesNotAddOneTheUserNeverSees()
    {
        using var environment = new TestEnvironment();
        var (vault, _) = await CreateVaultAsync(environment, useSecretKey: false);

        var settings = new SettingsViewModel(environment.Shell, vault)
        {
            CurrentPassword = Password,
            NewPassword = NewPassword,
            ConfirmPassword = NewPassword,
        };
        await settings.ChangeMasterPasswordCommand.ExecuteAsync(null);
        settings.ErrorMessage.Should().BeEmpty();

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.ShowSecretKeyField.Should().BeFalse();
        unlock.MasterPassword = NewPassword;
        await unlock.UnlockCommand.ExecuteAsync(null);
        environment.Shell.Vault.IsUnlocked.Should().BeTrue();
    }

    [AvaloniaFact]
    public async Task AMistypedSecretKey_IsAnError_NotACrash()
    {
        using var environment = new TestEnvironment();
        var (vault, _) = await CreateVaultAsync(environment, useSecretKey: true);

        var settings = new SettingsViewModel(environment.Shell, vault)
        {
            CurrentPassword = Password,
            CurrentSecretKey = "A3-NOPE",
            NewPassword = NewPassword,
            ConfirmPassword = NewPassword,
        };
        await settings.ChangeMasterPasswordCommand.ExecuteAsync(null);
        settings.HasError.Should().BeTrue();

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password;
        unlock.SecretKeyText = "A3-NOPE";
        await unlock.UnlockCommand.ExecuteAsync(null);
        unlock.HasError.Should().BeTrue();
        unlock.IsBusy.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task LockNow_OnTheUnlockOrSetupScreen_DoesNotClaimThereIsNoVault()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();
        environment.Shell.LockNowCommand.Execute(null);
        environment.Shell.Current.Should().BeOfType<SetupViewModel>();

        await CreateVaultAsync(environment, useSecretKey: false);
        environment.Shell.LockNowCommand.Execute(null);
        environment.Shell.LockNowCommand.Execute(null);
        environment.Shell.Current.Should().BeOfType<UnlockViewModel>().Which.VaultExists.Should().BeTrue();
    }

    [AvaloniaFact]
    public async Task Locking_WhileTheSecretKeyIsOnScreen_DoesNotDestroyTheOnlyCopy()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();
        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        await setup.CreateCommand.ExecuteAsync(null);
        setup.ShowSecretKey.Should().BeTrue();

        environment.Shell.Lock("idle");

        environment.Shell.Current.Should().BeSameAs(setup);
        setup.SecretKeyDisplay.Should().StartWith("A3-");
    }

    /// <summary>Retrying a failed save used to add the item twice, and a failed delete stayed deleted in memory.</summary>
    [AvaloniaFact]
    public async Task AFailedSave_LeavesMemoryAsItWas_AndTheRetryDoesNotDuplicate()
    {
        using var environment = new TestEnvironment();
        var (vault, _) = await CreateVaultAsync(environment, useSecretKey: false);
        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "Mail";

        using (BlockVaultFile(environment))
        {
            await vault.SaveCommand.ExecuteAsync(null);
        }

        vault.HasError.Should().BeTrue();
        environment.Shell.Vault.Current!.Document.Items.Should().BeEmpty();
        vault.Draft.Should().NotBeNull("the user must not lose what they typed");

        await vault.SaveCommand.ExecuteAsync(null);
        vault.HasError.Should().BeFalse();
        environment.Shell.Vault.Current!.Document.Items.Should().ContainSingle();

        using (BlockVaultFile(environment))
        {
            await vault.DeleteCommand.ExecuteAsync(null);
        }

        vault.HasError.Should().BeTrue();
        environment.Shell.Vault.Current!.Document.Items.Single().IsDeleted.Should().BeFalse();
    }

    [AvaloniaFact]
    public async Task AFailedImport_AddsNothing()
    {
        using var environment = new TestEnvironment();
        var (vault, _) = await CreateVaultAsync(environment, useSecretKey: false);
        environment.Dialogs.NextOpen = ("a.csv", "csv", "name,username,password\nMail,me,secret\n");
        var settings = new SettingsViewModel(environment.Shell, vault);

        using (BlockVaultFile(environment))
        {
            await settings.ImportCommand.ExecuteAsync(null);
        }

        settings.HasError.Should().BeTrue();
        environment.Shell.Vault.Current!.Document.Items.Should().BeEmpty();
    }

    [Fact]
    public void EditingAnItem_KeepsTheFieldsTheEditorDoesNotShow()
    {
        var identity = new ItemPayload
        {
            Type = ItemType.Identity,
            Title = "Me",
            Identity = new IdentityFields { FirstName = "Ana", PassportNumber = "P123", NationalId = "N456" },
        };
        ItemDraftViewModel.FromPayload(identity).Apply(identity);
        identity.Identity!.PassportNumber.Should().Be("P123");
        identity.Identity.NationalId.Should().Be("N456");

        var card = new ItemPayload { Type = ItemType.Card, Title = "Visa", Card = new CardFields { Pin = "0000" } };
        ItemDraftViewModel.FromPayload(card).Apply(card);
        card.Card!.Pin.Should().Be("0000");

        var wifi = new ItemPayload { Type = ItemType.Wifi, Title = "Home", Wifi = new WifiFields { Hidden = true } };
        ItemDraftViewModel.FromPayload(wifi).Apply(wifi);
        wifi.Wifi!.Hidden.Should().BeTrue();
    }

    [AvaloniaFact]
    public async Task SearchingWhileEditing_KeepsTheUnsavedEdit_AndCancelDiscardsIt()
    {
        using var environment = new TestEnvironment();
        var (vault, _) = await CreateVaultAsync(environment, useSecretKey: false);
        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "Mail";
        await vault.SaveCommand.ExecuteAsync(null);

        vault.EditCommand.Execute(null);
        vault.Draft!.Username = "typed-but-not-saved";
        vault.SearchText = "zzz";
        vault.SearchText = string.Empty;

        vault.IsEditing.Should().BeTrue();
        vault.Draft!.Username.Should().Be("typed-but-not-saved");

        vault.CancelEditCommand.Execute(null);
        vault.IsEditing.Should().BeFalse();
        vault.Draft!.Username.Should().BeEmpty();
    }

    private static FileStream BlockVaultFile(TestEnvironment environment) =>
        new(environment.Repository.VaultPath, FileMode.Open, FileAccess.Read, FileShare.Read);

    private static async Task<(VaultViewModel Vault, string SecretKey)> CreateVaultAsync(
        TestEnvironment environment,
        bool useSecretKey)
    {
        await environment.Shell.InitializeAsync();
        var setup = environment.Shell.Current.Should().BeOfType<SetupViewModel>().Subject;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = useSecretKey;
        await setup.CreateCommand.ExecuteAsync(null);
        var secretKey = setup.SecretKeyDisplay;
        if (useSecretKey) setup.ContinueToVaultCommand.Execute(null);
        return (environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject, secretKey);
    }
}
