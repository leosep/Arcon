using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.App.Views;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Storage;
using Avalonia.Headless.XUnit;
using FluentAssertions;
using Xunit;

namespace Arcon.App.Tests;

public sealed class ShellFlowTests
{
    private const string Password = "correct horse battery staple 42";
    private const string NewPassword = "an entirely different passphrase 2026";

    [AvaloniaFact]
    public async Task Setup_CreatesVault_ThenItemsSurviveLockAndUnlock()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();
        environment.Shell.Current.Should().BeOfType<SetupViewModel>();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = true;

        await setup.CreateCommand.ExecuteAsync(null);

        setup.ShowSecretKey.Should().BeTrue("the Secret Key is shown exactly once");
        var secretKey = setup.SecretKeyDisplay;
        secretKey.Should().StartWith("A3-");
        setup.VaultId.Should().HaveLength(32);

        setup.ContinueToVaultCommand.Execute(null);
        var vault = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;

        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "GitHub";
        vault.Draft.Username = "octocat";
        vault.Draft.Password = "s3cr3t-Pa55phrase!";
        await vault.SaveCommand.ExecuteAsync(null);

        vault.Items.Should().ContainSingle();
        vault.TotalCount.Should().Be(1);
        vault.ToastText.Should().Be("Saved.");

        environment.Shell.Lock();
        environment.Shell.Vault.IsUnlocked.Should().BeFalse("locking drops the decrypted document and keys");
        environment.Shell.Current.Should().BeOfType<UnlockViewModel>();

        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password;
        unlock.SecretKeyText = secretKey;
        await unlock.UnlockCommand.ExecuteAsync(null);

        var reopened = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;
        reopened.Items.Should().ContainSingle();
        reopened.SelectedRow = reopened.Items[0];
        reopened.Draft!.Title.Should().Be("GitHub");
        reopened.Draft.Password.Should().Be("s3cr3t-Pa55phrase!");
    }

    [AvaloniaFact]
    public async Task Unlock_WithoutSecretKey_FailsAndKeepsTheVaultLocked()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = true;
        await setup.CreateCommand.ExecuteAsync(null);
        setup.ContinueToVaultCommand.Execute(null);

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password;
        unlock.SecretKeyText = string.Empty;
        await unlock.UnlockCommand.ExecuteAsync(null);

        unlock.ErrorMessage.Should().Contain("Secret Key");
        environment.Shell.Vault.IsUnlocked.Should().BeFalse();
    }

    /// <summary>
    /// ADR 0013: the UI keeps the master password in a <c>string</c> only while the user is typing it, and clears the
    /// field as soon as the attempt is rejected - the vault stays on screen, so a rejected password must not stay in a
    /// bound TextBox (and in the managed heap) until the next attempt.
    /// </summary>
    [AvaloniaFact]
    public async Task Unlock_RejectedPassword_IsClearedFromTheField()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;
        await setup.CreateCommand.ExecuteAsync(null);
        setup.ContinueToVaultCommand.Execute(null);

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password + "x";
        await unlock.UnlockCommand.ExecuteAsync(null);

        unlock.ErrorMessage.Should().NotBeEmpty();
        environment.Shell.Vault.IsUnlocked.Should().BeFalse();
        unlock.MasterPassword.Should().BeEmpty("a rejected password must be cleared (ADR 0013)");
    }

    /// <summary>
    /// ADR 0013: the UI keeps the master password in a <c>string</c> only while the user is typing it, and clears the
    /// field as soon as the attempt finishes - successful or not, and again when the shell locks.
    /// </summary>
    [AvaloniaFact]
    public async Task Unlock_ClearsThePasswordFieldAfterSuccessAndAfterLock()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;

        await setup.CreateCommand.ExecuteAsync(null);
        setup.MasterPassword.Should().BeEmpty("creating the vault must clear the setup screen's copy");
        setup.ConfirmPassword.Should().BeEmpty();
        setup.ContinueToVaultCommand.Execute(null);

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password;
        await unlock.UnlockCommand.ExecuteAsync(null);

        environment.Shell.Vault.IsUnlocked.Should().BeTrue();
        unlock.MasterPassword.Should().BeEmpty("a successful unlock must clear the field");
    }

    [AvaloniaFact]
    public async Task Search_FiltersOnlyNonSecretMetadata()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;
        await setup.CreateCommand.ExecuteAsync(null);
        var vault = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;

        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "Bank";
        vault.Draft.Username = "alice";
        await vault.SaveCommand.ExecuteAsync(null);

        await vault.NewItemCommand.ExecuteAsync("SecureNote");
        vault.Draft!.Title = "Recovery codes";
        vault.Draft.NoteBody = "secret body";
        await vault.SaveCommand.ExecuteAsync(null);

        vault.SearchText = "bank";
        vault.Items.Should().ContainSingle().Which.Title.Should().Be("Bank");

        vault.SearchText = "secret body";
        vault.Items.Should().BeEmpty("search never looks inside decrypted bodies");

        vault.SearchText = string.Empty;
        vault.Items.Should().HaveCount(2);
    }

    [AvaloniaFact]
    public async Task ChangeMasterPassword_KeepsItemsAndInvalidatesTheOldPassword()
    {
        using var environment = new TestEnvironment();
        await environment.Shell.InitializeAsync();

        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;
        await setup.CreateCommand.ExecuteAsync(null);
        var vault = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;

        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "Mail";
        vault.Draft.Password = "s3cr3t-Pa55phrase!";
        await vault.SaveCommand.ExecuteAsync(null);

        var settings = new SettingsViewModel(environment.Shell, vault)
        {
            CurrentPassword = Password,
            NewPassword = NewPassword,
            ConfirmPassword = NewPassword,
            KeepSecretKey = false,
        };

        await settings.ChangeMasterPasswordCommand.ExecuteAsync(null);
        settings.SuccessMessage.Should().NotBeNullOrEmpty();
        settings.ErrorMessage.Should().BeEmpty();

        environment.Shell.Lock();
        var unlock = (UnlockViewModel)environment.Shell.Current!;
        unlock.MasterPassword = Password;
        await unlock.UnlockCommand.ExecuteAsync(null);
        unlock.ErrorMessage.Should().Contain("incorrect");

        unlock.MasterPassword = NewPassword;
        await unlock.UnlockCommand.ExecuteAsync(null);
        var reopened = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;
        reopened.Items.Should().ContainSingle().Which.Title.Should().Be("Mail");
    }

    [AvaloniaFact]
    public async Task Import_BitwardenJson_AddsLoginsAndNotes()
    {
        using var environment = new TestEnvironment();
        var vault = await CreateVaultAsync(environment);

        environment.Dialogs.NextOpen = ("bitwarden.json", "json", """
            {
              "encrypted": false,
              "folders": [{ "id": "f1", "name": "Work" }],
              "items": [
                {
                  "type": 1,
                  "name": "GitHub",
                  "folderId": "f1",
                  "notes": "2FA enabled",
                  "login": {
                    "username": "octocat",
                    "password": "s3cr3t-Pa55phrase!",
                    "totp": "JBSWY3DPEHPK3PXP",
                    "uris": [{ "uri": "https://github.com" }]
                  }
                },
                { "type": 2, "name": "Recovery codes", "notes": "one two three" },
                { "type": 9, "name": "Unsupported" }
              ]
            }
            """);

        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.ImportCommand.ExecuteAsync(null);

        settings.HasError.Should().BeFalse();
        settings.WarningMessage.Should().Contain("unsupported Bitwarden item type 9");
        vault.Items.Should().HaveCount(2);
        vault.SearchText = "github";
        vault.SelectedRow = vault.Items[0];
        vault.Draft!.Username.Should().Be("octocat");
        vault.Draft.Password.Should().Be("s3cr3t-Pa55phrase!");
        vault.Draft.Folder.Should().Be("Work");
        settings.SuccessMessage.Should().Contain("2 item(s)");
        settings.SuccessMessage.Should().Contain("plaintext import file");
    }

    [AvaloniaFact]
    public async Task Import_Csv_ParsesQuotedFieldsAndEmbeddedNewlines()
    {
        using var environment = new TestEnvironment();
        var vault = await CreateVaultAsync(environment);

        environment.Dialogs.NextOpen = ("passwords.csv", "csv", "name,url,username,password,notes\n" +
            "\"Bank, Inc.\",https://bank.example,alice,\"p,a\"\"ss\",\"line one\nline two\"\n");

        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.ImportCommand.ExecuteAsync(null);

        vault.Items.Should().ContainSingle().Which.Title.Should().Be("Bank, Inc.");
        vault.SelectedRow = vault.Items[0];
        vault.Draft!.Username.Should().Be("alice");
        vault.Draft.Password.Should().Be("p,a\"ss");
        vault.Draft.Notes.Should().Contain("line two");
    }

    [AvaloniaFact]
    public async Task Import_CsvTwice_KeepsBothCopiesAndSaysHowManyArrived()
    {
        using var environment = new TestEnvironment();
        var vault = await CreateVaultAsync(environment);

        var csv = "name,url,username,password\n" +
            "Mail,https://mail.example,alice,Tr0ub4dour&3-Correct-Horse-Battery-Staple\n";
        var settings = new SettingsViewModel(environment.Shell, vault);

        environment.Dialogs.NextOpen = ("passwords.csv", "csv", csv);
        await settings.ImportCommand.ExecuteAsync(null);
        environment.Dialogs.NextOpen = ("passwords.csv", "csv", csv);
        await settings.ImportCommand.ExecuteAsync(null);

        // docs/00 §3.1: no de-duplication and no overwrite; the user sees the count of every import.
        settings.HasError.Should().BeFalse();
        settings.SuccessMessage.Should().Contain("1 item(s)");
        vault.Items.Should().HaveCount(2);
    }

    [AvaloniaFact]
    public async Task ExportEncryptedCopy_WritesTheContainerBytesNotPlaintext()
    {
        using var environment = new TestEnvironment();
        var vault = await CreateVaultAsync(environment);

        await vault.NewItemCommand.ExecuteAsync("Login");
        vault.Draft!.Title = "Mail";
        vault.Draft.Password = "s3cr3t-Pa55phrase!";
        await vault.SaveCommand.ExecuteAsync(null);

        var settings = new SettingsViewModel(environment.Shell, vault);
        await settings.ExportEncryptedCopyCommand.ExecuteAsync(null);

        var bytes = environment.Dialogs.SavedBytes;
        bytes.Should().NotBeNull();
        bytes!.Length.Should().BeGreaterThan(0);
        System.Text.Encoding.UTF8.GetString(bytes).Should()
            .NotContain("Mail").And.NotContain("s3cr3t-Pa55phrase");
        environment.Shell.StatusMessage.Should().Contain("Encrypted copy saved");
    }

    private static async Task<VaultViewModel> CreateVaultAsync(TestEnvironment environment)
    {
        await environment.Shell.InitializeAsync();
        var setup = (SetupViewModel)environment.Shell.Current!;
        setup.MasterPassword = Password;
        setup.ConfirmPassword = Password;
        setup.UseSecretKey = false;
        await setup.CreateCommand.ExecuteAsync(null);
        return environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;
    }

    [AvaloniaFact]
    public void MainWindow_HasBrandingAndAShellViewModel()
    {
        var window = new MainWindow();

        window.Title.Should().Be("Arcon");
        window.Icon.Should().NotBeNull("the icon is loaded from the embedded AvaloniaResource");
        window.Width.Should().BeGreaterThan(0);
    }

    [AvaloniaFact]
    public void AllScreensLoadFromXaml()
    {
        using var environment = new TestEnvironment();
        var views = new Avalonia.Controls.Control[]
        {
            new SetupView(),
            new UnlockView(),
            new VaultView(),
            new SettingsView(),
            new GeneratorView(),
            new StartupErrorView(),
        };

        views.Should().AllSatisfy(view => view.Should().NotBeNull());
    }

    private sealed class FakeClipboard : IClipboardService
    {
        public string? Content { get; private set; }

        public Task CopyAsync(string text, CancellationToken cancellationToken = default)
        {
            Content = text;
            return Task.CompletedTask;
        }

        public Task CopySensitiveAsync(string text, TimeSpan clearAfter, CancellationToken cancellationToken = default)
        {
            Content = text;
            return Task.CompletedTask;
        }

        public Task ClearAsync(CancellationToken cancellationToken = default)
        {
            Content = null;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeDialogs : IFileDialogService
    {
        public (string FileName, string Extension, string Content)? NextOpen { get; set; }

        public byte[]? SavedBytes { get; private set; }

        public Task<bool> SaveTextFileAsync(
            string title,
            string suggestedFileName,
            string extension,
            string content,
            CancellationToken cancellationToken = default) => Task.FromResult(false);

        public Task<bool> SaveBytesFileAsync(
            string title,
            string suggestedFileName,
            string extension,
            ReadOnlyMemory<byte> content,
            CancellationToken cancellationToken = default)
        {
            SavedBytes = content.ToArray();
            return Task.FromResult(true);
        }

        public Task<(string FileName, string Extension, string Content)?> OpenTextFileAsync(
            string title,
            string[] extensions,
            CancellationToken cancellationToken = default) => Task.FromResult(NextOpen);
    }
}
