using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Arcon.App.Localization;
using Arcon.App.ViewModels;
using Arcon.Core.Generator;
using Arcon.Core.Models;
using Arcon.Core.Security;
using Arcon.Core.Vault;
using FluentAssertions;
using Xunit;

namespace Arcon.App.Tests;

/// <summary>
/// Roadmap 2.7: the security dashboard reports what it can compute offline, never invents the breached number, never
/// shows a secret and stays usable from the settings screen.
/// </summary>
public sealed class SecurityDashboardTests
{
    private const string Password = "correct horse battery staple 42";
    private const string Strong = "Zx9!Mango-Quartz-77-Bridge-Falls";
    private const string Weak = "123456";

    [Fact]
    public async Task Dashboard_ListsWeakReusedAndOldItemsWithTheirType()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        var created = environment.Clock.UtcNow.AddDays(-400);

        AddLogin(environment, "Bank", Weak, created);
        AddLogin(environment, "Mail", Strong, created);
        AddLogin(environment, "Chat", Strong, created);
        AddLogin(environment, "Fresh", "Quartz-Lantern-88!River", environment.Clock.UtcNow.AddDays(-2));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);

        settings.HasWeakFindings.Should().BeTrue();
        settings.WeakFindings.Select(r => r.Title).Should().BeEquivalentTo(["Bank"]);
        settings.WeakFindings[0].TypeName.Should().Be("Login");

        settings.HasReusedFindings.Should().BeTrue();
        settings.ReusedFindings.Select(r => r.Title).Should().BeEquivalentTo(["Chat", "Mail"]);
        settings.ReusedFindings[0].HasDetail.Should().BeTrue("a reused row explains how many items share the password");
        settings.ReusedFindings[0].Detail.Should().Contain("1");

        settings.OldFindings.Select(r => r.Title).Should().BeEquivalentTo(["Bank", "Chat", "Mail"]);
        settings.OldCountText.Should().Contain("3");
        settings.AuditOldWindowText.Should().Contain(
            PasswordAudit.OldPasswordDays.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Dashboard_NeverExposesAPassword()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        AddLogin(environment, "Bank", Weak, environment.Clock.UtcNow.AddDays(-400));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);

        var visible = settings.WeakFindings
            .SelectMany(r => new[] { r.Title, r.TypeName, r.Detail })
            .Concat(settings.OldFindings.SelectMany(r => new[] { r.Title, r.TypeName, r.Detail }))
            .ToList();

        visible.Should().NotBeEmpty();
        visible.Should().NotContain(value => value.Contains(Weak, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Dashboard_StatesThatBreachedPasswordsWereNotChecked()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);

        settings.AuditBreachedText.Should().NotBeEmpty();
        settings.AuditBreachedText.Should().NotBe("0", "an unknown number is not zero");
        settings.AuditBreachedText.Should().Contain("Not checked", Exactly.Once(), "the text has to say the check is missing");
    }

    [Fact]
    public async Task Dashboard_AnEmptyVaultSaysThereIsNothingToAudit()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);

        settings.HasFindings.Should().BeFalse();
        settings.HasNoPasswords.Should().BeTrue();
        settings.ShowAuditClean.Should().BeFalse("'no passwords' is not the same positive result as 'all good'");
    }

    [Fact]
    public async Task Dashboard_AHealthyVaultShowsThePositiveState()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        AddLogin(environment, "Fresh", Strong, environment.Clock.UtcNow.AddDays(-1));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);

        settings.HasFindings.Should().BeFalse();
        settings.ShowAuditClean.Should().BeTrue();
        settings.AuditSummaryText.Should().Be(Localizer.Instance[LocalizationKeys.Settings_AuditClean]);
        settings.AuditCoverageText.Should().Contain("1");
    }

    [Fact]
    public async Task Dashboard_RefreshesAfterAnEdit()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        var item = AddLogin(environment, "Bank", Weak, environment.Clock.UtcNow.AddDays(-1));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);
        settings.HasWeakFindings.Should().BeTrue();

        environment.Shell.Vault.UpdateItem(item.Id, payload => payload.Login!.Password = Strong);
        await environment.Shell.SaveAsync();
        settings.RefreshSecurityAuditCommand.Execute(null);

        settings.HasWeakFindings.Should().BeFalse("the dashboard must never show a fixed password as broken");
    }

    [Fact]
    public async Task Dashboard_GoToItemOpensTheVaultOnThatItem()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        var item = AddLogin(environment, "Bank", Weak, environment.Clock.UtcNow.AddDays(-1));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);
        settings.WeakFindings.Should().ContainSingle();

        settings.OpenFindingCommand.Execute(settings.WeakFindings[0]);

        var opened = environment.Shell.Current.Should().BeOfType<VaultViewModel>().Subject;
        opened.SelectedRow.Should().NotBeNull();
        opened.SelectedRow!.Id.Should().Be(item.Id, "the finding must open its own item");
    }

    [Fact]
    public async Task Dashboard_IsTranslated()
    {
        using var environment = new TestEnvironment(clock: new FakeClock());
        var vault = await CreateVaultAsync(environment);
        AddLogin(environment, "Bank", Weak, environment.Clock.UtcNow.AddDays(-400));
        await environment.Shell.SaveAsync();

        using var settings = new SettingsViewModel(environment.Shell, vault, environment.Clock);
        var englishSummary = settings.AuditSummaryText;

        Localizer.Instance.SetCulture(Localizer.Spanish);

        try
        {
            settings.AuditSummaryText.Should().NotBe(englishSummary);
            settings.AuditBreachedText.Should().Be(Localizer.Instance[LocalizationKeys.Settings_AuditBreachedNotChecked]);
            settings.WeakFindings[0].TypeName.Should().Be("Inicio de sesión");
        }
        finally
        {
            Localizer.Instance.SetCulture(Localizer.English);
        }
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

    private static ItemPayload AddLogin(
        TestEnvironment environment,
        string title,
        string password,
        DateTimeOffset created)
    {
        var stamp = new HlcStamp(created.ToUnixTimeMilliseconds(), 0, "0123456789abcdef");
        return environment.Shell.Vault.AddItem(new ItemPayload
        {
            Id = VaultIds.NewItemId(environment.Crypto),
            Type = ItemType.Login,
            Title = title,
            Login = new LoginFields { Username = title.ToLowerInvariant() + "@example.com", Password = password },
            Created = stamp,
            Modified = stamp,
        });
    }
}
