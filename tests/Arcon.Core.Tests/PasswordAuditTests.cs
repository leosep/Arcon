using Arcon.Core.Generator;
using Arcon.Core.Models;
using Arcon.Core.Security;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

public sealed class PasswordAuditTests
{
    private const string Strong = "Tr0ub4dour&3-Correct-Horse-Battery-Staple";
    private const string Weak = "123456";

    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

    private static ItemPayload Login(string title, string password, HlcStamp? created = null, string? id = null)
    {
        var payload = TestVault.Login(title, password, id: id);
        if (created is not null)
        {
            payload.Created = created.Value;
            payload.Modified = created.Value;
        }

        return payload;
    }

    private static VaultDocument Document(params ItemPayload[] payloads) => TestVault.Document(payloads);

    [Fact]
    public void StrongFixtureReallyIsAcceptable()
    {
        PasswordStrength.Evaluate(Strong).IsAcceptable.Should().BeTrue("the whole suite depends on this being the 'good' password");
        PasswordStrength.Evaluate(Weak).IsAcceptable.Should().BeFalse();
    }

    [Fact]
    public void Evaluate_ReportsWeakReusedAndOld()
    {
        var document = Document(
            Login("weak one", Weak, created: DaysAgo(10)),
            Login("shared a", Strong, created: DaysAgo(10)),
            Login("shared b", Strong, created: DaysAgo(10)),
            Login("ancient", "Zx9!Mango-Quartz-77-Bridge", created: DaysAgo(400)));

        var report = PasswordAudit.Evaluate(document, Now);

        report.Weak.Select(f => f.Title).Should().BeEquivalentTo(["weak one"]);
        report.Reused.Should().HaveCount(2);
        report.ReusedPasswordGroups.Should().Be(1);
        report.Old.Select(f => f.Title).Should().Contain("ancient");
        report.IsClean.Should().BeFalse();
        report.AuditedItems.Should().Be(4);
    }

    [Fact]
    public void Evaluate_CountsEveryMemberOfAReusedGroup()
    {
        var document = Document(
            Login("a", Strong, created: DaysAgo(1)),
            Login("b", Strong, created: DaysAgo(1)),
            Login("c", Strong, created: DaysAgo(1)));

        var report = PasswordAudit.Evaluate(document, Now);

        report.ReusedPasswordGroups.Should().Be(1);
        report.Reused.Should().HaveCount(3);
        report.Reused.Should().OnlyContain(f => f.SharedWith == 3);
    }

    [Fact]
    public void Evaluate_APasswordChangedRecentlyIsNotOldEvenIfTheItemIsAncient()
    {
        var item = Login("rotated", Strong, created: DaysAgo(900));
        item.History.Add(new PasswordHistoryEntry
        {
            Password = "previous-one",
            ChangedAt = new HlcStamp(DaysAgo(10).WallMs, 0, TestVault.Stamp.DeviceId),
        });

        var report = PasswordAudit.Evaluate(Document(item), Now);

        report.Old.Should().BeEmpty();
    }

    [Fact]
    public void Evaluate_UsesTheNewestHistoryEntryAsThePasswordBirthday()
    {
        var item = Login("rotated twice", Strong, created: DaysAgo(900));
        item.History.Add(new PasswordHistoryEntry
        {
            Password = "older",
            ChangedAt = new HlcStamp(DaysAgo(800).WallMs, 0, TestVault.Stamp.DeviceId),
        });
        item.History.Add(new PasswordHistoryEntry
        {
            Password = "newer",
            ChangedAt = new HlcStamp(DaysAgo(5).WallMs, 0, TestVault.Stamp.DeviceId),
        });

        PasswordAudit.Evaluate(Document(item), Now).Old.Should().BeEmpty();
    }

    [Fact]
    public void Evaluate_ExcludesDeletedItems()
    {
        var deleted = Login("gone", Weak, created: DaysAgo(900));
        deleted.Deleted = new HlcStamp(DaysAgo(1).WallMs, 0, TestVault.Stamp.DeviceId);

        var report = PasswordAudit.Evaluate(Document(deleted), Now);

        report.IsClean.Should().BeTrue();
        report.AuditedItems.Should().Be(0);
    }

    [Fact]
    public void Evaluate_DoesNotCallACardNumberAnOldPassword()
    {
        var card = new ItemPayload
        {
            Id = "0000000000000000000000000000c4rd",
            Type = ItemType.Card,
            Title = "Visa",
            Card = new CardFields { Number = "4111111111111111", Cvv = "123" },
            Created = DaysAgo(900),
            Modified = DaysAgo(900),
        };

        var report = PasswordAudit.Evaluate(Document(card), Now);

        report.Old.Should().BeEmpty("a card number is not a password the user can rotate");
        report.Weak.Should().Contain(f => f.Title == "Visa", "weakness still applies to the stored secret");
    }

    [Theory]
    [InlineData(ItemType.Login)]
    [InlineData(ItemType.ApiKey)]
    [InlineData(ItemType.Wifi)]
    public void Evaluate_ChecksTheAgeOfEveryRotatableSecret(ItemType type)
    {
        var payload = new ItemPayload
        {
            Id = "0000000000000000000000000000r0ta",
            Type = type,
            Title = "rotatable",
            Login = type == ItemType.Login ? new LoginFields { Password = Strong } : null,
            ApiKey = type == ItemType.ApiKey ? new ApiKeyFields { Secret = Strong } : null,
            Wifi = type == ItemType.Wifi ? new WifiFields { Password = Strong } : null,
            Created = DaysAgo(500),
            Modified = DaysAgo(500),
        };

        PasswordAudit.Evaluate(Document(payload), Now).Old.Should().ContainSingle();
    }

    [Fact]
    public void Evaluate_UnknownTimestampsAreNeverReportedAsOld()
    {
        var item = Login("imported", Strong, created: HlcStamp.Zero);

        var report = PasswordAudit.Evaluate(Document(item), Now);

        report.Old.Should().BeEmpty("a zero stamp means the age is unknown, not that the password is ancient");
    }

    [Fact]
    public void Evaluate_AnEmptyVaultIsClean()
    {
        var report = PasswordAudit.Evaluate(new VaultDocument(), Now);

        report.IsClean.Should().BeTrue();
        report.AuditedItems.Should().Be(0);
    }

    [Fact]
    public void Evaluate_IsDeterministicForAGivenClock()
    {
        var document = Document(Login("ancient", Strong, created: DaysAgo(400)));

        PasswordAudit.Evaluate(document, Now).Old.Should().HaveCount(1);
        PasswordAudit.Evaluate(document, Now.AddDays(-200)).Old.Should().BeEmpty("the clock is a parameter, not ambient state");
    }

    [Fact]
    public void Evaluate_AFutureStampIsNotOld()
    {
        var item = Login("skewed", Strong, created: DaysAgo(-5));

        PasswordAudit.Evaluate(Document(item), Now).Old.Should().BeEmpty("a clock-skewed stamp must not create a finding");
    }

    [Fact]
    public void Findings_NeverExposeTheTitleInToString()
    {
        var report = PasswordAudit.Evaluate(
            Document(Login("Bank of Secrets", Weak, created: DaysAgo(900))),
            Now);

        report.Weak.Should().NotBeEmpty();
        foreach (var finding in report.Weak.Concat(report.Old).Concat(report.Reused))
        {
            finding.ToString().Should().NotContain("Bank of Secrets");
            finding.ToString().Should().NotContain(Weak);
        }
    }

    private static HlcStamp DaysAgo(int days) =>
        new(Now.AddDays(-days).ToUnixTimeMilliseconds(), 0, TestVault.Stamp.DeviceId);
}
