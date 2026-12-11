using Arcon.Core.Import;
using Arcon.Core.Models;
using Arcon.Core.Security;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// The fixtures under <c>docs/qa/fixtures</c> are imported by hand during the manual pass (docs/08 §8, cases F7 and
/// F13–F18). This test parses the exact files a tester imports and asserts the numbers the fixture README promises, so a
/// fixture that drifts from its documentation fails the build instead of quietly wasting a human QA pass. It also pins
/// the "shift the clock forward" trick used to exercise the <c>Old</c> finding, which no import can produce.
/// </summary>
public sealed class QaFixtureTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Every imported item is stamped "now" by UnlockedVault.AddItem; the fixtures are judged the same way.</summary>
    private static readonly HlcStamp Stamp = new(Now.ToUnixTimeMilliseconds(), 0, "qa-fixture");

    private static string FixturePath(string name)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Arcon.sln")))
        {
            directory = directory.Parent;
        }

        directory.Should().NotBeNull($"Arcon.sln must be reachable from {AppContext.BaseDirectory}");
        return Path.Combine(directory!.FullName, "docs", "qa", "fixtures", name);
    }

    private static VaultDocument Import(string name, out ImportResult result)
    {
        result = BitwardenJsonImporter.Parse(File.ReadAllText(FixturePath(name)));
        result.Skipped.Should().Be(0, "a fixture must import completely; a skipped item is a fixture bug");

        var document = TestVault.EmptyDocument();
        foreach (var payload in result.Items)
        {
            payload.Created = Stamp;
            payload.Modified = Stamp;
            document.Items.Add(new VaultItem(payload));
        }

        return document;
    }

    [Fact]
    public void MixedFixture_ProducesExactlyTheDocumentedFindings()
    {
        var document = Import("arcon-qa-audit-mixed.json", out var result);

        result.Items.Should().HaveCount(8);

        var report = PasswordAudit.Evaluate(document, Now);

        report.Weak.Select(f => f.Title).Should().BeEquivalentTo(["QA Weak", "QA Visa card"]);
        report.Reused.Should().HaveCount(3);
        report.Reused.Should().OnlyContain(f => f.SharedWith == 3);
        report.ReusedPasswordGroups.Should().Be(1);
        report.Old.Should().BeEmpty("nothing in the fixture is older than a year while the clock is real");
        report.AuditedItems.Should().Be(6, "five logins and the card have a stored secret; the note and identity do not");
        report.IsClean.Should().BeFalse();
    }

    [Fact]
    public void MixedFixture_ShiftedClock_MakesEveryRotatablePasswordOld()
    {
        var document = Import("arcon-qa-audit-mixed.json", out _);

        var report = PasswordAudit.Evaluate(document, Now.AddYears(2));

        report.Old.Select(f => f.Title).Should().BeEquivalentTo(
            ["QA Weak", "QA Shared A", "QA Shared B", "QA Shared C", "QA Distinct"],
            "F13 asks for a >1-year-old password and only a clock shift can produce one through the import path; the card is never old");
    }

    [Fact]
    public void MixedFixture_PreservesEverythingTheImportCanCarry()
    {
        var document = Import("arcon-qa-audit-mixed.json", out _);

        var sharedA = document.Active.Single(i => i.Payload.Title == "QA Shared A").Payload;
        sharedA.Folder.Should().Be("QA");
        sharedA.Favorite.Should().BeTrue("F7 checks that folders, favorites, TOTP and custom fields survive the import");
        sharedA.Login!.TotpSecret.Should().Be("JBSWY3DPEHPK3PXP");
        sharedA.Login.Urls.Should().ContainSingle().Which.Should().Be("https://a.example.com");
        sharedA.CustomFields.Should().ContainSingle();
        sharedA.CustomFields[0].Hidden.Should().BeTrue("a hidden Bitwarden field must not be imported in the clear");
        sharedA.CustomFields[0].Value.Should().Be("••••••••");

        var note = document.Active.Single(i => i.Payload.Title == "QA Note").Payload;
        note.Notes.Should().Contain("123456", "the note is the control: its body must never reach the audit");
        note.PrimarySecret().Should().BeEmpty();
    }

    [Fact]
    public void CleanFixture_IsClean()
    {
        var document = Import("arcon-qa-audit-clean.json", out var result);

        result.Items.Should().HaveCount(4);

        var report = PasswordAudit.Evaluate(document, Now);

        report.IsClean.Should().BeTrue("F15 needs a vault with a positive 'nothing to fix' state");
        report.AuditedItems.Should().Be(3);
    }

    [Fact]
    public void NotesOnlyFixture_HasNothingToAudit_NotACleanVault()
    {
        var document = Import("arcon-qa-notes-only.json", out var result);

        result.Items.Should().HaveCount(3);

        var report = PasswordAudit.Evaluate(document, Now);

        report.AuditedItems.Should().Be(0, "F16: with no passwords the dashboard must say there is nothing to audit");
        report.IsClean.Should().BeTrue();
        PasswordAudit.Evaluate(document, Now.AddYears(2)).Old.Should().BeEmpty();
    }
}
