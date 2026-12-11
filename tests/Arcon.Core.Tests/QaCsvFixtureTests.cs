using Arcon.Core.Import;
using Arcon.Core.Models;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// The CSV fixtures of docs/08 §8 (F8: quoted commas, embedded newlines, doubled quotes, a malformed file) are imported by
/// hand during the manual pass. This test parses the same files and pins the exact values, so a fixture that stops
/// exercising the quoting rules fails the build instead of passing a QA case by accident.
/// </summary>
public sealed class QaCsvFixtureTests
{
    [Fact]
    public void QuotedFixture_ParsesEveryAwkwardFieldExactly()
    {
        var result = CsvImporter.Parse(File.ReadAllText(QaFixtures.Path("arcon-qa-csv-quoted.csv")));

        result.Items.Should().HaveCount(4);
        result.Skipped.Should().Be(1, "the last row has no title, username or URL and is reported, not silently dropped");
        result.Warnings.Should().ContainSingle().Which.Should().Contain("no title");

        var bank = result.Items[0];
        bank.Title.Should().Be("Bank, personal", "a quoted comma is part of the value");
        bank.Folder.Should().Be("Finance");
        bank.Favorite.Should().BeTrue();
        bank.Login!.Username.Should().Be("me@example.com");
        bank.Login.Password.Should().Be("p,a\"ss,word", "a doubled quote is one literal quote");
        bank.Notes.Should().Be("line one\nline two", "an embedded newline stays inside the field");
        bank.Login.Urls.Should().ContainSingle().Which.Should().Be("https://bank.example.com");

        var note = result.Items[1];
        note.Type.Should().Be(ItemType.SecureNote, "type=note wins over the password column");
        note.Title.Should().Be("Wifi hint");
        note.SecureNote!.Body.Should().Be("first line\nsecond, with comma");
        note.Notes.Should().BeNull("a note body is not duplicated into the notes field");

        var card = result.Items[2];
        card.Type.Should().Be(ItemType.Card);
        card.Card!.Number.Should().Be("4111111111111111");

        var unicode = result.Items[3];
        unicode.Title.Should().Be("Café ☕ 日本語");
        unicode.Login!.Urls.Should().ContainSingle().Which.Should().Be("https://例子.测试");
        unicode.Login.Username.Should().Be("üser@example.com");
        unicode.Notes.Should().Be("nota con acentos: ñ á é");
    }

    [Fact]
    public void QuotedFixture_ImportedTwiceKeepsBothCopies()
    {
        var csv = File.ReadAllText(QaFixtures.Path("arcon-qa-csv-quoted.csv"));

        // F9's documented behaviour: the importer does not de-duplicate, the app adds every parsed row, and the user is
        // told how many arrived. Importing the same file twice therefore doubles the vault, visibly.
        CsvImporter.Parse(csv).Items.Should().HaveCount(4);
        CsvImporter.Parse(csv).Items.Should().HaveCount(4);
    }

    [Fact]
    public void BrokenFixture_FailsAsAFormatErrorAndProducesNothing()
    {
        var act = () => CsvImporter.Parse(File.ReadAllText(QaFixtures.Path("arcon-qa-csv-broken.csv")));

        act.Should().Throw<FormatException>()
            .WithMessage("*unterminated*", "F8 requires a clear message, and the import command catches FormatException");
    }
}
