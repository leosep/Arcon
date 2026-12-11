using Arcon.Core.Import;
using Arcon.Core.Models;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

/// <summary>
/// Importers handle attacker-controlled files (docs/02 T16): they must be strict, size-limited and fail closed,
/// while still carrying the user's data across without silently dropping it.
/// </summary>
public sealed class ImporterTests
{
    [Fact]
    public void Bitwarden_MapsLoginsNotesCardsIdentitiesAndFolders()
    {
        var result = BitwardenJsonImporter.Parse("""
            {
              "encrypted": false,
              "folders": [{ "id": "f1", "name": "Work" }],
              "items": [
                {
                  "type": 1,
                  "name": "GitHub",
                  "folderId": "f1",
                  "favorite": true,
                  "notes": "recovery codes offline",
                  "login": {
                    "username": "octocat",
                    "password": "s3cr3t",
                    "totp": "JBSWY3DPEHPK3PXP",
                    "uris": [{ "uri": "https://github.com" }, { "uri": "https://gist.github.com" }]
                  },
                  "fields": [
                    { "name": "API token", "value": "abc", "type": 0 },
                    { "name": "PIN", "value": "1234", "type": 1 }
                  ]
                },
                { "type": 2, "name": "Recovery", "notes": "codes" },
                { "type": 3, "name": "Visa", "card": { "cardholderName": "A B", "number": "4111", "expMonth": "1", "expYear": "2030", "code": "123", "brand": "Visa" } },
                { "type": 4, "name": "Passport", "identity": { "firstName": "Ana", "lastName": "Lopez", "email": "a@b.c" } }
              ]
            }
            """);

        result.Items.Should().HaveCount(4);
        result.Skipped.Should().Be(0);

        var login = result.Items[0];
        login.Type.Should().Be(ItemType.Login);
        login.Title.Should().Be("GitHub");
        login.Folder.Should().Be("Work");
        login.Favorite.Should().BeTrue();
        login.Login!.Username.Should().Be("octocat");
        login.Login.Password.Should().Be("s3cr3t");
        login.Login.TotpSecret.Should().Be("JBSWY3DPEHPK3PXP");
        login.Login.Urls.Should().Equal("https://github.com", "https://gist.github.com");
        login.CustomFields.Should().HaveCount(2);
        login.CustomFields[0].Value.Should().Be("abc");
        login.CustomFields[1].Hidden.Should().BeTrue();
        login.CustomFields[1].Value.Should().NotContain("1234", "hidden fields are masked until imported values are re-entered");

        result.Items[1].Type.Should().Be(ItemType.SecureNote);
        result.Items[1].SecureNote!.Body.Should().BeEmpty();
        result.Items[1].Notes.Should().Be("codes");

        result.Items[2].Card!.Number.Should().Be("4111");
        result.Items[2].Card!.Cvv.Should().Be("123");

        result.Items[3].Identity!.LastName.Should().Be("Lopez");
    }

    [Fact]
    public void Bitwarden_RejectsEncryptedExports()
    {
        var act = () => BitwardenJsonImporter.Parse("""{ "encrypted": true, "items": [] }""");

        act.Should().Throw<FormatException>().WithMessage("*encrypted*");
    }

    [Fact]
    public void Bitwarden_RejectsBrokenJsonAndMissingItemList()
    {
        var broken = () => BitwardenJsonImporter.Parse("{ not json ");
        broken.Should().Throw<FormatException>();

        var noItems = () => BitwardenJsonImporter.Parse("""{ "items": 5 }""");
        noItems.Should().Throw<FormatException>().WithMessage("*no item list*");
    }

    [Fact]
    public void Bitwarden_SkipsUnsupportedTypesButReportsThem()
    {
        var result = BitwardenJsonImporter.Parse("""
            { "items": [ { "type": 3, "name": "No card data" }, { "type": 42, "name": "Unknown" } ] }
            """);

        result.Items.Should().ContainSingle();
        result.Skipped.Should().Be(1);
        result.Warnings.Should().ContainSingle().Which.Should().Contain("Unknown");
    }

    [Fact]
    public void Bitwarden_TruncatesOversizedFields()
    {
        var huge = new string('a', ImportLimits.MaxFieldLength + 10);
        var result = BitwardenJsonImporter.Parse($$"""
            { "items": [ { "type": 1, "name": "Big", "notes": "{{huge}}", "login": { "username": "u" } } ] }
            """);

        result.Items[0].Notes!.Length.Should().Be(ImportLimits.MaxFieldLength);
    }

    [Fact]
    public void Csv_UsesHeaderAliasesAndIgnoresUnknownColumns()
    {
        var result = CsvImporter.Parse(
            "title,login_username,login_password,login_uri,extra,folder,favorite,unexpected\n" +
            "Mail,alice,pw,https://mail.example,hello,Personal,1,x\n");

        var item = result.Items.Should().ContainSingle().Subject;
        item.Type.Should().Be(ItemType.Login);
        item.Title.Should().Be("Mail");
        item.Login!.Username.Should().Be("alice");
        item.Login.Password.Should().Be("pw");
        item.Login.Urls.Should().Equal("https://mail.example");
        item.Notes.Should().Be("hello");
        item.Folder.Should().Be("Personal");
        item.Favorite.Should().BeTrue();
    }

    [Fact]
    public void Csv_HandlesQuotedFieldsEmbeddedNewlinesAndDoubledQuotes()
    {
        var result = CsvImporter.Parse(
            "name,url,username,password,notes\r\n" +
            "\"Bank, Inc.\",https://bank.example,alice,\"p,a\"\"ss\",\"line one\r\nline two\"\r\n" +
            ",,,,\r\n" +
            ",,,,\"notes but no name\"\r\n");

        var item = result.Items.Should().ContainSingle().Subject;
        item.Title.Should().Be("Bank, Inc.");
        item.Login!.Password.Should().Be("p,a\"ss");
        item.Notes.Should().Be("line one\r\nline two");
        result.Skipped.Should().Be(1, "a row with no title, username or URL carries nothing");
        result.Warnings.Should().ContainSingle().Which.Should().Contain("no title");
    }

    [Fact]
    public void Csv_DetectsNotesAndCards()
    {
        var result = CsvImporter.Parse(
            "name,type,notes,password\n" +
            "Wifi codes,note,\"guest / hunter2\",\n" +
            "Visa,card,,4111111111111111\n");

        result.Items[0].Type.Should().Be(ItemType.SecureNote);
        result.Items[0].SecureNote!.Body.Should().Be("guest / hunter2");
        result.Items[0].Notes.Should().BeNull();

        result.Items[1].Type.Should().Be(ItemType.Card);
        result.Items[1].Card!.Number.Should().Be("4111111111111111");
    }

    [Fact]
    public void Csv_RejectsUnterminatedQuotesAndUnknownHeaders()
    {
        var unterminated = () => CsvImporter.Parse("name,password\n\"broken,pw\n");
        unterminated.Should().Throw<FormatException>().WithMessage("*unterminated*");

        var unknown = () => CsvImporter.Parse("foo,bar\n1,2\n");
        unknown.Should().Throw<FormatException>().WithMessage("*header*");
    }

    [Fact]
    public void Csv_RejectsEmptyInput()
    {
        var act = () => CsvImporter.Parse(string.Empty);
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Importers_RejectFilesAboveTheSizeLimit()
    {
        var tooBig = new string('a', ImportLimits.MaxFileBytes + 1);
        var csv = () => CsvImporter.Parse(tooBig);
        var json = () => BitwardenJsonImporter.Parse(tooBig);
        // FormatException, not ArgumentOutOfRangeException: the import command in the UI only catches the former.
        csv.Should().Throw<FormatException>().WithMessage("*32 MiB*");
        json.Should().Throw<FormatException>().WithMessage("*32 MiB*");
    }
}
