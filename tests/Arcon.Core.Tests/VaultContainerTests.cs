using System.Buffers.Binary;
using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Models;
using Arcon.Core.Vault;
using FluentAssertions;
using Xunit;

namespace Arcon.Core.Tests;

public sealed class VaultContainerTests
{
    private static ItemPayload AllTypes(out string loginId)
    {
        loginId = VaultIds.NewItemId(TestVault.Crypto);
        return new ItemPayload
        {
            Id = loginId,
            Type = ItemType.Login,
            Title = "GitHub",
            Folder = "Work",
            Tags = new List<string> { "dev", "2fa" },
            Favorite = true,
            Notes = "recovery codes in the safe",
            Login = new LoginFields
            {
                Username = "octocat",
                Password = "s3cr3t-Pa55phrase!",
                Urls = new List<string> { "https://github.com" },
                TotpSecret = "JBSWY3DPEHPK3PXP",
            },
            CustomFields = new List<CustomField> { new() { Label = "PIN", Value = "1234", Hidden = true } },
            Created = TestVault.Stamp,
            Modified = TestVault.Stamp,
        };
    }

    private static (VaultHeader Header, VaultKeySet Keys, VaultDocument Document, byte[] Bytes) CreateVault(params ItemPayload[] items)
    {
        var created = VaultFactory.Create(TestVault.Crypto, TestVault.Password, TestVault.Kdf, useSecretKey: false);
        var document = TestVault.Document(items);
        var bytes = TestVault.Seal(created.Header, created.Keys, document);
        return (created.Header, created.Keys, document, bytes);
    }

    [Fact]
    public void RoundTrip_PreservesEveryItemType()
    {
        var login = AllTypes(out _);
        var note = new ItemPayload
        {
            Id = VaultIds.NewItemId(TestVault.Crypto),
            Type = ItemType.SecureNote,
            Title = "WiFi at home",
            SecureNote = new SecureNoteFields { Body = "multi\nline\nnote" },
            Created = TestVault.Stamp,
            Modified = TestVault.Stamp,
        };

        var created = CreateVault(login, note);
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var opened = VaultContainer.Open(TestVault.Crypto, created.Bytes, keys, created.Header);

        opened.Items.Should().HaveCount(2);
        var reopenedLogin = opened.Find(login.Id)!.Payload;
        reopenedLogin.Title.Should().Be("GitHub");
        reopenedLogin.Login!.Password.Should().Be("s3cr3t-Pa55phrase!");
        reopenedLogin.Login.TotpSecret.Should().Be("JBSWY3DPEHPK3PXP");
        reopenedLogin.CustomFields.Single().Hidden.Should().BeTrue();
        reopenedLogin.Favorite.Should().BeTrue();
        reopenedLogin.Tags.Should().Equal("dev", "2fa");

        var reopenedNote = opened.Find(note.Id)!.Payload;
        reopenedNote.SecureNote!.Body.Should().Be("multi\nline\nnote");

        opened.Index.Items.Should().HaveCount(2);
        opened.Index.Items.Single(i => i.Id == login.Id).Username.Should().Be("octocat");
        opened.Manifest.Revision.Should().Be(1);
        opened.SealedManifestHash.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void EmptyVault_RoundTrips()
    {
        var created = CreateVault();
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);
        var opened = VaultContainer.Open(TestVault.Crypto, created.Bytes, keys, created.Header);
        opened.Items.Should().BeEmpty();
        opened.Index.Items.Should().BeEmpty();
    }

    [Fact]
    public void Write_IncrementsManifestAndItemRevisions()
    {
        var item = TestVault.Login("Mail", "hunter2-hunter2");
        var created = CreateVault(item);

        var second = TestVault.Seal(created.Header, created.Keys, created.Document);
        var third = TestVault.Seal(created.Header, created.Keys, created.Document);

        created.Document.Manifest.Revision.Should().Be(3);
        created.Document.Items.Single().Revision.Should().Be(3);
        created.Document.Manifest.PreviousManifestHash.Should().NotBeNull();
        second.Should().NotEqual(third, "every write uses fresh nonces and a new revision");
    }

    [Fact]
    public void EveryTamperedByte_FailsToOpen()
    {
        var created = CreateVault(AllTypes(out _), TestVault.Login("Second", "another-passphrase"));
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        for (var i = 0; i < created.Bytes.Length; i++)
        {
            var tampered = (byte[])created.Bytes.Clone();
            tampered[i] ^= 0x01;
            var act = () => VaultContainer.Open(TestVault.Crypto, tampered, keys, created.Header);
            act.Should().Throw<ArconException>($"byte {i} must be authenticated");
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(161)]
    [InlineData(169)]
    [InlineData(1000)]
    public void TruncatedContainer_FailsToOpen(int length)
    {
        var created = CreateVault(AllTypes(out _));
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var truncated = created.Bytes.AsSpan(0, Math.Min(length, created.Bytes.Length)).ToArray();
        var act = () => VaultContainer.Open(TestVault.Crypto, truncated, keys, created.Header);
        act.Should().Throw<ArconException>();
    }

    [Fact]
    public void TrailingData_FailsToOpen()
    {
        var created = CreateVault(AllTypes(out _));
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var extended = created.Bytes.Concat(new byte[] { 1, 2, 3 }).ToArray();
        var act = () => VaultContainer.Open(TestVault.Crypto, extended, keys, created.Header);
        act.Should().Throw<VaultCorruptException>();
    }

    [Fact]
    public void SwappingItemRecords_FailsToOpen()
    {
        var created = CreateVault(AllTypes(out _), TestVault.Login("Second", "another-passphrase"));
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var records = SplitRecords(created.Bytes);
        records.Should().HaveCount(4, "manifest, index and two items");
        var first = records[2];
        var second = records[3];
        first.Length.Should().Be(second.Length);

        var swapped = (byte[])created.Bytes.Clone();
        Array.Copy(created.Bytes, first.PayloadOffset, swapped, second.PayloadOffset, first.Length);
        Array.Copy(created.Bytes, second.PayloadOffset, swapped, first.PayloadOffset, second.Length);

        var act = () => VaultContainer.Open(TestVault.Crypto, swapped, keys, created.Header);
        act.Should().Throw<VaultCorruptException>();
    }

    [Fact]
    public void DuplicatedRecord_FailsToOpen()
    {
        var created = CreateVault(TestVault.Login("Only", "one-passphrase-here"));
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var records = SplitRecords(created.Bytes);
        var record = records[2];
        var duplicated = created.Bytes.Concat(created.Bytes.AsSpan(record.Offset, record.Length + 4).ToArray()).ToArray();

        var act = () => VaultContainer.Open(TestVault.Crypto, duplicated, keys, created.Header);
        act.Should().Throw<VaultCorruptException>();
    }

    [Fact]
    public void RecordFromAnotherVault_FailsToOpen()
    {
        var first = CreateVault(TestVault.Login("Mine", "my-own-passphrase"));
        var second = CreateVault(TestVault.Login("Theirs", "their-own-passphrase"));

        using var firstKeys = VaultFactory.Unlock(TestVault.Crypto, first.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);
        var foreignRecords = SplitRecords(second.Bytes);
        var myRecords = SplitRecords(first.Bytes);
        var foreign = foreignRecords[2];
        var mine = myRecords[2];

        // Replace my item record with the other vault's item record (length prefix included).
        var lengthPrefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lengthPrefix, foreign.Length);
        var spliced = first.Bytes.AsSpan(0, mine.Offset).ToArray()
            .Concat(lengthPrefix)
            .Concat(second.Bytes.AsSpan(foreign.PayloadOffset, foreign.Length).ToArray())
            .ToArray();

        var act = () => VaultContainer.Open(TestVault.Crypto, spliced, firstKeys, first.Header);
        act.Should().Throw<ArconException>();
    }

    [Fact]
    public void Open_WithWrongVaultHeader_Fails()
    {
        var first = CreateVault(TestVault.Login("Mine", "my-own-passphrase"));
        var second = CreateVault();
        using var keys = VaultFactory.Unlock(TestVault.Crypto, first.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var act = () => VaultContainer.Open(TestVault.Crypto, first.Bytes, keys, second.Header);
        act.Should().Throw<VaultCorruptException>();
    }

    [Fact]
    public void Open_WithKeysFromAnotherVault_Fails()
    {
        var first = CreateVault(TestVault.Login("Mine", "my-own-passphrase"));
        var second = CreateVault();
        using var otherKeys = VaultFactory.Unlock(TestVault.Crypto, second.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);

        var act = () => VaultContainer.Open(TestVault.Crypto, first.Bytes, otherKeys, first.Header);
        act.Should().Throw<AuthenticationFailedException>();
    }

    [Fact]
    public void DeletedItems_AreSealedAsTombstones()
    {
        var item = TestVault.Login("Old", "old-passphrase-1");
        var created = CreateVault(item);
        created.Document.Items[0].Payload.Deleted = TestVault.Stamp with { Counter = 5 };

        var bytes = TestVault.Seal(created.Header, created.Keys, created.Document);
        using var keys = VaultFactory.Unlock(TestVault.Crypto, created.Header, TestVault.Password, ReadOnlySpan<byte>.Empty);
        var opened = VaultContainer.Open(TestVault.Crypto, bytes, keys, created.Header);

        opened.Items.Should().ContainSingle().Which.IsDeleted.Should().BeTrue();
        opened.Active.Should().BeEmpty();
        opened.Manifest.Items.Single().Deleted.Should().BeTrue();
    }

    private static List<(int Offset, int PayloadOffset, int Length)> SplitRecords(byte[] container)
    {
        var records = new List<(int Offset, int PayloadOffset, int Length)>();
        var position = VaultHeader.HeaderLength;
        while (position + 4 <= container.Length)
        {
            var length = BinaryPrimitives.ReadInt32LittleEndian(container.AsSpan(position));
            records.Add((position, position + 4, length));
            position += 4 + length;
        }

        return records;
    }
}
