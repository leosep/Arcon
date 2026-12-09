using System.Text.Json;
using Arcon.Core;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Vault;
using FluentAssertions;
using FsCheck;
using FsCheck.Xunit;
using Xunit;

namespace Arcon.Core.Tests;

public sealed class MergeTests
{
    private static ItemPayload Login(string id, string password, long wall, uint counter = 0, string device = "1111111111111111") => new()
    {
        Id = id,
        Type = ItemType.Login,
        Title = "Account",
        Login = new LoginFields { Username = "user", Password = password },
        Created = new HlcStamp(wall, 0, device),
        Modified = new HlcStamp(wall, counter, device),
    };

    private static VaultDocument Doc(params ItemPayload[] items) =>
        TestVault.Document(items);

    private static VaultDocument WithRevision(VaultDocument document, ulong revision)
    {
        document.Manifest.Revision = revision;
        return document;
    }

    [Fact]
    public void RemoteOnlyItem_IsAdded()
    {
        var remoteItem = Login("aa000000000000000000000000000001", "remote-pass-1", 100);
        var result = MergeEngine.Merge(Doc(), Doc(remoteItem));

        result.Added.Should().Be(1);
        result.Document.Find(remoteItem.Id)!.Payload.Login!.Password.Should().Be("remote-pass-1");
    }

    [Fact]
    public void NewerRemote_WinsAndLoserPasswordGoesToHistory()
    {
        var id = "bb000000000000000000000000000001";
        var local = Doc(Login(id, "old-local-pass", 100));
        var remote = Doc(Login(id, "new-remote-pass", 200));

        var result = MergeEngine.Merge(local, remote);

        var winner = result.Document.Find(id)!.Payload;
        winner.Login!.Password.Should().Be("new-remote-pass");
        winner.History.Should().ContainSingle().Which.Password.Should().Be("old-local-pass");
        result.HasConflicts.Should().BeTrue();
    }

    [Fact]
    public void OlderRemote_DoesNotOverwriteLocal_ButKeepsItsPassword()
    {
        var id = "cc000000000000000000000000000001";
        var local = Doc(Login(id, "new-local-pass", 200));
        var remote = Doc(Login(id, "old-remote-pass", 100));

        var result = MergeEngine.Merge(local, remote);

        var winner = result.Document.Find(id)!.Payload;
        winner.Login!.Password.Should().Be("new-local-pass");
        winner.History.Select(h => h.Password).Should().Contain("old-remote-pass");
        result.Kept.Should().Be(1);
    }

    [Fact]
    public void NewerTombstone_Wins()
    {
        var id = "dd000000000000000000000000000001";
        var local = Doc(Login(id, "active-pass", 100));
        var deleted = Login(id, "active-pass", 100);
        deleted.Deleted = new HlcStamp(300, 0, "2222222222222222");

        var result = MergeEngine.Merge(local, Doc(deleted));

        result.Document.Find(id)!.IsDeleted.Should().BeTrue();
        result.TombstonesApplied.Should().Be(1);
        result.Document.Active.Should().BeEmpty();
    }

    [Fact]
    public void OlderTombstone_LosesToNewerEdit()
    {
        var id = "ee000000000000000000000000000001";
        var local = Doc(Login(id, "fresh-pass", 500));
        var deleted = Login(id, "fresh-pass", 500);
        deleted.Deleted = new HlcStamp(200, 0, "2222222222222222");

        var result = MergeEngine.Merge(local, Doc(deleted));

        result.Document.Find(id)!.IsDeleted.Should().BeFalse();
        result.Document.Active.Should().ContainSingle();
    }

    [Fact]
    public void EqualStamps_ConvergeOnTheSamePayloadInBothDirections()
    {
        var id = "ff000000000000000000000000000001";
        var local = Doc(Login(id, "pass-A", 100));
        var remote = Doc(Login(id, "pass-B", 100));

        var forward = MergeEngine.Merge(local, remote).Document;
        var backward = MergeEngine.Merge(remote, local).Document;

        Canonical(forward).Should().Be(Canonical(backward));
        forward.Find(id)!.Payload.History.Select(h => h.Password).Should().ContainSingle();
    }

    [Fact]
    public void ManifestRevision_TakesTheMaximum()
    {
        var result = MergeEngine.Merge(WithRevision(Doc(), 7), WithRevision(Doc(), 11));
        result.Document.Manifest.Revision.Should().Be(11);
    }

    [Fact]
    public void PruneTombstones_DropsOnlyExpiredOnes()
    {
        var recent = Login("aa00000000000000000000000000000a", "x", 100);
        recent.Deleted = new HlcStamp(DateTimeOffset.UtcNow.AddDays(-10).ToUnixTimeMilliseconds(), 0, "1111111111111111");
        var old = Login("aa00000000000000000000000000000b", "y", 100);
        old.Deleted = new HlcStamp(DateTimeOffset.UtcNow.AddDays(-400).ToUnixTimeMilliseconds(), 0, "1111111111111111");
        var alive = Login("aa00000000000000000000000000000c", "z", 100);

        var document = Doc(recent, old, alive);
        MergeEngine.PruneTombstones(document, DateTimeOffset.UtcNow);

        document.Items.Should().HaveCount(2);
        document.Find(recent.Id).Should().NotBeNull();
        document.Find(old.Id).Should().BeNull();
        document.Find(alive.Id).Should().NotBeNull();
    }

    [Property(MaxTest = 150)]
    public bool Merge_Is_Idempotent(int seed)
    {
        var (local, remote) = BuildPair(seed);
        var once = MergeEngine.Merge(local, remote).Document;
        var twice = MergeEngine.Merge(once, remote).Document;
        return Canonical(once) == Canonical(twice);
    }

    [Property(MaxTest = 150)]
    public bool Merge_Is_Commutative_On_Content(int seed)
    {
        var (local, remote) = BuildPair(seed);
        var forward = Canonical(MergeEngine.Merge(local, remote).Document);
        var backward = Canonical(MergeEngine.Merge(remote, local).Document);
        return forward == backward;
    }

    internal static string Canonical(VaultDocument document) => string.Join(
        "\n",
        document.Items
            .OrderBy(i => i.Payload.Id, StringComparer.Ordinal)
            .Select(i => JsonSerializer.Serialize(i.Payload)));

    private static (VaultDocument Local, VaultDocument Remote) BuildPair(int seed)
    {
        var random = new Random(seed);
        var ids = Enumerable.Range(0, 4)
            .Select(_ => Convert.ToHexStringLower(RandomBytes(random, 16)))
            .ToArray();
        var devices = new[] { "1111111111111111", "2222222222222222", "3333333333333333" };

        ItemPayload Build(string id)
        {
            var payload = new ItemPayload
            {
                Id = id,
                Type = ItemType.Login,
                Title = "item-" + random.Next(0, 3),
                Login = new LoginFields { Username = "u", Password = "p" + random.Next(0, 5) },
                Created = new HlcStamp(random.Next(1, 4) * 100L, 0, devices[random.Next(devices.Length)]),
                Modified = new HlcStamp(random.Next(1, 4) * 100L, (uint)random.Next(0, 3), devices[random.Next(devices.Length)]),
            };
            if (random.Next(0, 4) == 0)
            {
                payload.Deleted = new HlcStamp(random.Next(1, 5) * 100L, 0, devices[random.Next(devices.Length)]);
            }

            return payload;
        }

        var local = Doc(ids.Where(_ => random.Next(0, 2) == 0).Select(Build).ToArray());
        var remote = Doc(ids.Where(_ => random.Next(0, 2) == 0).Select(Build).ToArray());
        local.Manifest.Revision = (ulong)random.Next(0, 10);
        remote.Manifest.Revision = (ulong)random.Next(0, 10);
        return (local, remote);
    }

    private static byte[] RandomBytes(Random random, int count)
    {
        var bytes = new byte[count];
        random.NextBytes(bytes);
        // Item ids must never be all-zero to exercise realistic payloads.
        bytes[0] |= 1;
        return bytes;
    }
}
