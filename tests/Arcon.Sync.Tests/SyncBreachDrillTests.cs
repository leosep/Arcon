using Arcon.Core;
using Arcon.Core.Crypto;
using Arcon.Core.Models;
using Arcon.Core.Vault;
using Arcon.Sync;
using Arcon.Sync.Tests.Fakes;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

/// <summary>
/// The automated data-breach drills of docs/04 §7. A revoked-token drill lives in <see cref="SyncEngineTests"/>
/// (<c>RevokedTokenMidSync_...</c>) because it needs the retry loop.
/// </summary>
public sealed class SyncBreachDrillTests
{
    private const long Wall = SyncTestVault.BaseWallMs;

    [Fact]
    public async Task StolenVaultBlob_DoesNotUnlockWithoutTheSecretKey()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var stolen = harness.Provider.ContentOf(harness.RemotePath)!;
        var header = VaultContainer.ReadHeader(stolen);

        var withoutSecretKey = () => VaultFactory.Unlock(
            SyncTestVault.Crypto, header, SyncTestVault.Password, Array.Empty<byte>());
        withoutSecretKey.Should().Throw<AuthenticationFailedException>(
            "the blob alone is useless even with the correct master password (2SKD)");

        var wrongSecretKey = () => VaultFactory.Unlock(
            SyncTestVault.Crypto, header, SyncTestVault.Password, new byte[SecretKey.KeyLengthBytes]);
        wrongSecretKey.Should().Throw<AuthenticationFailedException>();

        using var keys = VaultFactory.Unlock(SyncTestVault.Crypto, header, SyncTestVault.Password, vault.SecretKeyBytes);
        VaultContainer.Open(SyncTestVault.Crypto, stolen, keys, header).Items.Should().HaveCount(1);
    }

    [Fact]
    public async Task FlippedHeaderByte_IsRejected_AndTheLocalVaultIsUntouched()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        PutNewerRemote(vault, harness);

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.TamperDownloadOffset = 10;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task FlippedCiphertextByte_IsRejected_AndTheLocalVaultIsUntouched()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        PutNewerRemote(vault, harness);

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.TamperDownloadOffset = VaultHeader.HeaderLength + 8;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<AuthenticationFailedException>("the AEAD tag no longer matches");

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task TruncatedRemote_IsRejected()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        PutNewerRemote(vault, harness);

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.TruncateDownloads = true;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task ReorderedRemoteRecords_AreRejected()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        PutNewerRemote(vault, harness);

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.ReorderDownloads = true;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<ArconException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task ReplayedOlderRemote_ThrowsRollbackDetected()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var revisionOne = harness.Provider.ContentOf(harness.RemotePath)!;

        PutNewerRemote(vault, harness);
        await harness.SyncAsync();
        var state = await harness.State.LoadAsync(harness.Provider.Id, vault.Header.VaultIdHex);
        state!.LastRevision.Should().Be(2);

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.Put(harness.RemotePath, revisionOne);

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<RollbackDetectedException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
        (await harness.State.LoadAsync(harness.Provider.Id, vault.Header.VaultIdHex))!
            .LastRevision.Should().Be(2, "a rejected remote must not move the rollback marker back");
    }

    [Fact]
    public async Task RecordsSplicedFromAnotherVault_FailAad()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        using var otherVault = SyncTestVault.Create(SyncTestVault.Login("Other vault item", "other-pass", Wall));
        var localBytes = harness.Provider.ContentOf(harness.RemotePath)!;
        var otherBytes = otherVault.ReadLocal();
        otherVault.Header.VaultIdHex.Should().NotBe(vault.Header.VaultIdHex);

        // A valid header for *this* vault over another vault's authenticated records: only the AAD/key binding can
        // catch this, which is exactly what the drill checks.
        var spliced = localBytes[..VaultHeader.HeaderLength]
            .Concat(otherBytes[VaultHeader.HeaderLength..])
            .ToArray();

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.Put(harness.RemotePath, spliced);

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<AuthenticationFailedException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task RemoteFileFromAnotherVault_IsRejectedByVaultId()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        using var otherVault = SyncTestVault.Create(SyncTestVault.Login("Other vault item", "other-pass", Wall));
        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        harness.Provider.Put(harness.RemotePath, otherVault.ReadLocal());

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task SameRevisionWithADifferentHash_IsRejected()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var baseDocument = vault.OpenLocal();

        var first = baseDocument.Clone();
        first.Items.Add(new VaultItem(SyncTestVault.Login("First fork", "a", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(first, Wall + 1000));
        await harness.SyncAsync();

        var second = baseDocument.Clone();
        second.Items.Add(new VaultItem(SyncTestVault.Login("Second fork", "b", Wall + 2000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(second, Wall + 2000));

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    [Fact]
    public async Task BrokenManifestHashChain_IsRejected()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var baseDocument = vault.OpenLocal();

        var first = baseDocument.Clone();
        first.Items.Add(new VaultItem(SyncTestVault.Login("First fork", "a", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(first, Wall + 1000));
        await harness.SyncAsync();

        // Revision 3 (last + 1) but chained onto a hash this device never saw.
        var chained = VaultContainer.Open(
            SyncTestVault.Crypto, harness.Provider.ContentOf(harness.RemotePath)!, vault.Keys, vault.Header);
        chained.SealedManifestHash = new string('b', 64);
        chained.Items.Add(new VaultItem(SyncTestVault.Login("Injected", "b", Wall + 2000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(chained, Wall + 2000));

        var before = vault.ReadLocal();
        var savesBefore = harness.State.SaveCount;
        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();

        AssertLocalUntouched(vault, harness, before, savesBefore);
    }

    /// <summary>Stages a legitimate revision 2 so tamper drills have something to download.</summary>
    private static void PutNewerRemote(SyncTestVault vault, SyncHarness harness)
    {
        var peerDocument = vault.OpenLocal().Clone();
        peerDocument.Items.Add(new VaultItem(SyncTestVault.Login("Peer item", "peer-pass", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 1000));
    }

    private static void AssertLocalUntouched(SyncTestVault vault, SyncHarness harness, byte[] before, int stateSaves)
    {
        vault.ReadLocal().Should().Equal(before, "a refused remote must not change the local vault");
        var beforeDocument = VaultContainer.Open(SyncTestVault.Crypto, before, vault.Keys, vault.Header);
        vault.OpenLocal().Items.Should().HaveCount(beforeDocument.Items.Count, "the local vault still opens");
        harness.State.SaveCount.Should().Be(stateSaves, "no rollback marker for an unverified remote");
    }
}



