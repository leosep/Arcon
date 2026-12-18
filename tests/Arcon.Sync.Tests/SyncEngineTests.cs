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
/// docs/04 §5 end to end against <see cref="FakeSyncProvider"/>: first push, no-op, push-only, adopt-remote,
/// item-level merge, 412 retry, backoff exhaustion and a revoked token mid-sync.
/// </summary>
public sealed class SyncEngineTests
{
    private const long Wall = SyncTestVault.BaseWallMs;

    [Fact]
    public async Task FirstSync_UploadsTheEncryptedContainer()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.PushedLocal);
        outcome.Attempts.Should().Be(1);
        harness.Provider.UploadCalls.Should().Be(1);
        harness.Provider.DownloadCalls.Should().Be(0);
        harness.Provider.ContentOf(harness.RemotePath).Should().Equal(vault.ReadLocal());

        harness.RemotePath.Should().Be($"/Arcon/{vault.Header.VaultIdHex}/vault.arc", "docs/04 §4");
        var state = await harness.State.LoadAsync(harness.Provider.Id, vault.Header.VaultIdHex);
        state.Should().NotBeNull();
        state!.LastRevision.Should().Be(1);
        state.LastManifestHash.Should().Be(vault.OpenLocal().SealedManifestHash);
        state.LastETag.Should().Be(harness.Provider.ETagOf(harness.RemotePath));
        state.VaultId.Should().Be(vault.Header.VaultIdHex);
        harness.State.SaveCount.Should().Be(1, "state is only recorded after a verified sync");
    }

    [Fact]
    public async Task SecondSync_DoesNothingWhenNeitherSideChanged()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var before = vault.ReadLocal();

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.NoChanges);
        harness.Provider.DownloadCalls.Should().Be(0);
        harness.Provider.UploadCalls.Should().Be(1);
        harness.State.SaveCount.Should().Be(1, "a no-op must not rewrite the rollback marker");
        vault.ReadLocal().Should().Equal(before);
    }

    [Fact]
    public async Task LocalEdit_IsPushedWithoutDownloadingTheRemote()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Mail", "s3cret", Wall + 1000))),
            Wall + 1000);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.PushedLocal);
        outcome.LocalRevision.Should().Be(2);
        harness.Provider.DownloadCalls.Should().Be(0);
        harness.Provider.UploadCalls.Should().Be(2);
        harness.Provider.ContentOf(harness.RemotePath).Should().Equal(vault.ReadLocal());
    }

    [Fact]
    public async Task RemoteOnlyChange_IsAdoptedVerbatimWithoutReEncrypting()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var peerDocument = vault.OpenLocal().Clone();
        peerDocument.Items.Add(new VaultItem(SyncTestVault.Login("Peer note", "peer-pass", Wall + 1000)));
        var peerBytes = vault.SealPeer(peerDocument, Wall + 1000);
        harness.Provider.Put(harness.RemotePath, peerBytes);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.PulledRemote);
        harness.Provider.UploadCalls.Should().Be(1, "adopting verified remote bytes needs no upload");
        vault.ReadLocal().Should().Equal(peerBytes);
        vault.OpenLocal().Items.Should().HaveCount(2);
        (await harness.State.LoadAsync(harness.Provider.Id, vault.Header.VaultIdHex))!.LastRevision.Should().Be(2);
    }

    [Fact]
    public async Task EditsToDifferentItems_AreBothKept()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var baseDocument = vault.OpenLocal();
        var localItem = SyncTestVault.Login("Local item", "local-pass", Wall + 1000);
        var remoteItem = SyncTestVault.Login("Remote item", "remote-pass", Wall + 1000);

        var peerDocument = baseDocument.Clone();
        peerDocument.Items.Add(new VaultItem(remoteItem));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 1000));

        vault.EditLocal(document => document.Items.Add(new VaultItem(localItem)), Wall + 1000);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.Merged);
        outcome.Conflicts.Should().BeEmpty();

        var merged = vault.OpenLocal();
        merged.Find(localItem.Id).Should().NotBeNull("the local edit survives the merge");
        merged.Find(remoteItem.Id).Should().NotBeNull("the remote edit survives the merge");
        harness.Provider.ContentOf(harness.RemotePath).Should().Equal(vault.ReadLocal());
    }

    [Fact]
    public async Task SameItem_NewestHlcWins_AndTheLoserIsKeptInHistory()
    {
        var original = SyncTestVault.Login("Bank", "old-password", Wall);
        using var vault = SyncTestVault.Create(original);
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var baseDocument = vault.OpenLocal();

        var peerDocument = baseDocument.Clone();
        peerDocument.Find(original.Id)!.Payload.Login!.Password = "remote-new";
        peerDocument.Find(original.Id)!.Payload.Modified = SyncTestVault.Stamp(Wall + 5000, deviceId: SyncTestVault.PeerDeviceId);
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 5000));

        vault.EditLocal(
            document =>
            {
                var item = document.Find(original.Id)!;
                item.Payload.Login!.Password = "local-old";
                item.Payload.Modified = SyncTestVault.Stamp(Wall + 1000);
            },
            Wall + 1000);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.Merged);
        var conflict = outcome.Conflicts.Should().ContainSingle("the user must be told which item diverged").Which;
        conflict.ItemId.Should().Be(original.Id, "a UI can open the conflicting item by id");
        conflict.Title.Should().Be("Bank");

        var winner = vault.OpenLocal().Find(original.Id)!;
        winner.Payload.Login!.Password.Should().Be("remote-new", "the newer HLC wins");
        winner.Payload.History.Should().ContainSingle(entry => entry.Password == "local-old");
    }

    [Fact]
    public async Task NewerTombstone_BeatsAnOlderEdit()
    {
        var original = SyncTestVault.Login("Old account", "old-password", Wall);
        using var vault = SyncTestVault.Create(original);
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var peerDocument = vault.OpenLocal().Clone();
        var peerItem = peerDocument.Find(original.Id)!;
        peerItem.Payload.Deleted = SyncTestVault.Stamp(Wall + 5000, deviceId: SyncTestVault.PeerDeviceId);
        peerItem.Payload.Modified = SyncTestVault.Stamp(Wall + 5000, deviceId: SyncTestVault.PeerDeviceId);
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 5000));

        vault.EditLocal(
            document =>
            {
                var item = document.Find(original.Id)!;
                item.Payload.Login!.Password = "local-revival";
                item.Payload.Modified = SyncTestVault.Stamp(Wall + 1000);
            },
            Wall + 1000);

        await harness.SyncAsync();

        var merged = vault.OpenLocal().Find(original.Id)!;
        merged.IsDeleted.Should().BeTrue("a newer delete must not be resurrected by an older edit");
        merged.Payload.Deleted.Should().NotBeNull();
    }

    [Fact]
    public async Task PreconditionFailed_RedownloadsAndRetries()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Mail", "s3cret", Wall + 1000))),
            Wall + 1000);
        harness.Provider.ConflictInjections = 1;

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.Merged);
        outcome.Attempts.Should().Be(2);
        harness.Provider.UploadCalls.Should().Be(3, "the first upload lost the race");
        harness.Provider.DownloadCalls.Should().Be(1, "the retry re-reads the newer remote state");
        harness.Delay.Delays.Should().ContainSingle("docs/04 §5 retries with backoff");
        harness.Provider.ContentOf(harness.RemotePath).Should().Equal(vault.ReadLocal());
        vault.OpenLocal().Items.Should().HaveCount(2);
    }

    [Fact]
    public async Task PreconditionFailed_WithACompetingDevice_MergesBothSides()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var baseDocument = vault.OpenLocal();
        var localItem = SyncTestVault.Login("Local item", "local-pass", Wall + 1000);
        var remoteItem = SyncTestVault.Login("Remote item", "remote-pass", Wall + 1000);

        vault.EditLocal(document => document.Items.Add(new VaultItem(localItem)), Wall + 1000);

        var peerDocument = baseDocument.Clone();
        peerDocument.Items.Add(new VaultItem(remoteItem));
        var peerBytes = vault.SealPeer(peerDocument, Wall + 1000);
        harness.Provider.ConflictInjections = 1;
        harness.Provider.OnConflict = provider => provider.Put(harness.RemotePath, peerBytes);

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.Merged);
        outcome.Attempts.Should().Be(2);
        var merged = vault.OpenLocal();
        merged.Find(localItem.Id).Should().NotBeNull();
        merged.Find(remoteItem.Id).Should().NotBeNull();
    }

    [Fact]
    public async Task TransientNetworkFailure_IsRetriedOnceAndThenSucceeds()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Mail", "s3cret", Wall + 1000))),
            Wall + 1000);
        harness.Provider.NetworkFailures = 1;

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.PushedLocal);
        outcome.Attempts.Should().Be(2);
        harness.Delay.Delays.Should().Equal(new[] { TimeSpan.FromMilliseconds(300) });
        harness.Provider.ContentOf(harness.RemotePath).Should().Equal(vault.ReadLocal());
    }

    [Fact]
    public async Task ExhaustedRetries_LeaveTheLocalVaultUntouched_AndRecordNoState()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Mail", "s3cret", Wall + 1000))),
            Wall + 1000);
        var edited = vault.ReadLocal();
        harness.Provider.NetworkFailures = 10;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<SyncNetworkException>();

        harness.Provider.GetInfoCalls.Should().Be(4, "the first sync plus three bounded attempts");
        harness.Delay.Delays.Should().HaveCount(2);
        harness.State.SaveCount.Should().Be(1, "no rollback marker is written for an incomplete sync");
        vault.ReadLocal().Should().Equal(edited);
        vault.OpenLocal().Items.Should().HaveCount(2);
    }

    [Fact]
    public async Task ALocalEditDuringTheSync_IsNotOverwritten_AndTheSyncFailsLoudly()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        var baseDocument = vault.OpenLocal();
        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Local item", "local-pass", Wall + 1000))),
            Wall + 1000);

        var peerDocument = baseDocument.Clone();
        peerDocument.Items.Add(new VaultItem(SyncTestVault.Login("Remote item", "remote-pass", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 1000));

        // The user saves another edit while the engine is downloading and merging.
        var savedDuringSync = SyncTestVault.Login("Saved while syncing", "user-pass", Wall + 2000);
        byte[]? racedBytes = null;
        harness.Provider.OnDownload = _ =>
        {
            vault.EditLocal(document => document.Items.Add(new VaultItem(savedDuringSync)), Wall + 2000);
            racedBytes = vault.ReadLocal();
        };

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<LocalVaultChangedException>("a silent overwrite would lose the user's edit");

        harness.Provider.UploadCalls.Should().Be(1, "the stale snapshot is never uploaded");
        harness.State.SaveCount.Should().Be(1, "an aborted sync records no rollback marker");
        vault.ReadLocal().Should().Equal(racedBytes!, "the user's bytes must still be on disk");
        var current = vault.OpenLocal();
        current.Find(savedDuringSync.Id).Should().NotBeNull("the failing sync must not roll the edit back");
        current.Items.Should().HaveCount(3);
    }

    [Fact]
    public async Task AReKeyedRemote_IsRefusedAsAReKey_AndCanBeReplacedExplicitly()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var before = vault.ReadLocal();

        // Another device changed the master password: same vault id and items, a different authenticated header.
        var reKeyedKeys = VaultFactory.ChangeMasterPassword(
            SyncTestVault.Crypto,
            vault.Header,
            SyncTestVault.Password,
            vault.SecretKeyBytes,
            "a different master password 42",
            Argon2Parameters.Floor,
            SecretKeyChange.Rotate,
            out var reKeyedHeader,
            out var reKeyedSecretKey);
        try
        {
            var reKeyedBytes = VaultContainer.Write(
                SyncTestVault.Crypto,
                reKeyedHeader,
                reKeyedKeys,
                vault.OpenLocal().Clone(),
                SyncTestVault.Stamp(Wall + 1000, deviceId: SyncTestVault.PeerDeviceId));
            harness.Provider.Put(harness.RemotePath, reKeyedBytes);
            var savesBefore = harness.State.SaveCount;

            var act = () => harness.SyncAsync();
            await act.Should().ThrowAsync<VaultReKeyedException>("a re-key is a decision for the user, not corruption");

            vault.ReadLocal().Should().Equal(before, "a refused remote changes nothing locally");
            harness.State.SaveCount.Should().Be(savesBefore);

            var replaced = await harness.Engine.ReplaceRemoteWithLocalAsync();
            replaced.Status.Should().Be(SyncStatus.PushedLocal);
            harness.Provider.ContentOf(harness.RemotePath).Should().Equal(before);

            var outcome = await harness.SyncAsync();
            outcome.Status.Should().Be(SyncStatus.NoChanges, "the explicit replace reset the rollback marker");
        }
        finally
        {
            reKeyedSecretKey?.Dispose();
            reKeyedKeys.Dispose();
        }
    }

    [Fact]
    public async Task RetriesStopAfterFiveAttemptsByDefault()
    {
        using var vault = SyncTestVault.Create();
        using var harness = new SyncHarness(vault, maxAttempts: RetryPolicy.MaximumAttemptsAllowed);
        var before = vault.ReadLocal();
        harness.Provider.NetworkFailures = 10;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<SyncNetworkException>();

        harness.Provider.GetInfoCalls.Should().Be(5, "docs/04 §5 caps retries at five attempts");
        harness.Delay.Delays.Should().HaveCount(4);
        harness.Delay.Delays[..3].Should().Equal(
            new[] { TimeSpan.FromMilliseconds(300), TimeSpan.FromMilliseconds(600), TimeSpan.FromMilliseconds(1200) });
        harness.State.SaveCount.Should().Be(0);
        vault.ReadLocal().Should().Equal(before);
    }

    [Fact]
    public async Task RevokedTokenMidSync_LeavesTheLocalVaultOpenable_AndDoesNotRetry()
    {
        var original = SyncTestVault.Login("GitHub", "hunter2", Wall);
        using var vault = SyncTestVault.Create(original);
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();

        // A remote change forces a download; the token dies right after it, before the upload.
        var peerDocument = vault.OpenLocal().Clone();
        peerDocument.Items.Add(new VaultItem(SyncTestVault.Login("Peer item", "peer-pass", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peerDocument, Wall + 1000));

        vault.EditLocal(
            document => document.Find(original.Id)!.Payload.Login!.Password = "edited-here",
            Wall + 1000);
        var edited = vault.ReadLocal();
        harness.Provider.RevokeAfterNextDownload = true;

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<SyncAuthenticationException>("an auth failure fails closed immediately");

        harness.Delay.Delays.Should().BeEmpty("a revoked token is not retried");
        harness.State.SaveCount.Should().Be(1);
        vault.ReadLocal().Should().Equal(edited, "the half-finished merge must be rolled back");
        var reopened = vault.OpenLocal();
        reopened.Find(original.Id)!.Payload.Login!.Password.Should().Be("edited-here");
        reopened.Items.Should().ContainSingle("the downloaded merge was rolled back, not committed");
    }

    [Fact]
    public async Task LocalFileOlderThanTheLastVerifiedRevision_IsRefusedBeforeAnyNetworkCall()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        var revisionOne = vault.ReadLocal();

        vault.EditLocal(
            document => document.Items.Add(new VaultItem(SyncTestVault.Login("Mail", "s3cret", Wall + 1000))),
            Wall + 1000);
        await harness.SyncAsync();
        var calls = harness.Provider.GetInfoCalls;

        vault.SaveLocal(revisionOne);

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<RollbackDetectedException>();
        harness.Provider.GetInfoCalls.Should().Be(calls, "a rolled-back local file is never pushed");
    }

    [Fact]
    public async Task SyncForAnotherVault_IsRefused()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault, expectedVaultId: "ffffffffffffffffffffffffffffffff");

        var act = () => harness.SyncAsync();
        await act.Should().ThrowAsync<VaultCorruptException>();
        harness.Provider.UploadCalls.Should().Be(0);
    }

    [Fact]
    public async Task RetryPolicy_RejectsMoreThanFiveAttempts()
    {
        using var vault = SyncTestVault.Create();
        using var harness = new SyncHarness(vault);

        var act = () => new SyncEngine(
            harness.Provider,
            vault.Keys,
            harness.State,
            new SyncOptions
            {
                LocalVaultPath = vault.Path,
                Retry = new RetryPolicy { MaxAttempts = RetryPolicy.MaximumAttemptsAllowed + 1, AddJitter = false },
            });

        act.Should().Throw<ArgumentOutOfRangeException>();
    }
}
