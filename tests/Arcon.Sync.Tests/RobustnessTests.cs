using Arcon.Core.Models;
using Arcon.Sync;
using Arcon.Sync.Tests.Fakes;
using FluentAssertions;
using Xunit;

namespace Arcon.Sync.Tests;

/// <summary>Interrupted syncs (docs/adr/0014): nothing half-done stays behind and a dropped connection is retried.</summary>
public sealed class RobustnessTests
{
    private const long Wall = SyncTestVault.BaseWallMs;

    [Fact]
    public async Task CancellingDuringTheUpload_PutsTheLocalFileBack_AndReportsTheCancellation()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        MakeBothSidesDiffer(vault, harness);
        var before = vault.ReadLocal();

        using var cancellation = new CancellationTokenSource();
        harness.Provider.OnUpload = _ => cancellation.Cancel();
        var act = () => harness.SyncAsync(cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        vault.ReadLocal().Should().Equal(before);
    }

    [Fact]
    public async Task ADownloadThatBreaksHalfWay_IsRetried()
    {
        using var vault = SyncTestVault.Create(SyncTestVault.Login("GitHub", "hunter2", Wall));
        using var harness = new SyncHarness(vault);
        await harness.SyncAsync();
        MakeBothSidesDiffer(vault, harness);
        harness.Provider.BrokenDownloads = 1;

        var outcome = await harness.SyncAsync();

        outcome.Status.Should().Be(SyncStatus.Merged);
        vault.OpenLocal().Items.Should().HaveCount(3);
    }

    private static void MakeBothSidesDiffer(SyncTestVault vault, SyncHarness harness)
    {
        var peer = vault.OpenLocal().Clone();
        peer.Items.Add(new VaultItem(SyncTestVault.Login("Remote", "r", Wall + 1000)));
        harness.Provider.Put(harness.RemotePath, vault.SealPeer(peer, Wall + 1000));
        vault.EditLocal(d => d.Items.Add(new VaultItem(SyncTestVault.Login("Local", "l", Wall + 1000))), Wall + 1000);
    }
}
