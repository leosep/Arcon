using Arcon.Core.Merge;
using Arcon.Sync;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>Wires one <see cref="SyncEngine"/> to a fake provider, an in-memory state store and a recording delay.</summary>
internal sealed class SyncHarness : IDisposable
{
    public SyncHarness(SyncTestVault vault, FakeSyncProvider? provider = null, int maxAttempts = 3, string? expectedVaultId = null)
    {
        Vault = vault;
        Provider = provider ?? new FakeSyncProvider();
        State = new InMemorySyncStateStore();
        Delay = new TestAsyncDelay();

        var clock = new TestClock(DateTimeOffset.UnixEpoch.AddMilliseconds(SyncTestVault.BaseWallMs + 10_000));
        Engine = new SyncEngine(
            Provider,
            vault.Keys,
            State,
            new SyncOptions
            {
                LocalVaultPath = vault.Path,
                ExpectedVaultId = expectedVaultId,
                Retry = new RetryPolicy { MaxAttempts = maxAttempts, AddJitter = false },
            },
            delay: Delay,
            clock: clock,
            hlcClock: new HlcClock(clock, SyncTestVault.DeviceId));

        RemotePath = $"/Arcon/{vault.Header.VaultIdHex}/vault.arc";
    }

    public SyncTestVault Vault { get; }

    public FakeSyncProvider Provider { get; }

    public InMemorySyncStateStore State { get; }

    public TestAsyncDelay Delay { get; }

    public SyncEngine Engine { get; }

    public string RemotePath { get; }

    public Task<SyncOutcome> SyncAsync(CancellationToken cancellationToken = default) =>
        Engine.SynchronizeAsync(cancellationToken);

    public void Dispose() => Engine.Dispose();
}
