using Arcon.Sync;

namespace Arcon.Sync.Tests.Fakes;

/// <summary>Records the backoff delays the engine asks for without ever sleeping (no Thread.Sleep in tests).</summary>
internal sealed class TestAsyncDelay : IAsyncDelay
{
    public List<TimeSpan> Delays { get; } = new();

    public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken = default)
    {
        Delays.Add(delay);
        return Task.CompletedTask;
    }
}
