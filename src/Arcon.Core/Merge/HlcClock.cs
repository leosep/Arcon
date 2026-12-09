using Arcon.Core.Models;

namespace Arcon.Core.Merge;

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public static SystemClock Instance { get; } = new();

    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

/// <summary>
/// Monotonic Hybrid Logical Clock source (docs/04 §5). Keeps local edits ordered even if the wall clock jumps
/// backwards, and absorbs remote stamps after a merge.
/// </summary>
public sealed class HlcClock
{
    private readonly IClock _clock;
    private readonly object _gate = new();
    private HlcStamp _last;

    public HlcClock(IClock clock, string deviceId)
    {
        ArgumentNullException.ThrowIfNull(clock);
        _clock = clock;
        if (!Vault.VaultIds.IsValidDeviceId(deviceId)) throw new ArgumentException("Invalid device id.", nameof(deviceId));
        DeviceId = deviceId;
    }

    public string DeviceId { get; }

    public HlcStamp Last
    {
        get
        {
            lock (_gate) return _last;
        }
    }

    public HlcStamp Next()
    {
        lock (_gate)
        {
            var now = _clock.UtcNow.ToUnixTimeMilliseconds();
            _last = now > _last.WallMs
                ? new HlcStamp(now, 0, DeviceId)
                : new HlcStamp(_last.WallMs, _last.Counter + 1, DeviceId);
            return _last;
        }
    }

    /// <summary>Merges a remotely observed stamp so future local edits always win over it.</summary>
    public HlcStamp Observe(HlcStamp remote)
    {
        lock (_gate)
        {
            var now = _clock.UtcNow.ToUnixTimeMilliseconds();
            var wall = Math.Max(Math.Max(now, remote.WallMs), _last.WallMs);
            uint counter;
            if (wall == _last.WallMs && wall == remote.WallMs) counter = Math.Max(_last.Counter, remote.Counter) + 1;
            else if (wall == _last.WallMs) counter = _last.Counter + 1;
            else if (wall == remote.WallMs) counter = remote.Counter + 1;
            else counter = 0;

            _last = new HlcStamp(wall, counter, DeviceId);
            return _last;
        }
    }
}
