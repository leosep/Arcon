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
                : After(_last.WallMs, _last.Counter);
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
            if (wall == _last.WallMs && wall == remote.WallMs) _last = After(wall, Math.Max(_last.Counter, remote.Counter));
            else if (wall == _last.WallMs) _last = After(wall, _last.Counter);
            else if (wall == remote.WallMs) _last = After(wall, remote.Counter);
            else _last = new HlcStamp(wall, 0, DeviceId);

            return _last;
        }
    }

    /// <summary>The next stamp on the same wall tick; an exhausted counter moves the wall forward instead of wrapping to 0.</summary>
    private HlcStamp After(long wallMs, uint counter) =>
        counter == uint.MaxValue ? new HlcStamp(wallMs + 1, 0, DeviceId) : new HlcStamp(wallMs, counter + 1, DeviceId);
}
