namespace Arcon.Core.Abstractions;

/// <summary>
/// Reports whether the machine has rebooted since a marker was written, without persisting anything secret.
/// Quick unlock must fall back to the master password after a reboot (docs/00 §3.2), which is only enforceable if the
/// platform can tell "same boot" from "new boot".
/// </summary>
public interface IBootSession
{
    /// <summary>Opaque value, stable for the lifetime of one boot. <c>null</c> when the platform cannot tell.</summary>
    string? CurrentBootId { get; }
}

/// <summary>
/// A real boot id derived from the monotonic since-boot tick counter. Works on Windows, Linux and Android; it is a
/// best-effort signal (a firmware update or a very long uptime can only shorten it, never lengthen it).
/// </summary>
public sealed class SystemBootSession : IBootSession
{
    public static SystemBootSession Instance { get; } = new();

    public string? CurrentBootId => BootId(TimeSpan.FromMilliseconds(Environment.TickCount64));

    /// <summary>Unix seconds at which the current boot started, as an invariant string.</summary>
    internal static string BootId(TimeSpan sinceBoot)
    {
        var bootedAt = DateTimeOffset.UtcNow - sinceBoot;
        return bootedAt.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
}

/// <summary>No reboot detection available; quick unlock then relies on the other invalidation rules.</summary>
public sealed class NullBootSession : IBootSession
{
    public string? CurrentBootId => null;
}
