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

    /// <summary>
    /// How far two readings of the same boot may drift apart. The id is "wall clock minus uptime", so second rounding and
    /// every NTP correction move it a little; comparing it exactly made quick unlock reset itself at random.
    /// </summary>
    internal const long ToleranceSeconds = 30;

    /// <summary>True when both ids describe the same boot. Ids that are not timestamps must match exactly.</summary>
    public static bool IsSameBoot(string first, string second)
    {
        var culture = System.Globalization.CultureInfo.InvariantCulture;
        const System.Globalization.NumberStyles Style = System.Globalization.NumberStyles.None;
        if (long.TryParse(first, Style, culture, out var a) && long.TryParse(second, Style, culture, out var b))
        {
            return Math.Abs(a - b) <= ToleranceSeconds;
        }

        return string.Equals(first, second, StringComparison.Ordinal);
    }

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
