using Arcon.Core.Generator;
using Arcon.Core.Models;

namespace Arcon.Core.Security;

/// <summary>
/// The kind of finding a <see cref="SecurityFinding"/> reports. There is deliberately no <c>Breached</c> member: the
/// HIBP check is an opt-in network call that does not exist yet (roadmap 6.4), and this audit never invents a value it
/// could not compute offline.
/// </summary>
public enum SecurityFindingKind
{
    /// <summary>The password is below the "fair" strength floor.</summary>
    Weak = 0,

    /// <summary>The same password is used by more than one item.</summary>
    Reused = 1,

    /// <summary>The password has not changed in more than <see cref="PasswordAudit.OldPasswordDays"/> days.</summary>
    Old = 2,
}

/// <summary>
/// One item that needs attention. It carries the item title, which docs/02 §1 treats as secret: <see cref="ToString"/>
/// deliberately omits it so a stray log line or exception message cannot leak it, and nothing here is ever persisted or
/// sent anywhere.
/// </summary>
/// <param name="SharedWith">For <see cref="SecurityFindingKind.Reused"/>, how many items share the password (2 or more).</param>
public sealed record SecurityFinding(
    string ItemId,
    ItemType Type,
    string Title,
    SecurityFindingKind Kind,
    int SharedWith = 0)
{
    /// <summary>Identity only: the title is secret and never appears in logs or exceptions.</summary>
    public override string ToString() => $"{Kind}:{ItemId}";
}

/// <summary>Offline security audit of an unlocked vault, computed on demand and never persisted (docs/00 §3.4).</summary>
public sealed class SecurityReport
{
    internal SecurityReport(
        IReadOnlyList<SecurityFinding> weak,
        IReadOnlyList<SecurityFinding> reused,
        IReadOnlyList<SecurityFinding> old,
        int reusedPasswordGroups,
        int auditedItems)
    {
        Weak = weak;
        Reused = reused;
        Old = old;
        ReusedPasswordGroups = reusedPasswordGroups;
        AuditedItems = auditedItems;
    }

    public IReadOnlyList<SecurityFinding> Weak { get; }

    public IReadOnlyList<SecurityFinding> Reused { get; }

    public IReadOnlyList<SecurityFinding> Old { get; }

    /// <summary>Number of distinct passwords used by more than one item (the "reused" count of the vault summary).</summary>
    public int ReusedPasswordGroups { get; }

    /// <summary>Items with a password that was actually examined (deleted items and secret-less types excluded).</summary>
    public int AuditedItems { get; }

    /// <summary>An item can appear in more than one list (weak and old, for instance).</summary>
    public bool IsClean => Weak.Count == 0 && Reused.Count == 0 && Old.Count == 0;

    public static SecurityReport Empty { get; } = new([], [], [], 0, 0);
}

/// <summary>
/// The offline half of the security dashboard: weak, reused and old passwords. Pure and deterministic (the clock is a
/// parameter) so it is testable without a device, and deliberately independent of any UI or storage.
/// </summary>
public static class PasswordAudit
{
    /// <summary>docs/00 §3.4: a password nobody has changed for a year is reported as "old".</summary>
    public const int OldPasswordDays = 365;

    /// <summary>
    /// Items whose password is below the "fair" floor. Shared with the vault summary so both screens always agree.
    /// </summary>
    public static int CountWeak(IEnumerable<ItemPayload> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return items
            .Select(item => item.PrimarySecret())
            .Where(secret => !string.IsNullOrEmpty(secret))
            .Count(secret => !PasswordStrength.Evaluate(secret).IsAcceptable);
    }

    /// <summary>
    /// Distinct passwords used by more than one item (the vault summary's "reused" number).
    /// </summary>
    public static int CountReusedGroups(IEnumerable<ItemPayload> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return items
            .Select(item => item.PrimarySecret())
            .Where(secret => !string.IsNullOrEmpty(secret))
            .GroupBy(secret => secret, StringComparer.Ordinal)
            .Count(group => group.Count() > 1);
    }

    /// <summary>Anything older than this is "we have no idea", not "ancient": imports may carry a zero stamp.</summary>
    private static readonly long MinPlausibleMs =
        new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeMilliseconds();

    /// <summary>
    /// Audits the vault. Only items whose password a user can actually rotate are checked for age (login, API key and
    /// Wi-Fi passwords); a card number is not a password and would be "old" forever. Weak and reused use the same
    /// definition as the vault summary, so both screens always agree.
    /// </summary>
    public static SecurityReport Evaluate(VaultDocument document, DateTimeOffset now, int oldPasswordDays = OldPasswordDays)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(oldPasswordDays);

        var active = document.Active.ToList();
        var withSecret = active
            .Where(i => !string.IsNullOrEmpty(i.Payload.PrimarySecret()))
            .ToList();

        var weak = new List<SecurityFinding>();
        var old = new List<SecurityFinding>();
        foreach (var item in withSecret)
        {
            var password = item.Payload.PrimarySecret();
            if (!PasswordStrength.Evaluate(password).IsAcceptable)
            {
                weak.Add(new SecurityFinding(item.Payload.Id, item.Payload.Type, item.Payload.Title, SecurityFindingKind.Weak));
            }

            if (IsRotatable(item.Payload.Type) && IsOlderThan(item.Payload, now, oldPasswordDays))
            {
                old.Add(new SecurityFinding(item.Payload.Id, item.Payload.Type, item.Payload.Title, SecurityFindingKind.Old));
            }
        }

        var reused = new List<SecurityFinding>();
        var groups = withSecret
            .GroupBy(i => i.Payload.PrimarySecret(), StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .ToList();

        foreach (var group in groups)
        {
            var members = group.ToList();
            foreach (var item in members)
            {
                reused.Add(new SecurityFinding(
                    item.Payload.Id,
                    item.Payload.Type,
                    item.Payload.Title,
                    SecurityFindingKind.Reused,
                    SharedWith: members.Count));
            }
        }

        return new SecurityReport(weak, reused, old, groups.Count, withSecret.Count);
    }

    /// <summary>
    /// The password's birthday: when the current password replaced the previous one. The most recent history entry is
    /// exactly that moment; an item that never had its password changed is as old as the item. A zero or implausible
    /// stamp means "unknown" and is never reported rather than guessed.
    /// </summary>
    private static bool IsOlderThan(ItemPayload item, DateTimeOffset now, int days)
    {
        var lastChangeMs = item.History.Count > 0
            ? item.History.Max(h => h.ChangedAt.WallMs)
            : item.Created.WallMs;

        if (lastChangeMs <= 0) lastChangeMs = item.Modified.WallMs;
        if (lastChangeMs <= MinPlausibleMs) return false;

        var changedAt = DateTimeOffset.FromUnixTimeMilliseconds(lastChangeMs);
        if (changedAt > now) return false;

        return now - changedAt > TimeSpan.FromDays(days);
    }

    private static bool IsRotatable(ItemType type) =>
        type is ItemType.Login or ItemType.ApiKey or ItemType.Wifi;
}
