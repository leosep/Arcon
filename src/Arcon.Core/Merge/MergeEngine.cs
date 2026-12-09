using System.Text.Json;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Core.Merge;

/// <summary>A same-item divergence detected during merge; the loser's password is preserved in history.</summary>
public sealed record MergeConflict(string ItemId, string Title, VaultItem Winner, VaultItem Loser);

public sealed class MergeResult
{
    public required VaultDocument Document { get; init; }

    public IReadOnlyList<MergeConflict> Conflicts { get; init; } = Array.Empty<MergeConflict>();

    public int Added { get; init; }

    public int Updated { get; init; }

    public int Kept { get; init; }

    public int TombstonesApplied { get; init; }

    public bool HasConflicts => Conflicts.Count > 0;
}

/// <summary>
/// Deterministic item merge by id using HLC stamps (docs/04 §5). Newest stamp wins; a newer tombstone beats an
/// edit; equal stamps are resolved by content (never by "who is local") and their password histories are unioned,
/// so merging is commutative and idempotent on every device.
/// </summary>
public static class MergeEngine
{
    public const int MaxHistoryEntries = 10;

    public static MergeResult Merge(VaultDocument local, VaultDocument remote, HlcClock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(remote);

        var merged = local.Clone();
        var conflicts = new List<MergeConflict>();
        var added = 0;
        var updated = 0;
        var kept = 0;
        var tombstones = 0;

        foreach (var remoteItem in remote.Items)
        {
            var localItem = merged.Find(remoteItem.Payload.Id);
            if (localItem is null)
            {
                merged.Items.Add(remoteItem.Clone());
                added++;
                continue;
            }

            var comparison = Stamp(localItem).CompareTo(Stamp(remoteItem));
            if (comparison == 0)
            {
                comparison = ComparePayload(localItem.Payload, remoteItem.Payload);
            }

            if (comparison >= 0)
            {
                kept++;
                if (!PayloadsEqual(localItem.Payload, remoteItem.Payload))
                {
                    conflicts.Add(new MergeConflict(localItem.Payload.Id, localItem.Payload.Title, localItem, remoteItem));
                    PreserveLoserInHistory(localItem.Payload, remoteItem.Payload);
                    MergeHistory(localItem.Payload, remoteItem.Payload);
                }

                continue;
            }

            var winner = remoteItem.Clone();
            if (!PayloadsEqual(localItem.Payload, remoteItem.Payload))
            {
                if (winner.IsDeleted) tombstones++;
                PreserveLoserInHistory(winner.Payload, localItem.Payload);
                MergeHistory(winner.Payload, localItem.Payload);
                conflicts.Add(new MergeConflict(winner.Payload.Id, winner.Payload.Title, winner, localItem));
                updated++;
            }

            var index = merged.Items.IndexOf(localItem);
            merged.Items[index] = winner;
        }

        // Tombstones stay in the document: they are what makes a delete survive a merge.
        merged.Manifest.Revision = Math.Max(local.Manifest.Revision, remote.Manifest.Revision);
        merged.Index = new IndexPayload
        {
            Version = 1,
            Items = merged.Items.Select(i => ItemSummary.FromPayload(i.Payload)).ToList(),
        };

        if (clock is not null)
        {
            clock.Observe(remote.Manifest.WrittenAt);
            clock.Observe(local.Manifest.WrittenAt);
        }

        return new MergeResult
        {
            Document = merged,
            Conflicts = conflicts,
            Added = added,
            Updated = updated,
            Kept = kept,
            TombstonesApplied = tombstones,
        };
    }

    /// <summary>Tombstones older than the retention window are dropped (docs/03 §3: 90 days).</summary>
    public static void PruneTombstones(VaultDocument document, DateTimeOffset now, int retentionDays = 90)
    {
        ArgumentNullException.ThrowIfNull(document);
        var cutoff = now.AddDays(-retentionDays).ToUnixTimeMilliseconds();
        document.Items.RemoveAll(i => i.IsDeleted && (i.Payload.Deleted?.WallMs ?? 0) < cutoff);
    }

    private static HlcStamp Stamp(VaultItem item) => item.Payload.Deleted ?? item.Payload.Modified;

    private static bool PayloadsEqual(ItemPayload left, ItemPayload right) =>
        JsonSerializer.SerializeToUtf8Bytes(left, ArconJsonContext.Default.ItemPayload)
            .AsSpan()
            .SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(right, ArconJsonContext.Default.ItemPayload));

    private static int ComparePayload(ItemPayload left, ItemPayload right) =>
        string.CompareOrdinal(
            Convert.ToHexStringLower(JsonSerializer.SerializeToUtf8Bytes(left, ArconJsonContext.Default.ItemPayload)),
            Convert.ToHexStringLower(JsonSerializer.SerializeToUtf8Bytes(right, ArconJsonContext.Default.ItemPayload)));

    private static void PreserveLoserInHistory(ItemPayload winner, ItemPayload loser)
    {
        var losingPassword = loser.Login?.Password;
        if (winner.Login is null || string.IsNullOrEmpty(losingPassword)) return;
        if (string.Equals(winner.Login.Password, losingPassword, StringComparison.Ordinal)) return;

        AddHistory(winner, losingPassword, loser.Modified);
    }

    /// <summary>Union of password histories, ordered and de-duplicated, so both devices converge on the same list.</summary>
    private static void MergeHistory(ItemPayload target, ItemPayload other)
    {
        foreach (var entry in other.History)
        {
            if (target.History.Any(h => h.ChangedAt == entry.ChangedAt && string.Equals(h.Password, entry.Password, StringComparison.Ordinal)))
            {
                continue;
            }

            target.History.Add(entry);
        }

        if (target.History.Count > MaxHistoryEntries)
        {
            target.History = target.History
                .OrderByDescending(h => h.ChangedAt)
                .Take(MaxHistoryEntries)
                .OrderBy(h => h.ChangedAt)
                .ToList();
        }
    }

    private static void AddHistory(ItemPayload target, string password, HlcStamp at)
    {
        if (target.History.Any(h => h.ChangedAt == at && string.Equals(h.Password, password, StringComparison.Ordinal))) return;
        target.History.Add(new PasswordHistoryEntry { Password = password, ChangedAt = at });
        if (target.History.Count > MaxHistoryEntries)
        {
            target.History = target.History.OrderByDescending(h => h.ChangedAt).Take(MaxHistoryEntries)
                .OrderBy(h => h.ChangedAt).ToList();
        }
    }
}
