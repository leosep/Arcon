using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Core.Vault;

namespace Arcon.Core.Session;

/// <summary>
/// A decrypted vault held in memory while unlocked. Disposing it zeroes every key (docs/01 §5).
/// The document itself is plaintext in managed memory by design; the UI must drop it on lock.
/// </summary>
public sealed class UnlockedVault : IDisposable
{
    private bool _disposed;

    public UnlockedVault(VaultHeader header, VaultKeySet keys, VaultDocument document, HlcClock clock)
    {
        Header = header;
        Keys = keys;
        Document = document;
        Clock = clock;
    }

    public VaultHeader Header { get; private set; }

    public VaultKeySet Keys { get; private set; }

    public VaultDocument Document { get; private set; }

    public HlcClock Clock { get; }

    public string DeviceId => Clock.DeviceId;

    public bool IsDisposed => _disposed;

    /// <summary>Adds a new item with a fresh id and stamp; returns the stored payload.</summary>
    public ItemPayload AddItem(ItemPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ObjectDisposedException.ThrowIf(_disposed, this);
        payload.Id = VaultIds.NewItemId(Keys.CryptoProvider);
        payload.Created = payload.Created.IsZero ? Clock.Next() : payload.Created;
        payload.Modified = Clock.Next();
        Document.Items.Add(new VaultItem(payload));
        return payload;
    }

    /// <summary>Applies an edit by cloning the payload, bumping its HLC and keeping password history.</summary>
    public ItemPayload UpdateItem(string itemId, Action<ItemPayload> edit)
    {
        ArgumentNullException.ThrowIfNull(edit);
        ObjectDisposedException.ThrowIf(_disposed, this);
        var item = Document.Find(itemId) ?? throw new InvalidOperationException("The item no longer exists.");
        var updated = item.Payload.Clone();
        var previousPassword = updated.PrimarySecret();

        edit(updated);

        var newPassword = updated.PrimarySecret();
        if (!string.IsNullOrEmpty(previousPassword) && !string.Equals(previousPassword, newPassword, StringComparison.Ordinal))
        {
            updated.History.Add(new PasswordHistoryEntry { Password = previousPassword, ChangedAt = item.Payload.Modified });
            if (updated.History.Count > Merge.MergeEngine.MaxHistoryEntries)
            {
                updated.History.RemoveAt(0);
            }
        }

        updated.Created = item.Payload.Created.IsZero ? item.Payload.Modified : item.Payload.Created;
        updated.Modified = Clock.Next();
        item.Payload = updated;
        return updated;
    }

    /// <summary>Marks an item deleted (tombstone) so the deletion survives merges.</summary>
    public void DeleteItem(string itemId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var item = Document.Find(itemId) ?? throw new InvalidOperationException("The item no longer exists.");
        if (item.IsDeleted) return;
        item.Payload.Deleted = Clock.Next();
    }

    public void RestoreItem(string itemId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var item = Document.Find(itemId) ?? throw new InvalidOperationException("The item no longer exists.");
        if (!item.IsDeleted) return;
        item.Payload.Deleted = null;
        item.Payload.Modified = Clock.Next();
    }

    public void AcceptHeader(VaultHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        Header = header;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Keys.Dispose();
        Document.Items.Clear();
    }
}
