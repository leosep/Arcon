# 04 — Sync Specification

## 1. Principles
- Providers are **dumb blob stores**. They never see keys, plaintext, titles, or item counts.
- Local copy is authoritative for offline use. Sync is eventual.
- Everything pulled from the cloud is **untrusted until authenticated** (AEAD + manifest chain).
- Least privilege: app-folder scopes only; never whole-drive access.

## 2. Provider interface (Sync project)
```csharp
public interface ISyncProvider
{
    string Id { get; }                       // "onedrive", "gdrive", "dropbox", "webdav", "icloud", "s3"
    Task<AuthState> AuthenticateAsync(CancellationToken ct);      // OAuth2 + PKCE
    Task SignOutAsync(CancellationToken ct);                      // revoke token + delete local token
    Task<RemoteFileInfo?> GetInfoAsync(string path, CancellationToken ct);   // etag/revision/size/modified
    Task<Stream> DownloadAsync(string path, CancellationToken ct);
    Task<UploadResult> UploadAsync(string path, Stream data, string? ifMatchEtag, CancellationToken ct); // optimistic concurrency
    Task DeleteAsync(string path, CancellationToken ct);
    Task<IReadOnlyList<RemoteFileInfo>> ListAsync(string prefix, CancellationToken ct);
}
```
All providers must support conditional writes (ETag / revision / `If-Match`) or emulate with read-verify-write + retry.

## 3. Providers (priority order)
| Provider | API | Scope (least privilege) | Notes |
|---|---|---|---|
| OneDrive | Microsoft Graph, MSAL or raw OAuth PKCE | `Files.ReadWrite.AppFolder`, `offline_access` | `/drive/special/approot` |
| Google Drive | Drive v3 | `https://www.googleapis.com/auth/drive.appdata` | `appDataFolder`; mobile: use Google-recommended native flow; desktop: loopback PKCE |
| Dropbox | Dropbox API v2 | App-folder app type, `files.content.write/read` | PKCE, short-lived tokens + refresh |
| WebDAV / Nextcloud | WebDAV | user creds/app password | HTTPS only, ETag |
| iCloud Drive | iOS/macOS file coordination | app container | Apple platforms only |
| S3-compatible (B2, R2, MinIO) | S3 API | scoped key | SigV4, bucket-level key |
| Box, pCloud | REST | app folder | later |
Each provider = own class in `Arcon.Sync.Providers.*` + contract tests against a fake server.
Developer must register OAuth apps (client ids) — document steps in docs/OAUTH-SETUP.md (agent creates it). Client ids are
public values (PKCE, no client secret in the app). NEVER embed client secrets.

## 4. Remote layout
```
/Arcon/<vault_id>/vault.arc          full container (header + manifest + index + items)   [MVP: single-file]
/Arcon/<vault_id>/changes/<device_id>-<seq>.arcc   (v2: encrypted change journals, reduces conflicts)
```
File names carry no meaning (use vault_id random hex). No plaintext names like "passwords".
These paths are **relative to the provider's app folder**, not to the drive root: with the least-privilege scopes in §3
(`Files.ReadWrite.AppFolder`, `drive.appdata`, Dropbox "App folder") the app cannot see or address anything outside it.
The OneDrive provider maps `/Arcon/<id>/vault.arc` onto `…/me/drive/special/approot:/Arcon/<id>/vault.arc`.

## 5. Sync algorithm (MVP, single-file with item-level merge)
1. `GetInfo` remote. If etag unchanged since last sync and no local changes -> done.
2. Download remote container to memory/temp-encrypted stream. Verify header (magic, version, KDF floors), authenticate
   wrapped_vk with current VK, verify manifest AEAD + hash chain + revision >= last_seen. Else fail closed.
3. Three-way merge by item_id using Hybrid Logical Clock (HLC): newest `modified_hlc` wins per item;
   tombstone wins if its HLC is newer than the item's; ties broken by device_id lexicographic. Never merge inside an item
   payload automatically except for append-only fields (history); if both sides edited the same item within a window, keep
   winner and store the loser as a history entry + flag "conflict" in UI (what exactly is preserved: ADR 0010).
4. Produce new manifest (revision+1, prev_hash). Write local atomically, then upload with `If-Match` etag.
   On 412/conflict -> re-download and repeat (max 5, exponential backoff + jitter).
5. Update `last_seen_revision` in secure storage.
Multiple providers: treat each as a replica; after merge push to all; verify each by re-download hash on schedule.

Notes on the limits of step 5 (implemented in roadmap 4.3):

* Rollback protection starts from the first sync this device *verified*. On a first sync, or after the state file was
  deleted, the newest remote revision is accepted and remembered without anything to compare it against, so that case
  rests on the user confirming the cloud copy is theirs; the keystore protecting the state file does not by itself prove
  the remote is the latest. From then on a replay is refused (`RollbackDetectedException`).
* A remote container whose header hash differs from the local one has been re-keyed (master-password change, Secret Key
  or Vault Key rotation, docs/03 §2). It is **refused**, not merged, with `VaultReKeyedException`. Recovering needs the
  explicit `SyncEngine.ReplaceRemoteWithLocalAsync` (`If-Match`, resets the rollback marker) after the user confirmed
  which copy to keep.
* `Retry-After` is **not** honoured: a 429 or a 5xx becomes `SyncNetworkException` and the step-4 policy applies (at most
  five attempts, exponential backoff with CSPRNG jitter), which is bounded and cannot be used by a provider to stall the
  app indefinitely. If honouring the header becomes desirable, `SyncNetworkException` needs to carry a suggested delay and
  the engine must still cap it (roadmap 4.7).

## 6. Triggers
On unlock, on item save (debounced 3 s), periodic when foreground (5 min), manual "Sync now", on network regained.
Mobile background sync best-effort (WorkManager / BGTaskScheduler). Never block UI; show status + last error.

## 7. Data-breach drills (must be automated tests)
- Attacker downloads vault.arc: without Secret Key, test that unlock fails even with correct master password.
- Attacker flips/truncates/reorders bytes: client detects and refuses.
- Attacker replays older vault: RollbackDetected.
- Attacker swaps records from another vault: AAD mismatch fails.
- Provider token revoked mid-sync: graceful failure, no local corruption.

## 8. Privacy
Only these network calls: chosen provider endpoints (+ OAuth), optional HIBP range API. No custom backend.
