# ADR 0014 — Failed writes are undone, and a password change never replaces the Secret Key silently

Status: Accepted (2026-12-18)

## Context

A robustness audit found that changing the master password with "Keep requiring the Secret Key" ticked (the default)
generated a **new** Secret Key and discarded it without showing it. The vault then needed a key nobody had. Vaults
created without a Secret Key gained one the same way. The code released as 0.9.0 and 0.9.1 has this defect.

The same audit found failures that left memory and disk disagreeing: a save that failed kept the change on screen, so a
retry duplicated it, and several expected errors (locked file, mistyped Secret Key, busy clipboard) ended the app.

## Decision

| Area | Choice |
|---|---|
| Password change | `SecretKeyChange` replaces the old boolean: `Keep` (same key, or still none), `Remove`, `Rotate`. The app only uses `Keep` and `Remove`. `Rotate` returns the new key, and a caller must show it. No primitive, label, AAD or format changed (docs/03). |
| Order of a password change | The session accepts the new header only after the vault file was replaced. Before that point a failure keeps the old credentials everywhere; after it nothing reports a failure, because only the new credentials open the file. |
| Edits | `VaultService.ApplyAsync` runs change + save as one serialized step over a snapshot, and restores the snapshot when the save fails. Revisions are not rolled back: they only grow. |
| Creation | If the local record cannot be written, the new empty vault is deleted: its Secret Key was never shown. |
| Backups | A failed save does not rotate backups again, so retries cannot push out older good copies. |
| Locking during setup | While a new Secret Key is on screen, neither auto-lock nor "Lock now" applies. The vault is empty at that point; losing the only copy of the key would be worse. |
| HLC | Every unlock and merge observes the newest stamp in the document, so a wall clock that went back cannot make an edit look older than what it replaces. |
| Quick unlock after reboot | Boot ids within 30 s count as the same boot (amends ADR 0011). The id is wall clock minus uptime, so rounding and NTP move it. A reboot within that margin is not plausible: the id moves by at least the previous uptime. |
| `vault.meta` from another user or PC | Reported as its own error, with the manual way out. It is never ignored automatically: that record is the rollback protection. |
| Bitwarden hidden fields | Imported with their real value and marked hidden. The old placeholder destroyed data that the user was then told to delete at the source. |
| Clipboard | Cleared only while it still holds Arcon's value (compared by SHA-256), and also on exit. |

## Recovering a vault affected by the old behaviour

While a backup from before the password change exists (`vault.arc.bak-1` … `bak-5`; each save moves them by one):

1. Close Arcon and copy the whole vault folder somewhere safe.
2. Replace `vault.arc` with the backup made before the change, and delete `vault.meta`.
3. Unlock with the **old** master password and the **original** Secret Key.

Changes saved after that backup are lost. If Arcon is still unlocked after such a change, copy the items out first:
the open session is the only thing that can still read the newest data.

## Consequences

* docs/00 "rotate Secret Key" has Core support but still no screen. It needs one that shows the new Emergency Kit.
* A password-change failure that only affects the local record leaves the rollback marker one revision behind until the
  next unlock or save.
