# ADR 0010 — What a per-item merge conflict preserves

Status: Accepted (2026-12-10)

## Context

docs/04 §5 step 3 says that when both sides edited the same item, the newest HLC wins, the loser is kept "as a history
entry", and the conflict is flagged in the UI. The implementation (`Arcon.Core.Merge.MergeEngine`) keeps the winner's
payload, appends the loser's **password** (with the loser's `Modified` stamp) to the winner's password history, unions the
two histories and caps the list at 10 entries. It does not deep-copy the whole losing payload.

`SyncOutcome` used to report conflicts only as a count, so a UI could not say *which* items diverged.

## Decision

1. A same-item conflict preserves the losing **password value and timestamp** in the item's bounded password history.
   Other losing fields (username, URLs, notes, TOTP secret, tags) are not copied.
2. The conflict is surfaced per item through `SyncConflictInfo(ItemId, Title)` in `SyncOutcome.Conflicts` (previously an
   `int`). Titles are secret (docs/02 §1): consumers may show them in the in-memory UI, but must never log, persist or
   transmit them.

## Why not copy the whole losing payload

* History is capped (10 entries) and password-sized; storing full payloads would either break the cap or grow the item
  without bound on every conflict.
* A losing payload is stale by definition: copying its other fields into "history" would offer the user a mix of old and
  new values with no way to tell which is which, and would leak extra copies of TOTP seeds and notes.
* The password is the field whose loss is unrecoverable for the user (other fields are visible and easy to re-enter), and
  it is what the existing history/conflict UI is designed around.

This is a documented deviation from the literal "store the loser as a history entry" in docs/04 §5; the per-item flag
required there *is* implemented, now with item id and title.

## Consequences

* A user who lost an edited username/URL/note to a conflict must re-enter it; the UI can show the conflict and open the
  item, but cannot offer the old value.
* If a richer "restore loser" feature is wanted later, it needs a separate, size-bounded conflict store (encrypted like
  the vault) — not a change to item history.
* Tests assert the losing password is in history and that `SyncConflictInfo` carries the right id and title
  (`tests/Arcon.Sync.Tests/SyncEngineTests.cs`).
