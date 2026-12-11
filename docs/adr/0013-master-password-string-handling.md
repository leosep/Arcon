# ADR 0013 — The master password lives in a `string` in the UI, never in Core

Status: Accepted (2026-12-11)

## Context

AGENTS.md rule 3 and docs/02 T13 ask for the master password to live in `byte[]`/`Span<byte>`/`SecureBuffer` and to be
zeroed after use, and to avoid `string` for it. In a .NET desktop app that goal collides with the framework:

* Avalonia binds a `TextBox` to a `string` property. There is no `char[]`/`Span` binding, and no way to ask the text
  stack to hand out a zeroable buffer. The characters also pass through the input stack (IME, clipboard paste, the
  accessibility bridge) before the app sees them.
* `string.Normalize(NormalizationForm.FormKD)` — required by docs/03 §2 (NFKD) before the Argon2id input is built —
  only accepts and returns `string`. NFKD cannot be implemented on a `Span<char>` without a full Unicode table of our
  own, which would be custom crypto-adjacent code (AGENTS.md rule 1 forbids that kind of invention) and a large
  correctness risk (UAX #15 has open questions that the BCL already answers).

So *some* immutable copy of the master password exists during unlock and during create/change-password. It cannot be
zeroed; it becomes garbage and is collected later.

## Decision

| Question | Decision |
|---|---|
| Where may the password exist as a `string`? | Only in `Arcon.App` view model fields (`UnlockViewModel`, `SetupViewModel`, `SettingsViewModel`) and in `VaultCrypto.EncodeMasterPassword`, which takes `ReadOnlySpan<char>`, makes one transient NFKD copy, converts it to UTF-8 bytes and lets the copy go out of scope in the same method. |
| Where must it **not** exist? | `Arcon.Core` APIs (`ReadOnlySpan<char>`/`ReadOnlyMemory<char>` only), `Arcon.Storage`, `Arcon.Sync`, settings, logs, exceptions, crash reports, clipboard history, `ToString()` of any model. |
| Lifetime in the UI | The field is cleared (`= string.Empty`) as soon as the attempt finishes: after success, and after a **rejected** password (unlock, change password, quick-unlock enrolment), plus on lock and on navigation away. `Auto-lock` therefore clears it too. |
| Verification | No secret appears in log/format/interpolation contexts (grep gate, `src/` has zero logging calls); `VaultService` accepts `string` only at the boundary and immediately converts to `ReadOnlyMemory<char>`; headless tests assert the unlock view model field is empty after a rejected attempt, after a successful unlock, and after vault creation. |
| Residual risk | A memory dump or a swap file taken while the user is typing can contain the password. Same class of risk as the OS input stack itself (docs/02 T13, out of scope: fully compromised OS). Documented, not hidden. |
| Future work | If Avalonia ships a zeroable text input, or the platform secure-input API becomes usable, revisit this ADR (roadmap 3.3/5.2 already touch the mobile input paths). |

## Consequences

* Core keeps a clean, testable contract (`Span<char>` in, `SecureBuffer` keys out) and never stores the password.
* The residual immutable copy is documented once, here, instead of being rediscovered in each review of the UI layer.
* docs/02 §6 ("no `string` master password") is satisfied in the sense that matters — no secret is *stored*, logged or
  persisted as a `string` — and the unavoidable transient copy is an accepted, bounded exception.
