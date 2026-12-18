# QA fixtures — password health (docs/08 §8, cases F7 and F13–F18)

Synthetic Bitwarden JSON exports, one per scenario of the security dashboard. **They contain no real secrets**: every
password is a well-known test string or plainly fake (`123456`), and every host is `*.example.com`. Import them only
into the throwaway `ARCON_HOME` profile of a QA pass, never into a vault you care about.

How: **Settings → Import**, pick the file. The app detects the format from the content. Afterwards delete the file, as
the import screen asks.

| File | Items | What the dashboard must show |
|---|---|---|
| `arcon-qa-audit-mixed.json` | 8 (5 logins, 1 card, 1 note, 1 identity) | **Weak:** `QA Weak`, `QA Visa card`. **Reused:** the three `QA Shared *` (one password, 3 items). **Old:** empty while the clock is real. **Audited:** 6 |
| `arcon-qa-audit-clean.json` | 4 (3 logins, 1 note) | Nothing to fix (F15). **Audited:** 3 |
| `arcon-qa-notes-only.json` | 3 (2 notes, 1 identity) | "Nothing to audit", **not** "clean" (F16). **Audited:** 0 |

The mixed fixture also carries one folder (`QA`), one favorite, a TOTP secret (`JBSWY3DPEHPK3PXP`) and a hidden custom
field on `QA Shared A` (it must arrive with its real value, still marked hidden), so **F7** (Bitwarden import fidelity) is covered by the same file.

## The "old password" case (F13)

No import carries a creation date, so an imported item is always "created now" and can never be old. To exercise the
`Old` finding honestly, **move the Windows clock 13 months forward**, reopen Arcon, and open Settings → Password health.
The five logins (`QA Weak`, `QA Shared A/B/C`, `QA Distinct`) then appear as old; the card must not, because a card
number cannot be rotated. Move the clock back afterwards and the findings disappear again — the audit never invents a
date, and a stamp in the future is treated as "unknown".

This is the same clock handling case G8 exercises; the QA profile is disposable, so the shifted stamps are safe.

## Why a card number shows up as weak

`PasswordAudit` reports a stored secret that fails the strength floor, and for a card that secret is the number. The
exclusion applies to **age** only (a card number can never be "rotated"), which is pinned by
`PasswordAuditTests.Evaluate_DoesNotCallACardNumberAnOldPassword`. This is why the clean fixture has no card: any card
makes a vault "not clean" by design.

## CSV quoting (F8, F9)

| File | What it exercises |
|---|---|
| `arcon-qa-csv-quoted.csv` | 4 rows + 1 reported skip: a quoted comma in the title, a password with a comma and a doubled quote (`p,a""ss,word`), an embedded newline in notes, `type=note` (body, not notes field), `type=card` (number comes from the password column), unicode title/URL/username/notes, and a row with no title/username/URL that must be skipped with a message |
| `arcon-qa-csv-broken.csv` | An unterminated quoted field: the import must fail with a clear message and add **nothing** |

Expected result of importing the quoted file: 4 items, one warning (the skipped row), `1 item(s)` in the status message.
Import it **twice** for F9: the vault ends with 8 items, because imports never de-duplicate and never overwrite
(docs/00 §3.1).

## Keeping these files honest

`tests/Arcon.Core.Tests/QaFixtureTests.cs` and `QaCsvFixtureTests.cs` import these exact files and assert every number
above, including the clock-shifted `Old` set and each awkward CSV field. If a fixture or the audit changes, the test
fails instead of a tester discovering the mismatch in the middle of a manual pass.
