# 08 — Manual QA (release gate)

Automated tests never cover installers, focus order, screen readers, the real clipboard, real disk failures or "does it
*feel* right". This document is the human pass that runs **before every build handed to another person**: a fresh Windows
box, a throwaway profile, real clicking, and a recorded result for every case.

Rules:

1. Run it on the artefacts you are actually shipping (`artifacts/`), not on `dotnet run`.
2. Use a **throwaway profile** (see §2). Never type a real password into a QA build.
3. Every case has an ID and a severity. **P0 = release blocker** (security or data loss), **P1 = core flow**, **P2 = polish**.
   A release ships only when every P0 and P1 is PASS; a FAIL anywhere must be written down with a link to an issue.
4. Record results in `docs/qa/<date>-<version>.md` (template in §9); the pass driven by `scripts/qa-checklist.ps1`
   writes `docs/qa/<date>-<version>-manual.md`, which is that record. Screenshots go in
   `docs/screenshots/qa-<version>/`.
5. Anything you cannot exercise on this machine (Android, macOS, iOS) is recorded as `NOT-RUN` with the reason, never as PASS.

Sections marked *(now)* apply to what is implemented today; *(when X lands)* applies to phases still on
[docs/06-ROADMAP.md](06-ROADMAP.md) and becomes mandatory once that phase ships.

---

## 1. Severity map

| Severity | Meaning | Examples |
|---|---|---|
| P0 | Data loss, secret exposure, wrong crypto, install/uninstall damaging user data | plaintext on disk, wrong password opens the vault, uninstaller deletes `%APPDATA%`, silent integrity failure |
| P1 | Core flow broken or misleading | cannot save an item, clipboard never clears, auto-lock does not lock, misleading security text |
| P2 | Polish | clipping at 150 % DPI, untranslated string, awkward tab order |

---

## 2. Environment and data hygiene

```powershell
# 1. Build the artefacts you will test (self-contained, no .NET needed on the target).
powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1

# 2. Throwaway profile: never let QA touch your real vault.
$qa = Join-Path $env:TEMP ('arcon-qa-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $qa | Out-Null
$env:ARCON_HOME = $qa        # Arcon uses this as its data root instead of %APPDATA%\Arcon
```

`ARCON_HOME` (new) exists so QA, the smoke script and portable installs can be isolated. Unset it to go back to
`%APPDATA%\Arcon`. Never ship a build that ignores it.

Clean-up after the pass: close Arcon, then `Remove-Item -Recurse -Force $qa` and `Remove-Item Env:ARCON_HOME`.

Hardware/OS matrix, minimum: Windows 10 22H2 and Windows 11 (both x64), 1366×768 at 100 % and 1920×1080 at 150 %,
light and dark theme. Optional but valuable: a VM with 4 GB RAM and a slow disk.

---

## 3. A — Install, upgrade, uninstall *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| A1 | P0 | Run `Arcon-Setup-<ver>-win-x64.exe` as a standard user (no admin) | Installs into `%LOCALAPPDATA%\Programs\Arcon`, no UAC prompt, Start-menu shortcut appears |
| A2 | P1 | SmartScreen appears on first run | Warning is shown (build is unsigned) and "More info → Run anyway" works; document it, do not hide it |
| A3 | P1 | Launch the installed app | Window opens < 3 s on SSD, icon in the title bar and taskbar, title "Arcon" |
| A4 | P1 | Settings → Apps & features → Arcon → Uninstall | Uninstaller removes the program folder and the Start-menu shortcut; `%APPDATA%\Arcon` (or `ARCON_HOME`) is **untouched** |
| A5 | P0 | Unzip the portable build into a folder with a space and a non-ASCII character (`C:\Users\Test\Mis programas\Arcon`), run `Arcon.exe` | Starts and can create a vault there; no missing-DLL crash |
| A6 | P1 | Install version N over version N-1 with an existing vault | New version opens the existing vault with the same master password + Secret Key; no data change |
| A7 | P1 | Run two instances at once | Second instance either focuses the first or opens read-only; it must not corrupt the vault (no lost items after both close) |
| A8 | P2 | Add/Remove Programs entry | Name, version, publisher and icon are correct; the product name reads exactly `Arcon` (no accent) |

## 4. B — First run, vault creation, Emergency Kit *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| B1 | P1 | Fresh profile, first launch | Setup screen appears, no unlock screen, no error |
| B2 | P1 | Master password `abc` | Refused with a clear reason; Create stays disabled/explains the minimum (12 chars + strength gate) |
| B3 | P1 | Long passphrase (`correct horse battery staple 42`) | Accepted, strength meter reads strong, shows entropy in bits |
| B4 | P1 | "Suggest a passphrase" | Generates a 6-word passphrase, fills both fields, copies to clipboard and says so |
| B5 | P0 | Create the vault with the Secret Key enabled, then read `%ARCON_HOME%\vault\vault.arc` in a hex viewer | No readable title, password, folder or Secret Key text anywhere in the file |
| B6 | P1 | Secret Key screen | Key shows as `A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`, vault id and Argon2id parameters are visible, the key is selectable |
| B7 | P1 | "Save the Emergency Kit…" → pick Downloads | HTML file written, opens in the browser, contains the Secret Key, vault id, date and instructions, and does **not** contain the master password |
| B8 | P1 | Restart the app | Unlock screen, vault id/epoch shown, no Secret Key on screen anymore |
| B9 | P0 | Create a second vault with the Secret Key **disabled** (warning path) | Vault opens with master password only; the UI states the weaker protection explicitly |
| B10 | P2 | Create a vault in a folder with no write permission | Clear, non-scary error; no half-written vault file left behind |

## 5. C — Unlock, wrong credentials, lock *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| C1 | P0 | Correct master password + correct Secret Key | Vault opens, items are there |
| C2 | P0 | Correct password, wrong Secret Key | Refused; the vault stays locked; the error does not reveal which part was wrong in a way that helps an attacker beyond "credentials are incorrect" (it may name the Secret Key field, never the password value) |
| C3 | P1 | Wrong password, correct Secret Key | Refused, error mentions incorrect credentials, retry possible without restart |
| C4 | P1 | Secret Key typed in lower case, without dashes, with spaces | Accepted (normalisation) and documented |
| C5 | P1 | Unlock, then "Lock now" | Immediate lock: decrypted items gone from the screen, keys zeroed, clipboard cleared, unlock required |
| C6 | P1 | Unlock, wait for the idle auto-lock (default 1 min) | Locks itself; status line explains why |
| C7 | P1 | Unlock, press keys/move the mouse continuously | Does not lock while the user is active (activity monitor works) |
| C8 | P1 | Lock, close the window, reopen | Starts locked; no item titles visible in any window title |
| C9 | P2 | Unlock with the vault file renamed/missing | Clear "vault not found" state, no crash, no stack trace |
| C10 | P0 | Settings → Quick unlock with the master password; lock; press "Quick unlock"; approve the Windows Hello prompt | Vault opens; no master password typed; `vault\quick-unlock.json` exists and `%ARCON_HOME%` contains no plaintext Vault Key (spot-check with a hex editor) |
| C11 | P0 | On the unlock screen, cancel the Hello prompt, then fail it 5 times | Each cancel returns to the password fields with an explanatory message; the 5th failure deletes the wrap and the device key, hides the button, and the master password still opens the vault |
| C12 | P1 | Enable quick unlock, restart Windows, reopen Arcon | No quick-unlock button (the master password is required after a reboot); "Quick unlock" can be enabled again afterwards |
| C13 | P1 | Enable quick unlock, change the master password, lock | Quick unlock is off (deleted, not merely expired); enabling it again asks for the new password |
| C14 | P1 | Copy a saved `vault\quick-unlock.json` from another vault/epoch into `%ARCON_HOME%\vault`, then launch | "different vault or key generation" notice, the file is deleted, the vault stays locked until the master password is entered |
| C15 | P2 | Delete `%ARCON_HOME%\device-key.dat`, then press Quick unlock | Refused and the wrap is deleted (the device key is gone); the master password still works. Screenshot the message for the release notes |

## 6. D — Items: create, read, update, delete *(now)*

Cover **all six types**: Login, Secure note, Card, Identity, API key, Wi-Fi.

| ID | Sev | Steps | Expected |
|---|---|---|---|
| D1 | P1 | Create one item of each type with every field filled | Saves, appears in the list, every field round-trips after lock/unlock |
| D2 | P1 | Search for a title, a username, a URL, a tag | Filters correctly; searching note bodies or passwords returns nothing (search stays on non-secret metadata) |
| D3 | P1 | Filters: All, Favorites, each type, Trash | Each filter shows exactly its subset; "All items" excludes trashed items |
| D4 | P1 | Mark favorite, unmark | Star state persists after restart |
| D5 | P1 | Move an item to Trash, then open Trash and Restore | Item disappears from the main list and comes back intact from Trash |
| D6 | P1 | Edit an item, change the password, save, lock, unlock | New password persists; the old one is not shown anywhere |
| D7 | P1 | Very long values (1 MB note, 4 000-char URL list, emoji, CJK, RTL text) | Saves, displays without corruption or crash; the list stays responsive |
| D8 | P2 | 5 000 items in the vault | List scrolls smoothly, search < 200 ms per keystroke, unlock < 2 s (see §12) |
| D9 | P1 | Cancel an edit after changing fields | Nothing is saved; reopening shows the previous values |
| D10 | P2 | Duplicate titles, duplicate usernames | Allowed, distinguishable in the list, no overwrite |

## 7. E — Clipboard, TOTP, generator *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| E1 | P0 | Copy a password, then paste into Notepad after the timeout (default 20 s) | Clipboard is empty (or the app's own placeholder), never the password |
| E2 | P1 | Copy a password, lock the vault immediately, paste | Clipboard is empty right after locking |
| E3 | P1 | Copy username, URL, TOTP, CVV, API secret | Each copies the right value and each one is cleared after the timeout |
| E4 | P1 | Show/hide a password with the eye/Show button | Toggles masking only; the value never appears in the window title or a tooltip |
| E5 | P1 | Compare an item's TOTP code with a phone authenticator at the same moment | Same 6 digits, countdown resets at 30 s, code rolls over correctly |
| E6 | P1 | Paste an `otpauth://totp/...` URI as the TOTP secret | Accepted, code generated; a malformed secret shows a clear error, never a crash |
| E7 | P1 | Generator: 20 passwords | Uses the full selected alphabet, no obvious pattern, copies to clipboard |
| E8 | P1 | Generator: passphrase, 6 words | Words come from the EFF list, are spelled correctly, separator/numbers/capitalisation behave as selected |
| E9 | P2 | Generate with every option off | Either refuses or explains; never emits one-character or empty passwords |

## 8. F — Settings, import/export, language *(now)*

Test data for the dashboard cases: import `docs/qa/fixtures/arcon-qa-audit-mixed.json`,
`arcon-qa-audit-clean.json` and `arcon-qa-notes-only.json` (see the README next to them for the exact numbers each one
must produce). No import carries a creation date, so for the "older than a year" half of F13 move the Windows clock 13
months forward; the README explains it. The three files are asserted by `tests/Arcon.Core.Tests/QaFixtureTests.cs`.

| ID | Sev | Steps | Expected |
|---|---|---|---|
| F1 | P0 | Change master password (correct current password) | Succeeds; old password no longer unlocks; all items intact; Secret Key requirement preserved as chosen |
| F2 | P1 | Change master password with a wrong current password | Refused, vault stays usable, nothing re-wrapped |
| F3 | P1 | Change master password to a weak one | Blocked by the same strength gate as setup |
| F4 | P1 | Auto-lock slider/values | Takes effect immediately and persists after restart (0 = never, documented as less safe) |
| F5 | P1 | Clipboard timeout change | New value applies to the next copy and persists |
| F6 | P1 | Export encrypted copy | Writes the container bytes; opening the file in a text editor shows no plaintext; status message says "Encrypted copy saved" |
| F7 | P1 | Import a Bitwarden JSON export (logins + notes + folders + TOTP) | Items, folders, TOTP and URLs arrive correctly; unsupported types are reported, not silently dropped |
| F8 | P1 | Import a CSV with quoted commas, embedded newlines and `""` escapes | Values parse exactly; a malformed file fails with a clear message and imports nothing |
| F9 | P1 | Import the same file twice | Documented behaviour: either duplicates are kept (stated) or skipped (stated); never crashes |
| F10 | P1 | Switch language English → Español → English | Whole UI switches immediately (no restart), survives a restart, no mixed-language screen |
| F11 | P2 | "System" language option | Follows Windows language at next start |
| F12 | P1 | Emergency Kit re-export from Settings | Same content as at creation, current date, still no master password |
| F13 | P0 | Security dashboard (§"Password health") with a vault containing a weak, a reused and a >1-year-old password | Each section lists the affected items with their type; the counts match the list lengths; "Open item" jumps to that item's detail in the vault list |
| F14 | P1 | Fix a weak/reused password, return to Settings → Password health → "Check again" | The finding disappears; the summary and counts update; nothing is shown as broken after it was fixed |
| F15 | P1 | Healthy vault (all strong, distinct, recently changed) | Positive "nothing to fix" state, not an empty panel |
| F16 | P1 | Vault with only secure notes (no passwords) | States that there is nothing to audit — it must not claim the vault is clean |
| F17 | P1 | Read the "Breached passwords" line | Says the check is not implemented yet (HIBP is opt-in, roadmap 6.4); it must never show a number, and never `0` |
| F18 | P0 | Leave Settings → Password health open and grep the profile/`%TEMP%` for the audited passwords | No hits: the audit is in-memory only, never persisted or logged |

## 9. G — Failure modes and integrity *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| G1 | P0 | Flip one byte in the middle of `vault.arc`, start the app | Refuses to open with a tamper/corrupt error; no item decrypted; the original file is not overwritten |
| G2 | P0 | Replace `vault.arc` with an older copy (rollback) | `RollbackDetected` style refusal, explaining that an older version was found; no silent merge |
| G3 | P0 | Copy a `vault.arc` from another vault over this one | Refused (AAD/vault id mismatch); nothing from the other vault appears |
| G4 | P1 | Truncate `vault.arc` to half its size | Clear corrupt-file error, app stays usable after restoring a backup |
| G5 | P1 | Kill the process (Task Manager) while saving an item, reopen | Vault opens; either the new item or the previous state is present, never a half-written vault; a `.bak` is usable |
| G6 | P1 | Delete `vault.meta` | App warns that local protection metadata is missing and asks for confirmation before continuing; it does not silently trust a replayed file |
| G7 | P1 | Fill the disk (or point `ARCON_HOME` at a full/read-only volume) and save | Error surfaced; the previous vault file stays valid |
| G8 | P2 | Set the system clock backwards/forwards, then save | No crash; no secret written; timestamps/HLC keep working |

## 10. H — Privacy and "no leaks" *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| H1 | P0 | After the whole pass, search the profile and `%TEMP%` for a known test password and title (`Select-String -Pattern '<test-pw>' -Path <dir> -Recurse`) | No hits anywhere: vault, backups, settings, logs, temp, crash dumps |
| H2 | P0 | Watch the app with Resource Monitor (or `Get-NetTCPConnection -OwningProcess <pid>`) while unlocking, saving, importing | Zero outbound connections (no telemetry, no update check, no HIBP) |
| H3 | P1 | Check `%ARCON_HOME%` file list | Only the documented files: `vault\vault.arc`, `vault\vault.meta`, `vault\vault.arc.bak-N`, `settings.json`. No `*.log`, no plaintext temp |
| H4 | P1 | Check `settings.json` content | Non-secret only (no password, no key, no token) |
| H5 | P1 | Trigger an error (wrong password, corrupt vault) and read the message | No stack trace, no file paths with the user name, no secret material |
| H6 | P2 | Windows Event Viewer / Application log after a crash-level failure | No vault content in event messages |

## 11. I — Accessibility, layout, i18n *(now)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| I1 | P1 | Keyboard only: Tab through setup, unlock, vault list, editor, settings | Logical order, every control reachable, focus visible, no trap; Enter submits the primary action |
| I2 | P1 | Esc in the editor | Cancels the edit (documented behaviour) without saving |
| I3 | P1 | Narrator on the unlock and vault screens | Fields, buttons and the item list are announced with names; a masked password is not read out |
| I4 | P1 | 150 % and 200 % display scaling, 1366×768 | Nothing clipped or overlapping; the window remains usable; primary buttons reachable |
| I5 | P1 | Light and dark theme | Contrast is readable everywhere (AA), no white-on-white or black-on-black text |
| I6 | P1 | Window resized to the minimum size and maximised | Layout holds; no horizontal scrollbar on the main lists; long titles ellipsise |
| I7 | P2 | Very long translated strings (Spanish is ~20 % longer) | Buttons and labels do not clip (test with Español) |
| I8 | P2 | Right-to-left text inside a field | Displays correctly inside the field; the app itself stays LTR |

## 12. J — Performance *(now)*

Measure with a stopwatch, three runs, take the worst.

| ID | Sev | Steps | Expected |
|---|---|---|---|
| J1 | P1 | Cold unlock with Argon2id as calibrated (measure "Unlock → vault visible") | < 1.5 s on the dev machine; record the KDF parameters |
| J2 | P1 | Startup from a cold start to the unlock screen | < 3 s |
| J3 | P1 | Vault with 5 000 items: unlock and first list render | < 2 s |
| J4 | P2 | Typing in search with 5 000 items | No visible lag (< 200 ms per keystroke) |
| J5 | P2 | Save an item in a 5 000-item vault | < 500 ms, status message confirms |
| J6 | P2 | Memory after lock | Working set drops; no growth over 10 lock/unlock cycles (leak check) |

## 13. K — Platform heads *(when available)*

| ID | Sev | Platform | Expected |
|---|---|---|---|
| K1 | P0 | Android | Keystore-backed quick unlock; `FLAG_SECURE` blocks screenshots and recents preview; clipboard clears while backgrounded; app locks on background and on screen lock |
| K2 | P0 | Android | Manual file sync: export/import the encrypted vault through the system picker; imported vault opens with the same credentials |
| K3 | P1 | Android | Responsive layout at 360 dp width, huge font setting, system dark theme |
| K4 | P0 | iOS | Face ID/Touch ID quick unlock with Keychain (non-exportable), privacy blur in the app switcher, pasteboard expiry |
| K5 | P0 | macOS | Keychain-backed protection, LocalAuthentication quick unlock, no plaintext temp files |
| K6 | P1 | macOS/iOS | App builds and launches from the CI artefact, not from a developer machine |
| K7 | P0 | Any | Android/iOS builds are *not* published as "verified" until K1/K4/K5 pass on a real device |

## 14. L — Cloud sync *(when Phase 4 lands)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| L1 | P0 | Connect OneDrive / Google Drive / Dropbox with the documented OAuth app | Consent screen shows only the app-folder scope; tokens land in DPAPI/Keystore only, never in `settings.json` |
| L2 | P0 | Inspect the provider's app folder | Only `vault.arc` (opaque bytes); no readable titles, item count or device names |
| L3 | P0 | Two devices edit different items offline, then sync | Both edits survive; a same-item conflict keeps the newest, flags the conflict, keeps the loser as history |
| L4 | P0 | Upload an older vault into the cloud folder, then sync | Rollback detected and refused; the newer local vault is not overwritten |
| L5 | P1 | Revoke the token in the provider's web UI mid-sync | Clear "reconnect" error, no corrupted local vault, retry works after re-auth |
| L6 | P1 | Airplane mode / offline edits | Everything stays usable; sync resumes on reconnect; status line is honest about "not synced" |
| L7 | P1 | Two providers configured | Both receive the same vault; a failure of one does not lose data on the other |

## 15. M — Browser extension *(when Phase 2B lands)*

| ID | Sev | Steps | Expected |
|---|---|---|---|
| M1 | P0 | Install the extension, unlock the vault, fill a login on the real site | Fills only after an explicit user gesture; the code is never handed to a page that did not ask |
| M2 | P0 | Visit a look-alike domain (`github.co`, `gíthub.com`, IDN homograph) | Warning shown, no silent fill |
| M3 | P0 | Page in an iframe / cross-origin frame tries to request credentials | Refused |
| M4 | P1 | "Save this login" flow | Item appears in the vault; no plaintext passes through the extension's storage |
| M5 | P1 | Vault locked, extension popup opened | Asks to unlock in the app; the extension itself never unlocks or stores keys |

## 16. Result recording

Copy this table into `docs/qa/<date>-<version>.md` and fill it:

```markdown
# QA <version> — <date> — <tester>

Build: artifacts/Arcon-Setup-<ver>-win-x64.exe (sha256 …) · OS: Windows 11 23H2 · DPI: 150 % · Theme: dark

| ID | Result | Notes / issue link |
|---|---|---|
| A1 | PASS | |
| B5 | PASS | hexdump finds no title/password |
...

Summary: P0 PASS/PASS · P1 34/35 (one FAIL → issue #123) · P2 4 PASS, 2 NOT-RUN
Release decision: BLOCKED until #123 is fixed.
```

`NOT-RUN` is allowed only for platforms/features that are not part of this release; state why.

---

## 17. Automating the boring half

`scripts/qa-smoke.ps1` runs the mechanical checks of this document (build, tests, vulnerable packages, isolated-profile
launch, no-plaintext scan, no outbound network, optional installer install/uninstall). It is a **filter**, not a
replacement: everything that needs eyes, ears or a real site stays manual.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1
powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1 -Installer   # also install/uninstall smoke
```

`scripts/qa-checklist.ps1` drives the manual pass itself. It parses the case tables of this document (single source of
truth), starts a throwaway `ARCON_HOME`, prints one case at a time and records exactly what the tester answers. It
cannot pass a case on its own.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Launch                 # all desktop sections, app started
powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Sections A,B,C,G,H    # a subset
powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -IncludeP2             # also the polish cases
powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -NonInteractive        # pre-create the record as NOT-RUN
```

Per case: `p` = PASS, `f` = FAIL (asks for a one-line reason, ideally an issue link), `s` = skip = NOT-RUN (asks why),
`q` = stop the pass (the rest is recorded NOT-RUN). The record goes to `docs/qa/<date>-<version>-manual.md` with the
build SHA-256 and the computed decision; the script exits 2 while any included P0/P1 is not PASS. Sections K–M are
refused on purpose: they need a device, a browser or a cloud account and are recorded by hand.

The automated `qa-smoke.ps1` record and the manual record are separate files on purpose: a PASS on a mechanism is not a
PASS on a human judgement, and the two must never be conflated in `docs/qa/`.
