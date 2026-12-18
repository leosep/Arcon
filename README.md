# Arcon

A zero-knowledge, offline-first password manager in C# / .NET 10 with Avalonia UI (Windows, macOS, Linux, Android, iOS from
one codebase). Cloud sync is optional and always end-to-end encrypted: providers only ever store opaque ciphertext.

> Status: **pre-release (0.9.1)**. Core crypto, the vault format, local storage, the Windows desktop app, en/es
> localization, the security dashboard, import/export and the quick-unlock path are implemented and tested. The sync
> engine (OAuth PKCE, merge by HLC, breach drills) and the **OneDrive provider** are built and covered by contract tests
> against a fake Microsoft Graph, but no Entra app is registered yet and the sync screen is not wired into the UI, so
> this build is local-only. The Android/iOS heads and the browser extension are not built yet, and the real Windows Hello
> prompt has never been exercised on a device. Release status per gate:
> [docs/RELEASE-READINESS.md](docs/RELEASE-READINESS.md). See [docs/06-ROADMAP.md](docs/06-ROADMAP.md) and
> [docs/KNOWN-UNVERIFIED.md](docs/KNOWN-UNVERIFIED.md).

> **Known defect in 0.9.0 and 0.9.1, fixed in the source but not released yet:** do not change the master password in
> those builds. It replaces the Secret Key without showing the new one, and the vault cannot be opened again. Recovery
> from a backup: [ADR 0014](docs/adr/0014-failed-writes-and-secret-key-on-password-change.md).

## Download

Every build is produced locally on a Windows machine (there is no CI) and attached to a GitHub release:

**https://github.com/leosep/Arcon/releases/latest**

| Platform | File | What it is |
|---|---|---|
| Windows 10/11 x64 | `Arcon-Setup-0.9.1-win-x64.exe` | Per-user installer: no admin rights, Start-menu shortcut, uninstaller |
| Windows 10/11 x64 | `Arcon-0.9.1-win-x64.zip` | Portable: unzip anywhere and run `Arcon.exe` |
| macOS, Linux, Android, iOS | — | **Not available yet.** Android is roadmap 3.x, macOS/iOS 5.x; they cannot be built on this machine |

Both Windows files are self-contained (no .NET runtime needed) and unsigned, so SmartScreen warns on first run: choose
*More info* → *Run anyway*. The download size is ~37 MB (setup) and ~51 MB (portable) because they bundle the runtime.

Current builds are **pre-1.0 evaluation builds**: the automated gates are green, but the manual QA pass in
[docs/08-MANUAL-QA.md](docs/08-MANUAL-QA.md) has not been executed yet, so read
[docs/RELEASE-READINESS.md](docs/RELEASE-READINESS.md) before trusting real passwords to them.

## Screenshots

Rendered from the real views by `tools/Arcon.Screenshots` (headless Avalonia with the Skia backend): the tool creates a
vault, fills it with sample items, encrypts it, unlocks it and deletes it again, so the data and the Secret Key shown
below are not real.

<p align="center">
  <img src="docs/screenshots/01-setup.png" alt="Create your vault" width="820">
  <br><sub>First run: master password with a live strength meter and the optional Secret Key.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/02-secret-key.png" alt="Secret Key" width="820">
  <br><sub>The Secret Key is shown once, with the Emergency Kit button and the calibrated Argon2id parameters.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/03-unlock.png" alt="Unlock" width="820">
  <br><sub>Unlock with the master password and the Secret Key; the header shows the vault id, epoch and KDF.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/04-vault.png" alt="Vault" width="820">
  <br><sub>The unlocked vault: filters, search, masked password, live TOTP code and notes.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/05-editor.png" alt="Item editor" width="820">
  <br><sub>Editing an item: folders, tags, URL list and TOTP secret.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/06-generator.png" alt="Password generator" width="820">
  <br><sub>Password and passphrase generator, seeded from the OS CSPRNG.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/07-settings.png" alt="Settings" width="820">
  <br><sub>Settings: security summary, auto-lock, clipboard expiry and master password change.</sub>
</p>

The capture tool is not part of `Arcon.sln` (it is only needed when the UI changes):
`dotnet run --project tools/Arcon.Screenshots -- docs/screenshots`.

## Security model in one paragraph

The master password is stretched with Argon2id and combined with a 128-bit device-held Secret Key (two-secret key
derivation), so a stolen vault file plus a stolen cloud account still cannot be brute-forced offline: the Secret Key never
leaves your devices and is never uploaded. Vault keys are wrapped with AES-256-GCM, every item gets its own HKDF subkey, and
AAD binds each record to its vault, epoch, type and item id. Titles and metadata are encrypted too. A monotonic revision
plus a manifest hash chain detects tampering and replays (rollback). There is no server, no account, no telemetry and no
recovery escrow — if the master password and the Secret Key are both lost, the data is gone (hence the Emergency Kit).

## Repository layout

| Path | Contents |
|---|---|
| `docs/00`–`07` | Product spec, architecture, threat model, crypto/vault format, sync spec, UX, roadmap, testing |
| `docs/adr/` | Architecture decisions (Avalonia, crypto library, header hashing/AAD, mobile heads, Emergency Kit, browser integration, packaging) |
| `src/Arcon.Core` | Crypto, vault format, models, merge engine, generator, TOTP. No UI, no IO, no platform APIs |
| `src/Arcon.Storage` | Atomic file store, vault repository, rolling backups, rollback metadata |
| `src/Arcon.App` | Avalonia shared UI: views, view models, services, theme |
| `src/Arcon.Sync` | Sync engine, merge-by-HLC, OAuth PKCE, the provider contract and the OneDrive provider (fake-Graph tests only) |
| `src/Arcon.Desktop` | Windows/macOS/Linux head (DPAPI metadata protection, DPAPI quick-unlock key, Windows Hello prompt) |
| `tests/` | Core (184), Storage (22), Sync (132) and headless App (62) tests |
| `tools/Arcon.Screenshots` | Renders the README screenshots from the real views (headless Avalonia + Skia, not in the solution) |
| `installer/arcon.iss` | Inno Setup script for the per-user Windows installer |
| `scripts/build-installer.ps1` | Local build of the portable zip and the installer (no CI/CD) |
| `scripts/make-sbom.ps1` | SPDX 2.2 SBOM of the published payload (release step 6 of docs/07) |
| `scripts/qa-smoke.ps1` | Automated smoke gates, optionally including the install → start → uninstall cycle |
| `scripts/qa-checklist.ps1` | Drives the manual pass (docs/08), writes `docs/qa/<date>-<version>-manual.md`, exits 2 on a blocker |
| `scripts/make-icon.ps1` | Regenerates `src/Arcon.App/Assets/arcon.ico` (window, `Arcon.exe`, installer) |
| `docs/qa/fixtures/` | Synthetic import files for the manual import and password-health cases (asserted by tests) |

## Build and run (Windows)

Requirements: .NET 10 SDK (pinned by `global.json`).

```powershell
dotnet build Arcon.sln
dotnet test Arcon.sln
dotnet run --project src/Arcon.Desktop
```

On first launch Arcon shows the **setup** screen: choose a master password (minimum 12 characters and a strength gate),
optionally keep the Secret Key requirement (recommended), then save the **Emergency Kit** — the only place the Secret Key is
displayed. The vault lives in `%APPDATA%\Arcon\vault\vault.arc` with a protected `vault.meta` (rollback marker, device id) and
up to five rolling encrypted backups (`vault.arc.bak-1…5`). Settings are non-secret JSON in `%APPDATA%\Arcon\settings.json`.

There is no plaintext on disk: the vault file, the backups and the metadata contain only ciphertext and ids, and a test
asks every file in the folder not to contain test item titles, notes or passwords.

## Windows installer (built locally — there is no CI/CD release pipeline)

One script produces both installers. They are **self-contained** (the target machine does not need .NET) and
**per-user** (no administrator rights, no services, nothing outside `%LOCALAPPDATA%` and one `HKCU` uninstall entry).

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1
```

| Artefact | Path | What it is |
|---|---|---|
| `Arcon-Setup-<version>-win-x64.exe` | `artifacts/` | Inno Setup 6 installer: Start-menu shortcut, optional desktop icon, uninstaller, installs to `%LOCALAPPDATA%\Programs\Arcon` |
| `Arcon-<version>-win-x64.zip` | `artifacts/` | Portable build: unzip anywhere and run `Arcon.exe` |

Portable only (no Inno Setup needed):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1 -SkipInstaller
```

The release also carries an SPDX 2.2 SBOM of the published payload, generated from it (not from the source tree alone):

```powershell
dotnet tool install --global Microsoft.Sbom.DotNetTool --version 4.1.13   # once, pinned in .config/dotnet-tools.json
powershell -ExecutionPolicy Bypass -File scripts\make-sbom.ps1
```

It writes `artifacts/sbom/_manifest/spdx_2.2/manifest.spdx.json`, lists every shipping project under `src/` (tests are
excluded on purpose) and fails if the `Arcon.exe` checksum it records does not match the file on disk.

Requirements: the .NET 10 SDK pinned by `global.json`, and [Inno Setup 6](https://jrsoftware.org/isdl.php) for the `.exe`
(`-SkipInstaller` skips it). The first run downloads the .NET runtime packs; every cache, package and scratch file is kept
under `artifacts/.cache`, so the build never fills the system drive and can be deleted at any time.

Good to know:

* **Your vault survives an uninstall.** Browsing data lives in `%APPDATA%\Arcon` and the installer/uninstaller never touches
  it. To delete everything (irreversible without the Secret Key and the master password) remove that folder yourself.
* The same icon (`src/Arcon.App/Assets/arcon.ico`, regenerated by `scripts/make-icon.ps1`) is used by the window, the
  shortcuts, `Arcon.exe` and `Add/Remove Programs`.
* The binaries are **not code-signed**: Windows SmartScreen shows "Windows protected your PC" on first run — choose
  *More info* → *Run anyway*. Signing needs a code-signing certificate and is a manual, documented step.
* `artifacts/` is git-ignored on purpose: no binaries in the repository and no release workflow.

## Daily use

* Create logins, secure notes, cards, identities, API keys and Wi-Fi entries; folder, tags, favorites, search over titles,
  usernames, URLs and tags only (never over decrypted bodies).
* CSPRNG password/passphrase generator (EFF large wordlist) and RFC 6238 TOTP codes with a countdown.
* Copy password/username/TOTP to the clipboard with automatic clearing (default 20 s).
* Auto-lock after inactivity (default 1 minute) and on demand; locking zeroes the derived keys and drops the decrypted
  document.
* Change the master password (re-wraps the vault key, no item re-encryption), regenerate the Emergency Kit, inspect backups.
* Switch the interface between English and Spanish in Settings (or follow the operating system); the change applies at once
  and is remembered on this device. Core error text is mapped by exception type, so no English leaks into a Spanish screen.

## Tests

```powershell
dotnet test Arcon.sln
```

* `Arcon.Core.Tests` — RFC 5869 HKDF, NIST AES-256-GCM, independently recomputed Argon2id vectors, Secret Key round-trip,
  2SKD hierarchy, master-password change, vault container golden files, byte-by-byte tamper matrix, generator/TOTP
  properties, HLC merge idempotence/commutativity, and FsCheck fuzz properties over every importer plus the vault header
  (any malformed file must fail closed with a `FormatException`/`ArconException`, never anything else).
* `Arcon.Storage.Tests` — round-trip, rolling backups, replay/rollback detection, tamper rejection, corrupt metadata,
  plaintext-leak scan, device-id stability.
* `Arcon.Sync.Tests` — PKCE/loopback OAuth, DPAPI token store with an on-disk plaintext scan, the single-file sync engine
  with the docs/04 §7 breach drills, and the OneDrive provider against a fake Graph/Entra server (token containment,
  refresh, `If-Match`/412, upload/download caps, pagination).
* `Arcon.App.Tests` — headless Avalonia: setup → save → lock → unlock, missing Secret Key, search scope, master password
  change, import (Bitwarden JSON + CSV), encrypted export, all XAML views load, and the localization contract (identical
  en/es key sets, every key used from C# or XAML exists, no hardcoded text in views, culture switching re-reads the UI).

This repository has **no CI**: there is no GitHub Actions workflow, nothing is built or published automatically. Before
handing out a build, run the local gates:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1 -Installer
```

That script builds, runs every test, audits packages, then starts the app in an isolated profile to check it opens, writes
only the expected files and makes no outbound connection, and finishes with a silent install → start → uninstall cycle.

## Manual QA

Automated tests do not see the installer wizard, the real clipboard, focus order, a screen reader, 150 % scaling or a
phone. [`docs/08-MANUAL-QA.md`](docs/08-MANUAL-QA.md) is the human release gate: numbered cases with a severity (P0 blocks
a release), expected results and a result template. Record every pass in `docs/qa/<date>-<version>.md`; `NOT-RUN` is an
honest result, PASS on a platform you never touched is not.

Both the smoke script and QA itself run against an isolated data root so they never touch a real vault:

```powershell
$env:ARCON_HOME = "$env:TEMP\arcon-qa"   # Arcon uses this instead of %APPDATA%\Arcon
```

## Honest limitations

* Not audited. Do not store critical real passwords in it yet.
* macOS/iOS have never been built or run here (Windows + Android only). Roads for that are in the roadmap and
  `docs/KNOWN-UNVERIFIED.md`.
* Cloud sync has no UI and no registered OAuth app yet: everything is tested against fakes, so treat 0.9.1 as local-only.
  The browser extension (Chrome/Edge/Brave/Firefox, see `docs/adr/0006-browser-integration.md`), mobile heads and
  passkeys are future phases.
* The binaries are unsigned (accepted by [ADR 0012](docs/adr/0012-release-signing.md)); an SPDX SBOM is generated from the
  published payload by `scripts/make-sbom.ps1`. [docs/RELEASE-READINESS.md](docs/RELEASE-READINESS.md) lists every gate
  that is still open.

