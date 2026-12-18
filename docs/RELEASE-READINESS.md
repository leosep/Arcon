# Release readiness — Windows desktop 1.0

Status: **NOT READY** (2026-12-11). Everything a machine can check is green; the human pass and two platform code paths are
not.

This page answers one question: *can we hand this build to a stranger?* It is the living summary of the gates in
[docs/02 §6](02-SECURITY-THREAT-MODEL.md), [docs/07](07-TESTING-AND-CI.md) and [docs/08](08-MANUAL-QA.md). Update it whenever a
gate changes; a stale green here is worse than a red.

## 1. Automated gates (must be green on the exact commit being released)

```powershell
$dn = "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe"   # the SDK 10 install; `dotnet` on PATH may be older
& $dn build Arcon.sln
& $dn test Arcon.sln
& $dn list Arcon.sln package --vulnerable --include-transitive
powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1 -Installer
```

| Gate | Last result | Evidence |
|---|---|---|
| Build, 0 warnings (warnings are errors) | PASS | `dotnet build Arcon.sln`, 2026-12-11 |
| Tests (Core / Storage / Sync / App) | PASS | see [docs/qa/2026-12-11-0.9.1.md](qa/2026-12-11-0.9.1.md) |
| Vulnerable packages (incl. transitive) | PASS | `dotnet list package --vulnerable --include-transitive`: no advisories |
| Isolated-profile launch, no outbound network, only expected files on disk | PASS | `scripts/qa-smoke.ps1` S4–S7 |
| Silent install → start → uninstall, `ARCON_HOME` survives | PASS | `scripts/qa-smoke.ps1 -Installer` S9 |
| Android head compiles (APK produced) | PASS (build only) | `dotnet build src/Arcon.Android -c Release`; never installed |

## 2. Security checklist (docs/02 §6)

| Item | Status | Notes |
|---|---|---|
| Primitives and parameters match docs/03; RFC/NIST vectors pass | **DONE** | RFC 5869 HKDF, NIST AES-256-GCM, Argon2id vectors recomputed independently, RFC 6238 TOTP |
| No `Random`, no secrets in logs, no `string` master password | **DONE with ADR** | grep-clean: no `System.Random`, no `Console`/`Debug`/`Trace` writes and zero logging calls in `src/`. The UI keeps the master password in a `string` while typing (Avalonia binding + NFKD); the transient copy is documented in [ADR 0013](adr/0013-master-password-string-handling.md), and the field is now cleared on a rejected attempt as well as on success |
| Every lock/Dispose path zeroes keys | **DONE** | `SecureBuffer` tests assert zeroed buffers; lock drops the `UnlockedVault` |
| Tampering any byte ⇒ open fails; truncated/old ⇒ rollback/corrupt | **DONE** | Tamper matrix + replay tests (Core/Storage). Manual G1–G4 still pending |
| Cloud tokens only in OS secure storage | **DONE for Windows** | DPAPI token store + on-disk plaintext scan; Android/iOS stores do not exist yet (those heads are not shipped) |
| OAuth: PKCE S256, `state` validated, loopback redirect, least privilege | **DONE (no live provider yet)** | RFC 7636 vector, single-use state/verifier, 127.0.0.1-only listener with deadlines (ADR 0009) |
| No plaintext in temp, backups or crash dumps | **DONE** | Storage test scans every file in the vault folder; smoke script scans the isolated profile |
| Clipboard expiry per platform; FLAG_SECURE on Android | **WINDOWS ONLY** | Mobile implementations are roadmap 3.3/5.2; not verified |
| Package audit clean, SBOM generated | **DONE** | Audit clean; SPDX 2.2 SBOM for the shipped payload by `scripts\make-sbom.ps1` (Microsoft `sbom-tool` 4.1.13, `-bc src` so test-only packages stay out): 84 packages, 234 files, and the `Arcon.exe` checksum in the SBOM is asserted against the file on disk. The Android head is a `src/` project, so its packages are in the graph too; release notes say so |
| Fuzz/property tests for parsers, merge, envelope | **DONE** | FsCheck properties over CSV/Bitwarden/TOTP/vault-header parsers, plus the existing merge/HLC properties; found and fixed two real defects (empty TOTP secret, one-character secret) |
| Signed release artefacts, reproducible build notes | **EXCEPTION** | Unsigned by [ADR 0012](adr/0012-release-signing.md); SHA-256 published with each build; no reproducibility check run yet |

## 3. Blockers for 1.0 (desktop, local-only)

0. **The published 0.9.0 and 0.9.1 builds can lock users out.** Changing the master password replaces the Secret Key
   without showing it ([ADR 0014](adr/0014-failed-writes-and-secret-key-on-password-change.md)). Fixed in the source on
   2026-12-18; a new build must replace those downloads, and their release notes need a warning.
1. **The manual pass has never been run.** `docs/08-MANUAL-QA.md` requires every P0 and P1 to PASS on the artefacts in
   `artifacts/`; `docs/qa/` has no completed pass. This is the single largest gap and it needs a human, not a script.
   The tooling for it exists: `scripts\qa-checklist.ps1` walks the 83 P0/P1 cases of §3–§12 in order, opens a throwaway
   `ARCON_HOME`, records PASS/FAIL/NOT-RUN per case and computes the release decision into
   `docs/qa/<date>-<version>-manual.md`. It only writes down what the tester answers; it never marks a case PASS.
2. **Windows Hello has never been shown.** The dev machine has no enrolled biometric/PIN, so cases C10–C15 are unrun and
   the whole `WindowsHelloBiometricAuth` path is `// UNVERIFIED-ON-DEVICE`.
3. **Windows Hello has never been shown, and the DPAPI key has not been copied across accounts.** `DpapiKeystore` and
   `DpapiLocalSecretProtector` now run against the real Windows DPAPI in 7 App tests (creation, wrap/unwrap, AAD, tamper,
   deletion), so the on-disk format is verified; what no test on this box can exercise is the OS prompt itself (no
   enrolled biometric/PIN, cases C10–C15 unrun) and a DPAPI blob copied to another Windows user (docs/08 C14/C15).
4. **A full docs/02 §6 security review pass** (roadmap 6.7) and a signed-build decision review. The SBOM part of 6.7 is
   done (`scripts\make-sbom.ps1`); the independent review is not.
5. **Cloud sync is not user-reachable.** The engine and the providers are not wired into the UI (roadmap 4.7), so the
   shipped app has no sync screen. That is consistent with "local-only 1.0", but it must be stated in the release notes,
   and 1.0 must not be announced as "syncs with OneDrive".

## 4. Not blockers for a Windows desktop 1.0, but must be in the release notes

* Android and iOS heads do not exist as shippable apps (build-only), the browser extension is roadmap 2.8–2.12, and HIBP
  is opt-in roadmap 6.4 — the security dashboard says "breached: not checked" instead of showing a number.
* macOS/Linux are built by nobody right now: no CI (ADR 0007) and no build has ever run on those platforms.
* The binaries are unsigned, so SmartScreen warns on first run (ADR 0012).
* There is no telemetry and no crash upload; a failure the user sees is all the diagnostics that exist.

## 5. What "ready" looks like

A release is ready when: §1 is green on the tagged commit, `docs/qa/<date>-<version>.md` records PASS for every P0 and P1
case on that build with a named tester and machine, §3 items 2–3 are closed on real hardware (or explicitly accepted as
release-note limitations by the product owner), and the artefact SHA-256 values are published next to the download.

To produce that record:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Launch
```

It prints each case from `docs/08-MANUAL-QA.md`, takes `p`/`f`/`s`/`q`, and writes
`docs/qa/<date>-<version>-manual.md` with the build SHA-256, the tester, the machine and the computed decision. Exit code
is 0 only when every included P0 and P1 is PASS.
