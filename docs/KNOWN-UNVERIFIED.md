# Known unverified

Agent: list every platform-specific code path here that could not be run locally. Format: file — what — how to verify.

## Not verified on a real device (developer has Windows + Android only)

| File | What | How to verify |
|---|---|---|
| `src/Arcon.App/Services/AvaloniaClipboardService.cs` | Clipboard clear-after-timeout. Verified on Windows only. On Android/iOS clearing must work while the app is backgrounded, and the clipboard may be marked "sensitive" (Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE`). | Android: copy a password, background the app, paste after the timeout. iOS: same plus paste-permission prompt behaviour. |
| `src/Arcon.App/Services/AvaloniaFileDialogService.cs` | Save picker for the Emergency Kit. Uses Avalonia's `IStorageProvider`; Android/iOS need the platform document picker and may require `READ/WRITE` storage scopes. | Android: export the kit to Downloads and open it in a browser. iOS: export to Files. |
| `src/Arcon.Desktop/Platform/DpapiLocalSecretProtector.cs` | DPAPI protection of the local rollback marker (Windows only). On non-Windows platforms the app currently uses `NullLocalSecretProtector`, so a local attacker who can edit `vault.meta` can make a replay look "never seen before". The vault itself still fails closed on any tampering. | macOS: implement Keychain-backed protector. Linux: libsecret. Android: Keystore. Tracked as roadmap 2.6/3.2. |
| `src/Arcon.Desktop/Program.cs` | Windows/macOS/Linux desktop head; only Windows has ever been launched. | macOS: `dotnet build src/Arcon.Desktop -c Release` on CI (job commented until Phase 5) and run on a borrowed Mac. |
| `src/Arcon.Android` | **Scaffold only, never compiled**: the project, `MainActivity` (single-view host) and manifest exist, but the `android` workload is not installed for the .NET 10 SDK this repo pins, so `dotnet build` has never succeeded. Not a solution member (ADR 0004). Keystore, BiometricPrompt, FLAG_SECURE, autofill and background lock are all pending. | Install the workload: `dotnet workload install android`, then `dotnet build src/Arcon.Android -c Debug` and `dotnet publish -c Release -f net10.0-android`. Roadmap 3.1–3.5. |
| iOS head | Does not exist yet (ADR 0004). Keychain, LocalAuthentication, credential provider, privacy screen pending. | Roadmap 5.2. |
| `.github/workflows/ci.yml` | Removed. There is no CI: nothing is built or published automatically (ADR 0007). The local gates are `dotnet build`, `dotnet test`, `dotnet list package --vulnerable` and an installer install/uninstall smoke test. | Run the four commands before shipping a build. |
| `src/Arcon.App/Views/*.axaml` | Layout verified only at desktop sizes in a headless test (views construct and bind). Phone-sized responsive layout (docs/00 §4) is not implemented yet. | Phase 3.1: run on an Android phone, check the 200/300/* grid collapses. |
| Argon2id calibration (`KdfCalibrator`) | Target 650 ms measured on this dev machine with the desktop baseline (256 MiB). Mobile defaults (64 MiB, p=2) are untested. | Roadmap 3.4: measure unlock time on the target phone, keep ≥ floors. |
| `src/Arcon.Sync/OAuth/LoopbackOAuthListener.cs` | Desktop OAuth redirect listener: raw `TcpListener` on 127.0.0.1, end-to-end tested on Windows only (real `HttpClient`, wrong path, timeout, single use, oversized and malformed request heads, a client that connects and stalls). A firewall/AV that blocks an unlisted local port, or a browser that insists on `localhost` over IPv6, could break sign-in. | Run a desktop sign-in on macOS and Linux (roadmap 4.4+) and confirm the browser reaches `http://127.0.0.1:<port>/callback`; the listener answers `Cache-Control: no-store` and never echoes the code. |
| `src/Arcon.Sync/Storage/WindowsDpapiTokenStore.cs` | DPAPI (`CurrentUser`) refresh-token storage, Windows only; tests prove the on-disk file contains no plaintext token. The token directory inherits the user-profile ACL: an owner-only ACL is **recommended** but not created in code yet (a same-user process can still read the blobs, though DPAPI binds them to that user). Android Keystore and Apple Keychain stores do not exist yet, so those heads must use `NullTokenStore` (fails closed: no token is persisted). | After roadmap 3.2/5.2: sign in on the phone, kill the app, relaunch, confirm a silent refresh works and that no file under the app data folder contains the token. Before shipping a provider, create the directory with an owner-only ACL and re-run the plaintext scan. |
| `src/Arcon.Sync/Sync/SyncEngine.cs` | Sync engine verified only against the in-memory fake provider; no real provider (4.4–4.6), no background/mobile sync and no multi-provider redundancy yet. Mobile background triggers (WorkManager/BGTaskScheduler) are unimplemented. A real provider run must also exercise the two fail-closed paths that only have in-memory tests: saving an item while a sync is downloading must raise `LocalVaultChangedException` and leave the edit on disk, and a re-keyed remote must raise `VaultReKeyedException` until the user confirms `ReplaceRemoteWithLocalAsync`. | After 4.4: Windows↔Android round-trip on a real OneDrive account, including a 412 race, an offline edit and a manual restore of an older remote file (must raise `RollbackDetectedException`). |

## Verified

* Core crypto/vault/merge/import/URL matching: 126 tests (RFC 5869, NIST GCM, independently recomputed Argon2id vectors, tamper matrix).
* Storage: 14 tests (round-trip, replay/rollback, tamper, plaintext-leak scan over every file in the vault folder).
* Sync: 90 tests (RFC 7636 PKCE vector, state/PKCE single use, loopback listener end-to-end, DPAPI token store with an
  on-disk plaintext scan, docs/04 §5 engine behaviours and all §7 breach drills).
* App: 9 headless Avalonia tests (setup → save → lock → unlock, missing Secret Key, search scope, master password change,
  every XAML view loads).
* Manual smoke run of `Arcon.Desktop` on Windows 10: starts, shows setup screen, no crash.
* Windows packaging (ADR 0007): `scripts/build-installer.ps1` produced a 44.8 MB portable zip and a 33.7 MB setup; the
  published build starts from a clean folder, a silent per-user install (`/VERYSILENT /DIR=…`) succeeds, the installed
  `Arcon.exe` starts, and the uninstaller removes the program folder while leaving `%APPDATA%\Arcon` intact.
* Icon (`src/Arcon.App/Assets/arcon.ico`): embedded in `Arcon.exe`, the setup executable and the window (asserted in the
  headless test `MainWindow_HasBrandingAndAShellViewModel`).
