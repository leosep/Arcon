# Known unverified

Agent: list every platform-specific code path here that could not be run locally. Format: file — what — how to verify.

## Not verified on a real device (developer has Windows + Android only)

| File | What | How to verify |
|---|---|---|
| `src/Arcon.App/Services/AvaloniaClipboardService.cs` | Clipboard clear-after-timeout. Verified on Windows only. On Android/iOS clearing must work while the app is backgrounded, and the clipboard may be marked "sensitive" (Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE`). | Android: copy a password, background the app, paste after the timeout. iOS: same plus paste-permission prompt behaviour. |
| `src/Arcon.App/Services/AvaloniaFileDialogService.cs` | Save picker for the Emergency Kit. Uses Avalonia's `IStorageProvider`; Android/iOS need the platform document picker and may require `READ/WRITE` storage scopes. | Android: export the kit to Downloads and open it in a browser. iOS: export to Files. |
| `src/Arcon.Desktop/Platform/DpapiLocalSecretProtector.cs` | DPAPI protection of the local rollback marker (Windows only). On non-Windows platforms the app currently uses `NullLocalSecretProtector`, so a local attacker who can edit `vault.meta` can make a replay look "never seen before". The vault itself still fails closed on any tampering. | macOS: implement Keychain-backed protector. Linux: libsecret. Android: Keystore. Tracked as roadmap 2.6/3.2. |
| `src/Arcon.Desktop/Program.cs` | Windows/macOS/Linux desktop head; only Windows has ever been launched. | macOS: `dotnet build src/Arcon.Desktop -c Release` on CI (job commented until Phase 5) and run on a borrowed Mac. |
| `src/Arcon.Android` | **Compiles, never run on a device.** With the `android` workload installed in the user-local .NET SDK (10.0.405) and Android SDK platform 36 (installed with `dotnet build -t:InstallAndroidDependencies`), `dotnet build src/Arcon.Android` produces `com.arcon.passwordmanager-Signed.apk` (18.3 MB, debug). It has never been installed or started on hardware. Not a solution member (ADR 0004). Keystore, BiometricPrompt, FLAG_SECURE, the responsive phone layout, autofill and background lock are pending. `ApplicationIcon` must stay unset: MSBuild would emit a Win32 icon resource and fail with CS7065. | Connect the phone (`adb devices`), `dotnet build src/Arcon.Android -t:Install` or `adb install -r <apk>`, then run the pass in `docs/08-MANUAL-QA.md` §13. Roadmap 3.1–3.5. |
| SkiaSharp on Android 16 | Build emits `XA0141`: `libSkiaSharp.so` from `SkiaSharp.NativeAssets.Android` 2.88.9 is not built for 16 KB page sizes, which Android 16 (API 36) requires for new apps. Harmless today; blocks Play submission once the target SDK is 36+ with 16 KB page enforcement. | Watch for a SkiaSharp/Avalonia update with 16 KB-aligned natives, then rebuild and check the warning is gone (roadmap 3.4). |
| iOS head | Does not exist yet (ADR 0004). Keychain, LocalAuthentication, credential provider, privacy screen pending. | Roadmap 5.2. |
| `.github/workflows/ci.yml` | Removed. There is no CI: nothing is built or published automatically (ADR 0007). The local gates are `dotnet build`, `dotnet test`, `dotnet list package --vulnerable` and an installer install/uninstall smoke test. | Run the four commands before shipping a build. |
| `src/Arcon.App/Views/*.axaml` | Layout verified only at desktop sizes in a headless test (views construct and bind). Phone-sized responsive layout (docs/00 §4) is not implemented yet. | Phase 3.1: run on an Android phone, check the 200/300/* grid collapses. |
| `src/Arcon.App/Localization/TrExtension.cs` | The localized text of every view is a `Binding` created in code against `Localizer.Instance["Key"]` (ADR 0008). Verified on Windows and in headless Avalonia only; Avalonia's reflection-style path binding and the Spanish labels have not been exercised on an AOT iOS build or a small phone screen. | iOS head (roadmap 5.2): open every screen, switch to Español, confirm no `[Key]` text, no truncated labels and no binding errors in the log. Android: same with a 360 dp wide window. |
| `src/Arcon.App/Localization/es.json` | Spanish copy is natural neutral Spanish written by the agent, not reviewed by a native speaker; long strings (Settings hints, Emergency Kit) may wrap differently than the English layout. | Native review before release; check the Settings screen and the printed Emergency Kit in Español. |
| Argon2id calibration (`KdfCalibrator`) | Target 650 ms measured on this dev machine with the desktop baseline (256 MiB). Mobile defaults (64 MiB, p=2) are untested. | Roadmap 3.4: measure unlock time on the target phone, keep ≥ floors. |

## Verified

* Core crypto/vault/merge/import/URL matching: 126 tests (RFC 5869, NIST GCM, independently recomputed Argon2id vectors, tamper matrix).
* Storage: 14 tests (round-trip, replay/rollback, tamper, plaintext-leak scan over every file in the vault folder).
* App: 24 headless Avalonia tests (setup → save → lock → unlock, missing Secret Key, search scope, master password change,
  every XAML view loads, localization contract: en/es key-set equality, key coverage for C# and XAML, no hardcoded view
  text, culture switch re-reads the UI, Emergency Kit in both languages).
* Manual smoke run of `Arcon.Desktop` on Windows 10: starts, shows setup screen, no crash.
* Windows packaging (ADR 0007): `scripts/build-installer.ps1` produced a 44.8 MB portable zip and a 33.7 MB setup; the
  published build starts from a clean folder, a silent per-user install (`/VERYSILENT /DIR=…`) succeeds, the installed
  `Arcon.exe` starts, and the uninstaller removes the program folder while leaving `%APPDATA%\Arcon` intact.
* Icon (`src/Arcon.App/Assets/arcon.ico`): embedded in `Arcon.exe`, the setup executable and the window (asserted in the
  headless test `MainWindow_HasBrandingAndAShellViewModel`).
