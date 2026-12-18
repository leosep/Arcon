# ADR 0011 — Quick unlock: a multi-targeted desktop head, DPAPI device key and the Windows Hello prompt

Status: Accepted (2026-12-10)

## Context

docs/00 §3.2 requires an optional "quick unlock" (biometric / device-credential) that never weakens the vault, and
docs/03 §6 fixes the mechanism: a **random 32-byte quick-unlock key (QK)** lives in a hardware/OS facility; the Vault Key
is stored only as `AES-256-GCM(QK, VK)` in app-private storage. The policy is in docs/00 §3.2: master password again
after reboot, 5 failed attempts, 7 days (configurable), biometric-enrolment change, Secret Key change/rotation.

Constraints that shaped this ADR:

* The shared `Arcon.App` project must stay platform-free (AGENTS.md layering: no `Windows.*`, no DPAPI, no P/Invoke).
* Windows Hello's presence check (`Windows.Security.Credentials.UI.UserConsentVerifier`) is WinRT and is only projected
  into a **`net10.0-windows10.0.19041.0`** build. The plain `net10.0` build has no such types.
* The desktop head is built on Windows, and must keep compiling for macOS/Linux (docs/07, docs/KNOWN-UNVERIFIED.md).
* `scripts/qa-smoke.ps1` launches `src/Arcon.Desktop/bin/Debug/net10.0/Arcon.exe`, so the plain target cannot disappear.

## Decision

| Area | Choice |
|---|---|
| Abstractions | `IKeystore`, `IBiometricAuth` and `IBootSession` in `Arcon.Core.Abstractions` (async, `CancellationToken`, no UI types) with `Null*` implementations. `Arcon.App` reads them from `App.Keystore` / `App.BiometricAuth`, set by the head, exactly like `LocalSecretProtector`. |
| Targeting | `Arcon.Desktop` multi-targets `net10.0;net10.0-windows10.0.19041.0`. WinRT code is inside `#if WINDOWS`; the plain target (and every non-Windows OS) reports "unavailable" so quick unlock is hidden instead of degraded. `<EnableWindowsTargeting>true</EnableWindowsTargeting>` lets a macOS agent restore/compile the Windows target. |
| Installer | `scripts/build-installer.ps1` publishes `-f net10.0-windows10.0.19041.0` (a multi-targeted project cannot take `-o` without `-f`). Shipping the plain target would silently disable Hello in the release build, so the flag is not optional. |
| Device key | `DpapiKeystore`: 32 random bytes from `RandomNumberGenerator`, protected with `ProtectedData.Protect(..., DataProtectionScope.CurrentUser)` and app entropy `"arc/quickunlock-key/v1"`, stored in `%ARCON_HOME%\device-key.dat`. Corrupt/foreign/tampered files make every operation throw or return "unavailable" — never a guessed key. |
| Wrap | `AES-256-GCM` with a fresh 96-bit nonce from the BCL `AesGcm` (same primitive as the vault, docs/03 §1). AAD = `"arc/quickunlock/v1" ‖ vault_id (16B) ‖ epoch (u32 LE)`, so a wrap cannot be transplanted to another vault or key generation even if the state file is copied. |
| Prompt | `WindowsHelloBiometricAuth`: `UserConsentVerifier.CheckAvailabilityAsync` gates the affordance; `RequestVerificationAsync(reason)` returns Verified / Cancelled / Failed / Unavailable. Cancelling is not counted as a failed attempt; `RetriesExhausted`, `DeviceBusy` and unknown results are. No prompt text is produced in the head: the caller passes the localized reason. |
| Enrolment tag | Windows Hello does not expose which biometrics are enrolled, so `GetEnrollmentTagAsync` returns `null` there and the enrolment-change rule is only enforceable on Android/iOS (their heads do not exist yet). Documented as a residual risk. |
| Reboot | `IBootSession` (`SystemBootSession` on `Environment.TickCount64`) writes the boot id into the state file; a different id deletes the wrap (ids within 30 s count as the same boot, ADR 0014). Best effort: the value can only be wrong in the "ask for the password unnecessarily" direction. |
| State file | `%ARCON_HOME%\vault\quick-unlock.json`: version, vault id, epoch, enrolment tag, boot id, created/expiry, failed attempts and the base64 wrapped VK. **No secret and no key material**: it is useless without the DPAPI key file, and both are deleted together. Overwritten before deletion (best effort) like the other local caches. |
| Feature gate | Enabling requires the master password (and Secret Key) again: `VaultRepository.VerifyCredentials` derives the KEK and unwraps the VK without decrypting a single item, so a shoulder-surfer with an unlocked session cannot silently plant a bypass. Disabling, a password/Secret Key change, 5 failures, expiry, reboot, a foreign vault/epoch or a failed AEAD all delete the wrap **and** the device key. |
| Fail closed | `QuickUnlockService.UnlockAsync` has no fallback: any `KeystoreException`, tampered blob or failed container AEAD wipes the state and throws `QuickUnlockException`; the UI shows the reason and keeps the master password fields. |

## Why not the alternatives

1. **`PasswordVault` / Windows Credential Locker** — stores the secret as a credential string; a string secret cannot be
   zeroed, is visible to credential-manager tooling and is not bound to an AAD. Rejected.
2. **Windows Hello key credentials (`KeyCredentialManager`)** — the proper hardware-bound option, but it needs MSIX
   package identity (or a native registration dance) and the current distribution is an unsigned portable zip / Inno
   Setup per-user install (ADR 0007). Could replace the DPAPI keystore later behind the same `IKeystore`, and the wrap
   format would not change.
3. **Single-targeting the desktop head to Windows** — breaks the macOS/Linux build contract and requires a second head
   project just to keep them compiling.
4. **Storing the wrapped VK in `settings.json`** — settings are non-secret by contract (qa-smoke S8) and are exported /
   backed up by users. Rejected.

## Consequences

* The quick-unlock code path is **`// UNVERIFIED-ON-DEVICE`** on this machine: the WinRT code compiles, but no
  Hello-enrolled hardware was available. `docs/08-MANUAL-QA.md` C10–C15 is the acceptance pass.
* DPAPI binds the device key to the Windows user, not to a TPM. Malware running as the same user can unprotect the key
  and unwrap the VK without the Hello prompt; the master password remains the real secret and the convenience layer
  never touches the cloud. Stated plainly in the Settings hint and the release notes.
* Every future keystore (Android Keystore, iOS/macOS Keychain) plugs in behind `IKeystore`; nothing in `Arcon.App`
  changes, and the AAD/wrap format stays versioned by the `arc/quickunlock/v1` label.
* Shipping a plain `net10.0` build by accident is a real risk: the installer script names the Windows target and the
  release checklist must confirm the Hello button appears on a real machine (C10).
