# 00 — Product Specification: Arcon

## 1. Vision
A password manager that is secure even if the user's storage (local disk or cloud drive) is fully breached.
Offline-first. Cloud is a dumb encrypted blob store. No server operated by us. No account. No telemetry.

## 2. Platforms
Windows (primary dev), macOS, Linux (bonus), Android, iOS. One C# codebase using Avalonia UI.
Min OS: Windows 10, macOS 12, Android 8 (API 26), iOS 15.

## 3. Functional requirements
### 3.1 Vault & items
- Multiple vaults per device (v1: 1 vault default, multi-vault in format from day one).
- Item types: Login (title, username, password, URLs, notes, TOTP secret, custom fields), Secure Note, Card, Identity,
  API Key/Secret, WiFi, plus Attachments (v2, size-limited, encrypted).
- Folders/tags, favorites, search (in-memory over decrypted metadata only), sort, trash with 30-day retention, item history
  (last N password versions), password strength meter, duplicate/reused/weak report.
- Password & passphrase generator (CSPRNG, configurable, EFF wordlist).
- TOTP (RFC 6238) generator with copy and countdown.
- Import: Bitwarden JSON, KeePass KDBX (read), 1Password 1pux, Chrome/Firefox/Edge CSV, generic CSV.
  Importing never overwrites an existing item and never de-duplicates: importing the same file twice keeps both copies,
  and the result message states how many items arrived. Import never carries the file's creation dates, so every imported
  item is "created now" (which is why a password-health "old password" cannot come from an import).
  Export: encrypted Arcon backup (default), plain CSV/JSON only after re-auth + loud warning.
- Optional HIBP Pwned Passwords check via k-anonymity (only first 5 SHA-1 hex chars leave the device), opt-in.

### 3.2 Unlock & session
- Master password (min 12 chars, zxcvbn-style strength gate) + optional **Secret Key** (128-bit, device-held; see 03).
- Biometric / device-credential quick unlock (Android BiometricPrompt+Keystore, iOS/macOS Keychain+LocalAuthentication,
  Windows Hello/DPAPI). Quick unlock requires master password again after: reboot, N failed attempts, 7 days (configurable),
  biometric enrollment change.
- Auto-lock: on timeout (default 1 min), on app background (mobile), on screen lock, on sleep.
- Clipboard auto-clear (default 20 s), marked sensitive. Screenshot/recents blocking on mobile (FLAG_SECURE, iOS blur).
- Brute-force throttling for quick unlock; master-password attempts are naturally slowed by Argon2id.

### 3.3 Storage modes
- **Local only** (default): encrypted vault file in app-private storage + rolling encrypted local backups.
- **Cloud sync** (opt-in per vault): providers OneDrive, Google Drive, Dropbox (MVP); WebDAV/Nextcloud, iCloud Drive,
  Box, pCloud, S3-compatible (later). Multiple providers at once = redundancy (write to all, read newest verified).
- **Manual file sync**: export/import the encrypted vault file (works with any drive without OAuth).
- Offline edits always work; sync is eventual with deterministic conflict resolution (see 04).

### 3.4 Security features users see
- Security dashboard: weak/reused/old/breached passwords, vault integrity status, last sync, provider health.
- Emergency Kit PDF (contains Secret Key, vault id, instructions; user prints/stores offline).
- Change master password (re-wrap only, no re-encrypt of items), rotate Secret Key (full re-wrap + re-sync),
  rotate vault key (re-encrypt all).
- Device list & "forget cloud connection" / revoke tokens.
- Panic: wipe local data.

### 3.5 Autofill
Android AutofillService, iOS Credential Provider Extension, desktop browser extension for Chrome, Edge, Brave, Firefox
(and other Chromium browsers) over native messaging. Design, protocol and anti-phishing rules: `docs/adr/0006-browser-integration.md`.

## 4. Non-functional
- Cold unlock < 1.5 s on mid-range phone (Argon2id params calibrated, with floor in 03).
- Vault 5,000 items opens < 2 s; sync diff-based for items, not full re-download when avoidable.
- Fully functional offline. Accessible (screen readers, scalable fonts, contrast AA). i18n: en + es first.
- Dark/light theme. Responsive layout (phone / tablet / desktop).
- No crashes leak secrets. Crash reports are local only, scrubbed.

## 5. Non-goals (v1)
Own cloud/server, browser extension, team sharing/organizations, passkeys storage (planned v2), enterprise SSO.

## 6. Success criteria
- All crypto test vectors pass; security review checklist (docs/02 §6) fully green.
- A stolen vault file + stolen cloud account cannot be brute-forced offline without the Secret Key.
- Round-trip sync Windows<->Android passes conflict tests; macOS/iOS builds green in CI.
