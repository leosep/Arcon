# 02 — Security & Threat Model

## 1. Assets
Item contents (passwords, notes, TOTP seeds), vault key, master password, Secret Key, OAuth refresh tokens, vault metadata
(item count, titles — treated as secret too: titles are encrypted).

## 2. Adversaries & mitigations
| # | Threat | Mitigation |
|---|--------|-----------|
| T1 | **Cloud provider breach / account takeover** (OneDrive/GDrive/Dropbox) — attacker gets the vault blob | E2EE; AEAD; Argon2id; **Secret Key (2SKD)** makes offline brute force infeasible even with weak master password; encrypted titles/metadata; app-folder scoped OAuth |
| T2 | Stolen device / local disk image | Vault file encrypted at rest; no plaintext temp/cache; OS full-disk encryption recommended; quick-unlock key hardware-bound |
| T3 | Offline brute force of master password | Argon2id (high cost, calibrated, floor enforced), min length + strength gate, Secret Key |
| T4 | Malicious/compromised cloud returns **old version** (rollback) or tampered data | Monotonic revision + signed manifest hash chain; local last-seen revision in keystore; AEAD tags; fail closed |
| T5 | Cloud provider deletes/corrupts data | Multi-provider redundancy, local rolling backups, integrity verification, export reminders |
| T6 | Malware on device (user-level) | Can't fully stop; reduce: auto-lock, clipboard expiry, memory zeroing, no logging, FLAG_SECURE, root/jailbreak warning |
| T7 | Shoulder surfing / screen capture | Mask by default, reveal timeout, screenshot block on mobile |
| T8 | Phishing / malicious URL autofill | Strict domain match (eTLD+1), no autofill in WebViews by default, warn on mismatch |
| T9 | OAuth token theft | PKCE, least-privilege scopes, tokens only in OS secure store, revocation UI, short-lived access tokens |
| T10 | Supply-chain (NuGet/CI) | Pinned versions, lock files, `dotnet list package --vulnerable` in CI, SBOM, minimal deps, signed releases |
| T11 | MITM | TLS only, no custom cert bypass, optional cert pinning for provider APIs where stable |
| T12 | Weak RNG / nonce reuse | OS CSPRNG only; random 96-bit nonces under per-item subkeys with bounded usage; AAD binding |
| T13 | Memory dump / swap | Zeroization, pinned buffers, avoid string secrets, best-effort mlock; document residual risk |
| T14 | Insider/our own backdoor | None: no servers, no recovery escrow. Loss of master+Secret Key = loss of data (documented, Emergency Kit) |
| T15 | Side-channel/timing | `FixedTimeEquals`, BCL/libs with constant-time impls |
| T16 | Malicious import file | Strict parsers, size/depth limits, fuzz tests, no code execution |

## 3. Out of scope
Fully compromised OS/kernel, hardware attacks on unlocked devices, user typing master password into keylogger,
rubber-hose attacks. Be honest about this in user docs.

## 4. Security principles
Zero-knowledge · Defense in depth · Fail closed · Least privilege · Minimal dependencies · Secure defaults ·
Crypto agility via versioned format · No security through obscurity · Open, reviewable design.

## 5. Secure defaults
Auto-lock 1 min · clipboard clear 20 s · biometrics off until user enables · telemetry none · HIBP off ·
cloud off · export requires re-auth · screenshots blocked on mobile.

## 6. Security review checklist (must be green before release)
- [ ] All primitives/params match docs/03; test vectors pass
- [ ] No `Random`, no `string` master password, no secrets in logs (grep + test with log capture)
- [ ] Every Dispose/lock path zeroes keys (tests assert buffers zeroed)
- [ ] Tampering any byte of vault file => open fails; truncated/old file => rollback/corrupt error
- [ ] Cloud tokens never in files/prefs; verified by scanning app data dir after sync
- [ ] OAuth: PKCE S256, `state` validated, loopback/custom-scheme redirect, minimal scopes
- [ ] No plaintext in temp dirs, backups, crash dumps (scan test)
- [ ] Clipboard expiry works on each platform; FLAG_SECURE verified on Android
- [x] `dotnet list package --vulnerable --include-transitive` clean; SBOM generated (`scripts/make-sbom.ps1`, SPDX 2.2 of
      the published payload; the committed record is `docs/qa/sbom/`)
- [ ] Fuzz/property tests for parsers, merge, envelope
- [ ] Release artifacts signed; reproducible build notes
