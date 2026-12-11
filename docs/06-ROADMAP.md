# 06 — Roadmap (agent: tick boxes as you complete; one task per commit)

## Phase 0 — Foundations
- [x] 0.1 Create solution + projects per docs/01 (Core, Storage, Sync, App, Desktop, Android, iOS, tests). Confirm `dotnet build` for Core+Desktop+tests
      — Core, Storage, App, Desktop and three test projects exist and build; `Sync` arrives in Phase 4 and the mobile heads in
      Phase 3/5 as separate CI targets (ADR 0004).
- [x] 0.2 Directory.Build.props, analyzers, nullable, warnings-as-errors, .editorconfig, central package versions pinned
      — plus `packages.lock.json` per project and NuGet audit as errors.
- [x] 0.3 ~~CI workflow green~~ — **dropped by decision**: this repository has no CI. Builds, tests and the installers are
      produced locally (ADR 0007) and `.github/workflows/ci.yml` was deleted. Local gates that replace it:
      `dotnet build Arcon.sln`, `dotnet test Arcon.sln`, `dotnet list Arcon.sln package --vulnerable --include-transitive`,
      plus the installer install/uninstall smoke test.
- [x] 0.4 ADR 0002: Argon2id library spike (must run on Windows+Android; iOS AOT compile in CI)
      — Konscious 1.3.1 (managed) chosen and pinned; vectors verified independently. ADR 0002.
- [x] 0.5 Release gate: manual QA playbook (`docs/08-MANUAL-QA.md`) + `scripts/qa-smoke.ps1` (build, tests, package audit,
      isolated-profile launch, on-disk leak scan, no outbound network, optional installer install/uninstall) + an
      `ARCON_HOME` override so QA and portable runs never touch the real vault.

## Phase 1 — Core crypto & vault (Windows-testable, no UI)
- [x] 1.1 `ICryptoProvider` + implementation (Argon2id, HKDF, AES-GCM, RNG) with RFC/NIST test vectors
- [x] 1.2 `SecureBuffer`, zeroization utilities, tests
- [x] 1.3 Secret Key generation/encoding/checksum  (ADR 0003 for the display format)
- [x] 1.4 Key hierarchy (2SKD), wrap/unwrap VK, change-master-password, tests
- [x] 1.5 Vault container read/write + records + AAD + padding + golden files + tamper tests
- [x] 1.6 Item models (Login, Note, Card, Identity, ApiKey), index, folders/tags, tombstones, history
- [x] 1.7 Manifest, hash chain, rollback detection
- [x] 1.8 Password/passphrase generator, strength estimator, TOTP (RFC 6238)
- [x] 1.9 Merge engine with HLC + property tests

## Phase 2 — Local storage & Desktop app (Windows)
- [x] 2.1 Atomic file store, rolling encrypted backups
- [x] 2.2 DI composition, navigation, theme, localization (en/es)
      — en/es implemented with embedded JSON maps, `{loc:Tr}` bindings and an immediate language switcher (ADR 0008).
        Core stays English; the UI maps exception types and enums to text. Import-parser warnings stay English.
- [x] 2.3 Create vault + Emergency Kit PDF + Unlock screens  (kit is printable HTML — ADR 0005)
- [x] 2.4 Vault list/search/detail/edit, generator UI, TOTP UI
- [x] 2.5 Auto-lock, clipboard clear, session lifecycle
- [x] 2.6 Windows quick unlock (Windows Hello / DPAPI-wrapped QK)
      - done: `IKeystore`/`IBiometricAuth`/`IBootSession` in Core; DPAPI device key (`device-key.dat`) + AES-GCM wrap of
        the Vault Key with vault-id/epoch AAD; Hello prompt in the multi-targeted desktop head (ADR 0011); 7-day / reboot
        / 5-failure / rotation invalidation covered by 11 App tests; the real Hello prompt is still unverified on device
        (docs/KNOWN-UNVERIFIED.md, docs/08 C10–C15).
- [x] 2.7 Settings, security dashboard, import (Bitwarden JSON, CSV), encrypted export
      — settings, imports (Bitwarden JSON + CSV) and the encrypted copy export were already done; 2.7 adds the security
      dashboard: `PasswordAudit` in Core (weak, reused, old > 365 days, clock as a parameter, deterministic) and a
      settings panel listing every finding with its type and a "go to item" jump. It is computed from the decrypted
      document when the screen opens, never persisted or logged, and it says "breached: not checked" instead of showing
      a zero, because the HIBP k-anonymity call is still roadmap 6.4. The vault summary and the dashboard now share the
      same Core definition, so the two screens cannot disagree.

## Phase 2B — Browser integration (ADR 0006)
- [ ] 2.8 Native messaging host (`src/Arcon.BrowserBridge`): length-prefixed JSON over stdio, `allowed_origins`,
      per-user registration/unregistration command, no keys and no vault access in the host
- [ ] 2.9 Local agent endpoint in the desktop app (named pipe / Unix socket, user-only ACL, peer check), request/response
      protocol `hello|status|match|fill|generate|save` with gesture tokens and ≤15 s one-shot fills
- [ ] 2.10 WebExtension (TypeScript, `src/Arcon.Extension`): Chromium MV3 + Firefox build, `activeTab` only, popup listing
      matches, fill/generate/save flows, warning on weak (www) matches, never unlocks the vault
- [ ] 2.11 Cross-origin frame refusal, origin display in the confirmation UI, "why didn't it fill?" diagnostics without
      leaking hosts
- [ ] 2.12 CI packaging of both extension builds + developer checklist for Chrome Web Store / Edge Add-ons / Firefox AMO

## Phase 3 — Android (testable on user's phone)
- [ ] 3.1 Android head, responsive layout for phone
      — the head **builds** now (workload + Android SDK platform 36 installed; APK 18.3 MB) and the `ApplicationIcon`
      CS7065 failure is fixed; the responsive phone layout is still desktop-only and nothing has run on hardware yet.
- [ ] 3.2 Keystore + BiometricPrompt quick unlock
- [ ] 3.3 FLAG_SECURE, sensitive clipboard, background lock, back-stack safety
- [ ] 3.4 Tune Argon2id for mobile, performance pass
- [ ] 3.5 Manual file sync (share/import encrypted vault via Android file picker)

## Phase 4 — Cloud sync
- [x] 4.1 OAuth PKCE helper (desktop loopback, mobile custom scheme / platform auth browser)
      — `Arcon.Sync.OAuth`: S256 verifier/challenge (RFC 7636 vector), CSPRNG state checked with
      `FixedTimeEquals` and consumed on the first successful validation, single-use code verifier, 127.0.0.1-only
      single-callback `TcpListener` with per-connection and per-flow deadlines (ADR 0009), https-only endpoints, and a
      custom-scheme builder for mobile; the raw redirect result is internal, so only `OAuthFlow.WaitForCallbackAsync`
      exposes a validated code. No client secret anywhere.
- [x] 4.2 ITokenStore on Windows/Android
      — `ITokenStore` (opaque protected blobs, provider+vault scoped) with a DPAPI `WindowsDpapiTokenStore`
      (one atomic file per provider, secure delete, no plaintext on disk, on-disk leak test), a fail-closed
      `NullTokenStore` and an in-memory fake. The Android Keystore implementation ships with 3.2.
- [x] 4.3 SyncEngine + fake provider + conflict & breach-drill tests (docs/04 §7)
      — single-file engine per docs/04 §5 (ETag no-op, authenticated download, three-way HLC merge, revision+1 with
      prev-hash chaining, atomic local write, `If-Match` upload, max 5 retries with CSPRNG-jittered backoff via an
      injected delay, `last_seen_revision` recorded only after a verified sync); all §7 breach drills and the
      conflict/412 drills are automated in `tests/Arcon.Sync.Tests` against an in-memory provider. Conflicts are reported
      per item (`SyncConflictInfo`, ADR 0010), a re-keyed remote is `VaultReKeyedException` with an explicit
      `ReplaceRemoteWithLocalAsync` recovery, and a local save that races a sync fails closed (`LocalVaultChangedException`).
- [ ] 4.4 OneDrive provider  4.5 Google Drive provider  4.6 Dropbox provider
      — 2026-12-10: the product owner chose **OneDrive first**; 4.5/4.6 wait until after 1.0.
      2026-12-11: the OneDrive provider is **written and tested against a fake Microsoft Graph + Entra token endpoint**
      (`OneDriveProvider`, `LoopbackOAuthAuthorizer`, 36 contract tests in `tests/Arcon.Sync.Tests/OneDriveProviderTests.cs`):
      refresh-token-only storage, 401 → refresh → retry once, `invalid_grant` deletes the sign-in, bearer token never leaves
      the Graph app folder (hostile `@odata.nextLink` and `/content` redirects are refused/anonimised), `If-Match`/412/404
      conflict semantics, upload/download caps. 4.4 stays open for exactly one manual step: the Microsoft Entra app
      registration (public client, PKCE, no secret) whose client id goes into `OneDriveOptions.ClientId`, followed by one
      real browser sign-in on Windows. Until then an empty client id fails closed before any request is sent.
- [ ] 4.7 Sync UI, multi-provider redundancy, status/errors
      — must also handle re-keying: changing the master password (or rotating the Secret Key / Vault Key) rewrites the
      header, so every other device gets `VaultReKeyedException`; the UI has to ask which copy wins and then call
      `SyncEngine.ReplaceRemoteWithLocalAsync` (or adopt the re-keyed remote) instead of retrying the normal sync.
      It must also show `SyncOutcome.Conflicts` (titles are secret: in-app only) and surface `LocalVaultChangedException`
      as "your edit was kept, sync again".
- [ ] 4.8 docs/OAUTH-SETUP.md with step-by-step provider app registration
      — first version written (`docs/OAUTH-SETUP.md`, PKCE, no client secret, least-privilege scopes); it stays open
      until the first real provider is registered against it.

## Phase 5 — macOS & iOS (build in CI, verify via TestFlight/borrowed Mac)
- [ ] 5.1 macOS desktop build in CI, Keychain/LocalAuthentication services
- [ ] 5.2 iOS head, Keychain, FaceID/TouchID, privacy screen, pasteboard expiry
- [ ] 5.3 iCloud Drive provider (Apple only)
- [ ] 5.4 Signing/notarization/TestFlight pipeline documentation
- [ ] 5.5 Maintain docs/KNOWN-UNVERIFIED.md

## Phase 6 — More providers & hardening
- [ ] 6.1 WebDAV/Nextcloud  6.2 S3-compatible  6.3 Box/pCloud
- [x] 6.4 HIBP opt-in  6.5 KDBX/1pux import  6.6 Fuzzing of parsers
      — 6.6 done 2026-12-11: FsCheck properties over the CSV, Bitwarden JSON, TOTP/otpauth and vault-header parsers
      (`tests/Arcon.Core.Tests/ParserFuzzTests.cs`) assert "fail closed with a documented error, bounded result, no other
      exception type". They immediately found two defects, both fixed: an empty TOTP secret surfaced as
      `ArgumentException` (the item editor only catches `FormatException`, so the editor could crash) and a
      one-character secret decoded to a zero-byte HMAC key (every item would show the same code). 6.4 and 6.5 remain
      open.
- [ ] 6.7 Full security review (docs/02 §6), SBOM, signed releases, third-party audit prep
      — SBOM done 2026-12-11: `scripts/make-sbom.ps1` writes SPDX 2.2 for the published win-x64 payload with Microsoft
      `sbom-tool` (84 packages from `src/`, 234 files) and asserts the `Arcon.exe` checksum in the manifest against the
      file on disk. Signed releases are accepted as an exception by [ADR 0012](adr/0012-release-signing.md). **Still
      open:** the independent review against the docs/02 §6 checklist and audit prep.

## Phase 7 — Autofill & extras
- [ ] 7.1 Android AutofillService  7.2 iOS Credential Provider  7.3 Passkeys research
- [ ] 7.4 Browser extension (native messaging) — moved to Phase 2B (2.8–2.12) so it ships with the desktop app;
      Safari App Extension stays in Phase 5.4
