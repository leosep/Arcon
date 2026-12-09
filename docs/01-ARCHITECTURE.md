# 01 — Architecture

## 1. Tech stack
- .NET (LTS pinned in global.json), C#, Avalonia UI 11.x (verify latest stable), CommunityToolkit.Mvvm,
  Microsoft.Extensions.DependencyInjection, Microsoft.Extensions.Logging (scrubbing logger).
- Tests: xUnit, FluentAssertions, FsCheck (property tests), NSubstitute, Avalonia.Headless for UI tests.
- Crypto: see docs/03 and ADR 0002 (BCL AES-GCM / HKDF / HMAC; Argon2id from a vetted library selected by spike).
- Serialization: System.Text.Json source-generated (for metadata), custom binary envelope (see 03).
- Local DB: none required. Vault = single encrypted container + per-item records inside (see 03). No SQLCipher dependency.

## 2. Solution layout
```
Arcon.sln
src/
  Arcon.Core/            net-LTS, no UI, no platform APIs. Crypto, VaultFormat, Models, Merge, Generator, TOTP, Import parsers
  Arcon.Storage/         ISecureFileStore, local vault repository, backups, atomic writes
  Arcon.Sync/            ISyncProvider, SyncEngine, OAuth PKCE helper, providers (OneDrive/GDrive/Dropbox/WebDAV/...)
  Arcon.App/             Avalonia shared UI: Views (.axaml), ViewModels, Services, Themes, Localization
  Arcon.Desktop/         Windows/macOS/Linux head (net-LTS), platform services (DPAPI/Keychain/libsecret)
  Arcon.Android/         Android head (net-LTS-android), Keystore, BiometricPrompt, Autofill (later)
  Arcon.iOS/             iOS head (net-LTS-ios), Keychain, LocalAuthentication, CredentialProvider (later)
tests/
  Arcon.Core.Tests/  Arcon.Storage.Tests/  Arcon.Sync.Tests/  Arcon.App.Tests/
docs/  scripts/  .github/workflows/
```
Dependency rule: Core <- Storage <- Sync <- App <- Heads. Core references nothing UI/platform/network.

## 3. Key abstractions (Core interfaces; platform impls in heads)
```csharp
interface ICryptoProvider      // Argon2id, AEAD, HKDF, RNG wrapper — swappable & testable
interface IKeystore            // hardware-backed key wrap/unwrap, biometric-bound
interface IBiometricAuth
interface ISecureFileStore     // app-private atomic read/write, fsync, secure delete best-effort
interface IClipboardService    // copy sensitive w/ expiry, clear
interface IScreenProtection    // FLAG_SECURE / blur / exclude from recents
interface IAutoLockMonitor     // app lifecycle, screen lock, sleep events
interface ISyncProvider        // see 04
interface ITokenStore          // OAuth tokens in OS secure storage
interface IClock               // testable time
```

## 4. Runtime flow
Launch -> load vault header (plaintext, non-secret) -> unlock UI -> derive keys -> unwrap Vault Key -> decrypt index ->
UI binds to in-memory decrypted view models -> edits produce new encrypted item records -> atomic local write ->
SyncEngine (if enabled) pushes/pulls opaque blobs -> merge -> verify -> apply.
Lock = zero all keys & decrypted caches, drop view models, navigate to lock screen.

## 5. State & memory model
- `UnlockedSession` object owns keys in `SecureBuffer` (pinned, zeroed on Dispose, best-effort mlock/VirtualLock where available).
- Decrypted item fields decrypted lazily; password field decrypted only on reveal/copy, then zeroed.
- Search index holds only titles/usernames/URLs (user-configurable) in memory, never persisted.

## 6. Error handling
Typed exceptions: `AuthenticationFailedException`, `VaultCorruptException`, `RollbackDetectedException`,
`UnsupportedFormatVersionException`, `SyncConflictException`. User messages never contain secrets or raw paths.

## 7. Configuration & DI
All services registered in `App` composition root; heads register platform implementations.
Settings (non-secret) in a plain JSON in app data; anything sensitive goes through IKeystore.
