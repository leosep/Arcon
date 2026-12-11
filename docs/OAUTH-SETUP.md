# OAuth app registration (OneDrive, Google Drive, Dropbox)

Arcon is a **public OAuth client**: it uses the authorization-code flow with **PKCE (S256)** and never holds a client
secret (docs/04 §3, docs/02 T9). The client ids below are public values and may be shipped in the app; a client
*secret* must never be added to the app, the repo or the build.

Everything a provider needs is created by the developer once, per provider, and then filled into the provider class
(roadmap 4.4–4.6). The flow itself (`OAuthPkce`, `OAuthFlow`, `LoopbackOAuthListener`) is already implemented and
tested (roadmap 4.1), and tokens are stored only in the OS-protected token store (roadmap 4.2).

## Rules that apply to every provider

| Rule | Where |
|---|---|
| Least-privilege scope: app folder / app data only, never whole-drive | docs/04 §3 |
| Redirect: desktop = `http://127.0.0.1:<ephemeral port>/callback`, mobile = custom scheme (`arcon://oauth/callback`) | ADR 0009 |
| `state` is CSPRNG-generated and compared with `CryptographicOperations.FixedTimeEquals`; one callback only | `OAuthFlow.ValidateCallback`, consumed on validation |
| Desktop: `OAuthFlow.WaitForCallbackAsync(listener)` is the only public way to obtain the code — it validates `state` itself; the raw listener result is internal | `OAuthFlow`, `LoopbackOAuthListener` |
| Code verifier is single-use; a failed exchange restarts the flow | `OAuthFlow.ExchangeCodeAsync` |
| Endpoints must be `https`; the plain-http loopback exemption is opt-in for local contract tests only | `OAuthRedirect.IsAllowedEndpoint`, `OAuthFlow` ctor |
| Token responses are capped (declared length checked first, then streamed with a 64 KiB cap) | `OAuthFlow.ReadBoundedBodyAsync` |
| No `client_secret` anywhere, including token requests | `OAuthFlowTests` asserts the form never contains it |
| Access tokens are short-lived; refresh tokens live only in `ITokenStore` (DPAPI / Keychain / Keystore) | `WindowsDpapiTokenStore` |
| "Forget connection" revokes the token and deletes the protected blob | `ISyncProvider.SignOutAsync` (4.4–4.6) |

Ports are ephemeral: register the loopback redirect with **any port** where the provider supports it, otherwise register a
small fixed range and let the listener report the real port. Microsoft and Google both allow any loopback port for
public/native clients; Dropbox requires the exact redirect URI, so pick one fixed port per platform build there.

The Windows token directory (`WindowsDpapiTokenStore`) inherits the user-profile ACL; before shipping a provider, create it
with an owner-only ACL as recommended in docs/KNOWN-UNVERIFIED.md (not hardened in code yet).

## OneDrive (Microsoft Graph)

1. <https://entra.microsoft.com> → **App registrations** → *New registration*.
2. Name `Arcon`, supported account types: *Accounts in any organizational directory and personal Microsoft accounts*.
3. **Authentication** → *Add a platform* → **Mobile and desktop applications**.
   * Redirect URI: `http://127.0.0.1:49152/callback` (desktop; adjust to the range you ship).
   * Mobile: add the custom scheme `arcon://oauth/callback` if the head registers it.
4. **Authentication** → *Advanced settings* → **Allow public client flows: Yes** (required for PKCE without a secret).
5. **API permissions** → Microsoft Graph → *Delegated*: `Files.ReadWrite.AppFolder`, `offline_access`, `User.Read`.
   Do **not** request `Files.ReadWrite.All`.
6. Copy the **Application (client) id**. There is no client secret to copy — do not create one.
7. Endpoints used by the provider: `https://login.microsoftonline.com/common/oauth2/v2.0/authorize` and `.../token`,
   upload/download against `/me/drive/special/approot` (docs/04 §3).

## Google Drive

1. <https://console.cloud.google.com> → create/select a project → **APIs & Services** → enable **Google Drive API**.
2. **OAuth consent screen**: *External*, app name `Arcon`, add the scopes below, add yourself as a test user while the
   app is unverified. Publishing requires Google's verification because `drive.appdata` is a sensitive scope.
3. **Credentials** → *Create credentials* → **OAuth client ID**:
   * Desktop (`Windows`/`macOS`/`Linux`): type **Desktop app** → loopback redirect is allowed for any `127.0.0.1` port.
   * Android: type **Android**, package name + SHA-1 of the signing key (no redirect URI is used).
   * iOS: type **iOS**, bundle id.
4. Scope: `https://www.googleapis.com/auth/drive.appdata` (hidden app data folder) plus `openid email` if you want to
   show which account is connected. Never `drive` or `drive.file` for whole-drive visibility.
5. Copy the client id(s). Google desktop clients also get a "client secret", but for **installed apps it is not a
   secret**: do **not** embed it (docs/02 T9) — the flow works with PKCE and `client_id` only.
6. The provider uses `spaces=appDataFolder` and `uploadType=multipart` on `https://www.googleapis.com/drive/v3`.

## Dropbox

1. <https://www.dropbox.com/developers/apps> → **Create app**.
2. Choose **Scoped access** → **App folder** (never *Full Dropbox*). Name it `Arcon`.
3. **Permissions** tab: `files.content.read`, `files.content.write`, `files.metadata.read` (app folder only).
4. **Settings** → *OAuth 2* → add redirect URIs:
   * `http://127.0.0.1:49152/callback` (desktop, exact match required);
   * `arcon://oauth/callback` (mobile).
   Enable **PKCE** and keep *Allow implicit grant* disabled.
5. Copy the **App key** (the client id). The **App secret** is not used — do not ship it.
6. Tokens: use the short-lived access token plus refresh token (`token_access_type=offline`), refresh with
   `grant_type=refresh_token`. Uploads use `/2/files/upload` with `mode=overwrite` and the `If-Match`/`rev` precondition.

## After registering

* Put the client id in the provider options as a public value — `OneDriveOptions.ClientId` (`src/Arcon.Sync/Providers/`),
  never a secret, never in the repository history if it can be avoided. An empty or malformed id makes the provider fail
  closed **before** any request is sent (`OneDriveOptions.IsConfigured`), so a half-configured build cannot start a flow.
* Walk the flow once per provider by hand and confirm the redirect arrives at `127.0.0.1` (desktop) or the custom scheme
  (mobile), and that the token store file contains no plaintext token (the token-store test does this for DPAPI).
* Record the registered redirect URIs in the release notes: changing the port for Dropbox breaks existing builds.
* Revoking access: OneDrive/Google/Dropbox account security pages revoke the grant; the app's own "forget connection"
  also revokes and deletes the stored token (`ISyncProvider.SignOutAsync`).

## Status

| Item | State |
|---|---|
| PKCE helper + loopback listener + custom scheme builder (4.1) | implemented, RFC 7636 vector + listener end-to-end tests |
| OS-protected token store (Windows DPAPI, 4.2) | implemented; Android Keystore and Apple Keychain pending 3.2 / 5.2 |
| OneDrive provider (4.4) | **implemented and tested against a fake Graph**, 36 contract tests; needs the Entra client id and one real sign-in before it can be called done |
| Google Drive / Dropbox providers (4.5–4.6) | not implemented (after 1.0) |
| Sync UI and multi-provider redundancy (4.7) | not implemented yet — the shipped app has no sync screen |

Until a real client id exists, sync is exercised end to end against the in-memory test provider
(`tests/Arcon.Sync.Tests/Fakes/FakeSyncProvider.cs`), the fake Graph/Entra server
(`tests/Arcon.Sync.Tests/Fakes/FakeOneDriveServer.cs`) plus the docs/04 §7 breach drills.
