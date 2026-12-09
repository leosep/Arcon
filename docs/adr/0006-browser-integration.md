# ADR 0006 — Browser integration (autofill) for Chrome, Edge, Brave, Firefox

Status: Accepted (2026-12-09). Supersedes nothing; extends docs/00 §3.5 and roadmap phase 7.4.

## Context

The product requirement is that Arcón works with the most popular browsers, not only through copy/paste. `docs/00 §3.5`
already names a desktop browser extension over native messaging for v2, and `docs/02 T8` requires strict domain matching
with a warning on mismatch. Nothing in the codebase implements this yet.

## Decision

### 1. One extension, native messaging transport

* A single WebExtension source builds for **Chromium** (Chrome, Edge, Brave, Opera, Vivaldi — Manifest V3) and **Firefox**
  (MV3 with `browser_specific_settings`), packaged as two store artefacts.
* The extension talks to a small native messaging host over the browser's stdio protocol (4-byte little-endian length +
  UTF-8 JSON, 1 MiB maximum per message, as defined by Chrome/Firefox). No WebSocket, no local HTTP server: an HTTP server
  would be reachable by any local process and by any web page via `localhost` requests.
* The host is registered **per user** (no administrator rights): `HKCU\Software\Google\Chrome\NativeMessagingHosts\…` and
  `HKCU\Software\Mozilla\NativeMessagingHosts\…` on Windows, `~/.config/.../NativeMessagingHosts` on Linux,
  `~/Library/Application Support/...` on macOS. The manifest lists `allowed_origins` with the exact extension ids, so no
  other extension can launch it.
* The host process is a **thin bridge**: it holds no keys, never decrypts and never touches the vault file. It relays
  requests to the running desktop app over a local IPC endpoint (named pipe on Windows, Unix domain socket with mode 0600
  elsewhere). If the app is not running, the host answers `app_not_running` and does not start it.

### 2. Message protocol (version-tagged, minimal)

| Message | Direction | Payload |
|---|---|---|
| `hello` | host → extension | protocol version, app version, `locked`/`unlocked` |
| `status` | extension → host | nothing; returns `locked` / `unlocked` |
| `match` | extension → host | `{ origin, topFrameOrigin }` → `[{ itemId, title, username, hasTotp, strength }]` |
| `fill` | extension → host | `{ itemId, origin, field, gestureId }` → `{ value, expiresAt }` |
| `generate` | extension → host | `{ origin, gestureId }` → `{ value }` |
| `save` | extension → host | `{ origin, username }` → the app shows its own save prompt |

Rules that are not negotiable:

* `match` returns **metadata only** — never a password, note, TOTP seed or card number.
* `fill` returns **one field, once**, with a short TTL (≤ 15 s). Passwords are inserted by the extension's content script
  into the page field; the vault value is never written to `localStorage`, `sessionStorage` or the clipboard.
* Unlock never happens in the browser. The extension cannot submit a master password or a Secret Key; it can only ask the
  desktop app to show its own unlock window.
* `save` never writes directly: the app previews the entry and writes only when the user confirms in the app window.

### 3. Origin matching (anti-phishing, docs/02 T8)

* Only `https` (and `http` with an explicit per-entry warning) is eligible; `file:`, `chrome-extension:`, `about:`,
  `data:` and `blob:` are never filled.
* The page host must equal the stored host (internationalised names compared as punycode, case-insensitive) or differ only
  by a leading `www.`. Ports must match when the stored URL pins a non-default port.
* No suffix, substring or glob matching by default. A different subdomain (`mail.example.com` vs `example.com`) does not
  match; the user can add the exact URL to the item instead. This is stricter than the eTLD+1 rule in docs/02, which is
  safe: a false negative just means "no autofill offered".
* Frames are checked: the fill only proceeds when the frame origin equals the top-level origin, so a malicious iframe on a
  legitimate page cannot harvest a credential.
* Fill requires a user gesture inside the extension UI (`activeTab`), never on page load, and the app re-checks that the
  request carries the gesture token it issued.

### 4. Privacy

* No telemetry, no analytics, no remote origin lists.
* The extension requests no host permissions: `activeTab` + `scripting` only, so it can touch a page solely after the user
  clicks its toolbar button.
* The host and the app keep origins in memory only; logs contain counts, never hosts or item titles.

## Consequences

* Browser integration needs no new .NET dependency: native messaging is length-prefixed JSON over stdio, and the IPC
  endpoint uses `NamedPipeServerStream`/`Socket`.
* The desktop head must be able to run an agent endpoint while the app is unlocked, plus a per-user registration command
  (`arcon register-browsers`) so the install step stays explicit and reversible.
* Store accounts, listing metadata and signing are manual developer steps; CI only builds and packages the zips.
* Safari (macOS/iOS) needs a different mechanism (Safari App Extension) and stays in Phase 5.
* Ordering: the extension only needs the desktop app, so it is scheduled as Phase 2.8–2.12 — before Android and cloud sync —
  while keeping the roadmap's existing order for everything else.
