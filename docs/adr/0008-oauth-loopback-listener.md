# ADR 0008 — Desktop OAuth redirect via a raw loopback `TcpListener`

Status: Accepted (2026-12-10)

## Context

docs/04 §3 requires the desktop authorization-code flow to use a system browser with a loopback redirect
(`http://127.0.0.1:<random port>/callback`). The obvious BCL APIs are `HttpListener` and Kestrel. `HttpListener` on
Windows sits on HTTP.sys: a prefix other than `localhost` normally needs an administrator URL reservation
(`netsh http add urlacl`), which cannot be part of a per-user install. Kestrel would add a large dependency to
`Arcon.Sync` just to receive one GET request.

## Decision

`Arcon.Sync.OAuth.LoopbackOAuthListener` uses `TcpListener(IPAddress.Loopback, 0)`:

* binds **127.0.0.1 only** (never `0.0.0.0`/dual stack), on an OS-assigned ephemeral port;
* serves exactly one `/callback` request, then stops (`Stop()` is idempotent); other paths (`/favicon.ico`, prefetch)
  get a 404 and the listener keeps waiting, up to 8 ignored requests;
* reads at most 16 KiB per request and only keeps `code`, `state` and `error` (values over 4 KiB / 512 B / 64 B are
  dropped), so nothing else from the browser is retained;
* has a hard timeout (default 5 min, injectable) and distinguishes its own timeout (`OAuthException`, ask the user to
  restart) from caller cancellation (`OperationCanceledException`);
* replies with `Cache-Control: no-store` and `Referrer-Policy: no-referrer` and never echoes the code.

Android/iOS do not use it: they hand the same URL to the platform auth session and only build the custom-scheme
redirect (`OAuthRedirect.BuildCustomSchemeRedirectUri`); registering the scheme is the platform head's job.

## Consequences

* No admin rights, no URL ACL, no new dependency; the listener can be unit-tested end-to-end against a real HTTP client
  (see `tests/Arcon.Sync.Tests/LoopbackOAuthListenerTests.cs`).
* We implement a tiny slice of HTTP ourselves; it is deliberately minimal (request line + headers ignored, one response,
  connection close) and covered by tests, including truncation, wrong path and timeout.
* The loopback listener is desktop-only; it has not been exercised on macOS yet (docs/KNOWN-UNVERIFIED.md).
