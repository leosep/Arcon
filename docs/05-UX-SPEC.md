# 05 — UX Specification

## Principles
Security-forward but simple. Adaptive layout: phone = bottom nav + single column; tablet/desktop = 3-pane (sidebar folders,
item list, detail). Dark/light/system theme (Fluent-style via Avalonia FluentTheme). Large touch targets. Localized (en, es).

## Screens
1. **Welcome / Create vault**: choose Local only or Local + Cloud; set master password (live strength meter, min 12);
   generate Secret Key; mandatory "I saved my Emergency Kit" step (print/save PDF); optional biometrics.
2. **Unlock**: master password (+ Secret Key on first unlock per device or when not stored), biometric button, wrong-attempt delay.
3. **Vault list**: search, filter by type/folder/tag, favorites, sort; quick copy username/password/TOTP.
4. **Item detail/edit**: masked fields with reveal-on-hold, copy buttons, generator inline, URL open (system browser),
   history, attachments (v2), custom fields, TOTP with countdown ring.
5. **Generator**: password/passphrase, length, character sets, avoid ambiguous, strength display.
6. **Security dashboard**: weak/reused/old/breached counts, sync state, integrity state, backup age.
7. **Sync & Cloud**: connected providers, status, last sync, "Connect OneDrive/Google Drive/Dropbox/WebDAV/..." buttons,
   disconnect (revokes), conflict list, "Sync now".
8. **Settings**: auto-lock, clipboard timeout, biometrics, Secret Key view (re-auth), change master password, KDF strength
   (recalibrate), import/export, language, theme, about/licenses, wipe data.
9. **Import/Export wizard**; **Emergency Kit** generator.
10. **Onboarding tips** + honest explanations ("we can't recover your data if you lose both").

## Interaction rules
Passwords never shown by default; reveal auto-hides in 10 s. Destructive actions require confirmation. All errors are
human-readable without leaking secrets. Accessibility: AutomationProperties on all controls, keyboard navigation on desktop.

## Quick unlock (roadmap 2.6, docs/03 §6)

* **Where it appears**: a secondary "Quick unlock" button below the master password, and only when the device can do it
  (an OS keystore plus a biometric/device-credential check) *and* the user enabled it. No availability, no button: the
  feature is never offered in a degraded form and there is no "remember password" fallback.
* **What it asks for**: the OS prompt (Windows Hello: face, fingerprint or PIN). Cancelling is not a failed attempt;
  a genuinely failed check counts, and the 5th failure deletes the wrap so the master password is required again.
* **What it never shows**: the Vault Key, the device key, or any derived number. The hint under the button is a single
  sentence: the master password comes back after 7 days, a restart or a failed check.
* **Settings card**: "Quick unlock" shows the current state (`On` with the day count / `Off` / `Not available on this
  device`). Turning it **on** requires the master password (and Secret Key when the vault has one) in the same card:
  a fresh re-authentication, not just an unlocked session. Turning it **off** deletes the wrapped key immediately and the
  card says so. Changing the master password turns it off as part of the same action, with the success message
  explaining the re-wrap.
* **When it stops working**: reboot, 7 days, 5 failed checks, a key/epoch change, a changed biometric enrolment (where
  the OS reports it), or a tampered state file. The unlock screen replaces the button with one localized sentence that
  says the master password is needed and that quick unlock was reset; the vault never opens on a failed check.
* **Copy**: en + es, all keys in `Localization/en.json` / `es.json`; the OS prompt reason is localized by the app
  (`Unlock_QuickUnlockReason`), never by the platform head.
