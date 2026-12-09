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
