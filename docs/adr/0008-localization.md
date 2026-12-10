# ADR 0008 — Localization with embedded JSON maps, no third-party framework

Status: Accepted (2026-12-10)

## Context

docs/00 §4 requires a fully accessible UI with **en + es** localization and a switcher that takes effect immediately.
The app is Avalonia 11 with CommunityToolkit.Mvvm, compiled bindings are on by default, and the dependency budget is
deliberately tight (AGENTS.md rule 10: every package needs justification; nothing must break iOS AOT).

The options were:

1. **.resx + `ResourceManager`** — the .NET default. Works, but generated designers, satellite assemblies per language,
   and no clean way to drive a runtime switch from a `Binding` without extra plumbing. It also makes the "identical key
   set per language" check a build-time guess rather than a test.
2. **A third-party i18n package** — extra dependency, extra AOT/trim surface, and different plugin models for desktop
   and mobile heads.
3. **Embedded JSON maps + a tiny in-house localizer** — a flat `key -> text` file per language, parsed once with
   `System.Text.Json` source generation (no reflection, trim/AOT safe), exposed through a singleton and a XAML markup
   extension.

## Decision

| Item | Choice |
|---|---|
| Files | `src/Arcon.App/Localization/en.json`, `es.json` — flat maps with identical key sets, embedded as `Arcon.App.Localization.{culture}.json` |
| Loading | `Localizer` singleton, `Dictionary<string,string>` per language, parsed by `LocalizationJsonContext` (source generated), snapshot swapped atomically (`Volatile`) so reads are lock-free |
| Lookup | `Localizer.Instance["Key"]`; a missing key returns `[Key]` and is remembered in `MissingKeys` — never throws, never crashes the UI thread |
| Formatting | `Localizer.Format("Key", args)` → `string.Format(CultureInfo.CurrentCulture, …)`; the format strings are the localized text |
| XAML | `TrExtension` (`{loc:Tr Vault_Title}`) produces a `Binding` on `Source=Localizer.Instance, Path=[Key]` |
| C# | `LocalizationKeys` (`const string`) so view models contain no English literals |
| Switching | `AppSettings.Culture` (`null` = follow the OS); applied in `App.CreateShell` before the first view exists, and by the Settings language selector, which persists the choice immediately |
| Change notification | `SetCulture` raises `PropertyChanged("Item[]")` (invalidates every XAML binding) and `PropertyChanged("Culture")` (view models re-raise their computed text via `LocalizedObservableObject`) |
| Culture scope | `SetCulture` sets `CultureInfo.CurrentUICulture` only; formatting follows `CurrentCulture` so numbers stay natural per language |
| Core | Stays culture-free and English. `Arcon.Core` exposes **types and enums** (`AuthenticationFailedException`, `VaultCorruptException`, `RollbackDetectedException`, `UnsupportedFormatVersionException`, `PasswordStrengthLevel`, `MasterPasswordIssue`); the UI maps them to text in `Localization/ErrorText.cs` with a fallback to `ex.Message` |
| Deliberately untranslated | Brand `Arcón`, `TOTP`, `Argon2id`/`Wi-Fi`/`CVV`/`MM`, the Secret Key sample `A3-…`, character-class labels `A–Z`/`a–z`/`0–9`, mask glyphs, Import parser warnings (they quote file content), and file names |
| Selector labels | `English` / `Español` stay in their own language; only "System (follow the operating system)" is translated |

## Why not .resx

* One JSON file per language is diffable, reviewable by a translator, and its key set can be asserted against both the
  `LocalizationKeys` constants and every `{loc:Tr …}` in the XAML — the tests in `Arcon.App.Tests/LocalizationTests.cs`
  do exactly that and fail the build if a translation is missing.
* `ResourceManager` satellite assemblies would add a build/packaging dimension to the installer, the portable zip and
  the Android APK for no benefit at two languages.
* Source-generated JSON keeps the trim/AOT story identical to the rest of the app (`AppJsonContext` already does this for
  settings).

## Consequences

* **Strings are runtime data, not compile-time constants.** A typo in a key silently renders `[Key]`; the tests plus the
  `MissingKeys` list are the safety net.
* **`TrExtension` binds through the indexer by path.** That is the one place the app relies on reflection-style binding;
  it is confined to localized text and is not a secret path. It must be verified on iOS AOT when that head exists
  (`docs/KNOWN-UNVERIFIED.md`).
* **Global mutable state.** The active culture is process-wide, which makes tests order-dependent; parallel execution is
  disabled for `Arcon.App.Tests` and every test resets the language to English.
* **Adding a string = three edits** (en.json, es.json, and either a `LocalizationKeys` constant or a `{loc:Tr}` usage).
  The key-set tests make forgetting one of them a test failure, not a user-visible `[Key]`.
* **View models must unsubscribe.** `LocalizedObservableObject.StopListeningForCultureChanges` is called from `Dispose`
  so the singleton never keeps a discarded screen — and the decrypted values it holds — alive.
* **Transient text is not retro-translated.** The shell status line and the unlock screen's "locked because…" notice keep
  the wording they were created with; errors are cleared on a switch so no stale English stays on a Spanish screen.
  Returning from Settings builds a fresh vault screen, because the previous one was disposed when Settings opened.
* Adding a language is: one JSON file, one entry in `Localizer.Cultures`, one entry in the Settings list, and the test
  allow-list in `SpanishFileHasNoLeftoverEnglish` (which only exists to catch half-finished translations).
