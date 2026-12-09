# 07 — Testing & local release

There is no CI in this repository: every build, test run and installer is produced locally on the developer's Windows
machine (ADR 0007). The gates below are therefore run by hand before a build is handed out.

## Testing pyramid
- **Unit (Core)**: crypto vectors, format, merge, generator, TOTP. Target >90% line coverage in Core, 100% of crypto paths.
- **Property-based (FsCheck)**: serialize/deserialize round trip, merge commutativity/idempotence/associativity, envelope tamper.
- **Negative/tamper tests**: every byte-flip class in docs/03 §8.
- **Breach drills** (docs/04 §7) as integration tests with a fake provider.
- **Provider contract tests**: shared test suite run against each provider's fake HTTP server (WireMock.Net or in-proc handler).
- **UI**: Avalonia.Headless for ViewModels + critical views; manual checklist for platform features.
- **Security scans** (manual, before a release): no secrets in logs (log-capture test), no plaintext in app dir after scenarios
  (scan test), `dotnet list Arcon.sln package --vulnerable --include-transitive`, and a secret scan of the diff
  (`gitleaks detect` if installed; otherwise review staged changes by hand).
- **Performance**: unlock time benchmark (BenchmarkDotNet) on Windows; manual on Android.

## Local release checklist
1. `dotnet build Arcon.sln` — 0 warnings (warnings are errors).
2. `dotnet test Arcon.sln` — all green.
3. `dotnet list Arcon.sln package --vulnerable --include-transitive` — no advisories.
4. `powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1` — portable zip + setup in `artifacts/`.
5. Silent install/uninstall smoke test (see the README): the app starts, the uninstaller removes the program folder and
   leaves `%APPDATA%\Arcon` intact.
6. Upload the two artefacts to a GitHub release and update the version in `README.md`.

Android (roadmap 3.x) needs `dotnet workload install android` and JDK 17, and is built with
`dotnet publish -c Release -f net10.0-android`. macOS/iOS cannot be produced on Windows; they stay unverified until a Mac
or a borrowed machine is available (`docs/KNOWN-UNVERIFIED.md`).

## Definition of Done (per task)
Builds clean (0 warnings) · tests added & green · docs/roadmap updated · security review against the docs/02 §6 checklist
when crypto/storage/sync/platform secrets are touched · no TODO left without a roadmap item.
