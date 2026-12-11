# 07 — Testing & local release

There is no CI in this repository: every build, test run and installer is produced locally on the developer's Windows
machine (ADR 0007). The gates below are therefore run by hand before a build is handed out.

## Testing pyramid
- **Unit (Core)**: crypto vectors, format, merge, generator, TOTP. Target >90% line coverage in Core, 100% of crypto paths.
- **Property-based (FsCheck)**: serialize/deserialize round trip, merge commutativity/idempotence/associativity, envelope tamper,
  and the parser fuzz contract (roadmap 6.6): CSV, Bitwarden JSON, TOTP/otpauth and the vault header must either return a
  result inside the documented limits or fail closed with a `FormatException`/`ArconException` — any other exception type
  is a defect. This is what found the empty/one-character TOTP secret bugs.
- **Negative/tamper tests**: every byte-flip class in docs/03 §8.
- **Breach drills** (docs/04 §7) as integration tests with a fake provider.
- **Provider contract tests**: shared test suite run against each provider's fake HTTP server (WireMock.Net or in-proc handler).
- **UI**: Avalonia.Headless for ViewModels + critical views; manual checklist for platform features.
- **Security scans** (manual, before a release): no secrets in logs (log-capture test), no plaintext in app dir after scenarios
  (scan test), `dotnet list Arcon.sln package --vulnerable --include-transitive`, and a secret scan of the diff
  (`gitleaks detect` if installed; otherwise review staged changes by hand).
- **Performance**: unlock time benchmark (BenchmarkDotNet) on Windows; manual on Android.
- **Manual QA**: the playbook in [docs/08-MANUAL-QA.md](08-MANUAL-QA.md) is the human gate for anything automatic tests
  cannot see (installer, clipboard, focus order, screen readers, DPI, real provider accounts). `scripts/qa-smoke.ps1`
  automates its mechanical half: build, tests, vulnerable packages, isolated-profile launch, on-disk leak scan, "no
  outbound network" and the optional installer install/launch/uninstall cycle. `scripts/qa-checklist.ps1` drives the
  human half: it prints one playbook case at a time, journals every answer, resumes with `-Resume`, and writes the
  record with the build SHA-256 and the computed release decision.

## Local release checklist
The live status of every gate below (with the last result and the evidence) is tracked in
[docs/RELEASE-READINESS.md](RELEASE-READINESS.md); update it whenever a gate changes.

1. `dotnet build Arcon.sln` — 0 warnings (warnings are errors).
2. `dotnet test Arcon.sln` — all green.
3. `dotnet list Arcon.sln package --vulnerable --include-transitive` — no advisories.
4. `powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1 -Installer` — every automated check PASS; the script
   builds the artifacts and runs the silent install → start → uninstall cycle in an isolated `ARCON_HOME` profile.
5. The manual pass in `docs/08-MANUAL-QA.md`, recorded in `docs/qa/<date>-<version>.md`. Every P0 and P1 case must PASS;
   a FAIL is a release blocker until it is fixed or explicitly accepted in writing. Drive it with
   `powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Launch` (`-Resume` to continue another day); it
   writes `docs/qa/<date>-<version>-manual.md` and exits 2 while any included P0/P1 is not PASS.
6. `powershell -ExecutionPolicy Bypass -File scripts\make-sbom.ps1` — SPDX 2.2 SBOM of the published payload
   (`artifacts/sbom/_manifest/spdx_2.2/manifest.spdx.json`). It needs the pinned tool once:
   `dotnet tool install --global Microsoft.Sbom.DotNetTool --version 4.1.13` (the version is recorded in
   `.config/dotnet-tools.json` and the script refuses to run with a different one). The script fails if the dependency
   graph is empty or if the `Arcon.exe` checksum in the manifest does not match the file on disk.
7. Upload the two artefacts **plus the SBOM and its `.sha256`** to a GitHub release and update the version in `README.md`.

Android (roadmap 3.x) is buildable on this machine: `dotnet workload install android` (into the user-local .NET 10 SDK), JDK 17
and Android SDK **platform 36** (`dotnet build src/Arcon.Android -t:InstallAndroidDependencies -f net10.0-android
-p:AndroidSdkDirectory="%LOCALAPPDATA%\Android\Sdk" -p:AcceptAndroidSDKLicenses=true` once). Build the APK with
`dotnet build src/Arcon.Android -c Debug` and install it on a connected phone with
`dotnet build src/Arcon.Android -t:Install` (or `adb install -r`). The Android head stays outside `Arcon.sln` (ADR 0004).
macOS/iOS cannot be produced on Windows; they stay unverified until a Mac or a borrowed machine is available
(`docs/KNOWN-UNVERIFIED.md`).

## Definition of Done (per task)
Builds clean (0 warnings) · tests added & green · docs/roadmap updated · security review against the docs/02 §6 checklist
when crypto/storage/sync/platform secrets are touched · no TODO left without a roadmap item.
