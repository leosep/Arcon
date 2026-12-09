# ADR 0004 — Mobile heads stay out of `Arcon.sln` until Phase 3/5

Status: Accepted (2026-12-09), revisit at roadmap 3.1

## Context

`docs/01` specifies Android and iOS heads. Building them requires the `android`, `ios` and `maui` workloads, a JDK, and (for
iOS) a macOS toolchain. `Arcon.sln` is built by the Windows developer machine and by `windows-latest` CI on every push; a
solution that contains unbuildable projects makes `dotnet build`/`dotnet test` fail for everyone.

## Decision

* `Arcon.sln` contains Core, Storage, App, Desktop and all test projects. `dotnet build Arcon.sln` and
  `dotnet test Arcon.sln` are the definition of "green".
* Android/iOS projects will be added when their phase starts (roadmap 3.1 / 5.2) as **separate build targets** in CI
  (`.github/workflows/ci.yml`), not as solution members, unless the workloads are present on the developer machine.
* Shared code stays in `Arcon.App`/`Arcon.Core`; platform services are interfaces in Core with implementations in the head.
  Nothing in `Arcon.App` may reference `Android.*` or `UIKit.*`.

## Consequences

* CI stays fast and honest today: it builds and tests exactly what exists.
* The mobile heads are explicitly tracked in `docs/KNOWN-UNVERIFIED.md` so they are not forgotten.
* When adding a head, the workflow gets its own job with the required workloads, and the README/roadmap note the extra
  prerequisite (`dotnet workload install android`, JDK 17, macOS runner).

## Update (2026-12-09): scaffold committed, still unbuilt

`src/Arcon.Android` now exists (project + `MainActivity` + manifest + launcher icon) and the shared shell was extracted from
`MainWindow` into `Views/MainView.axaml` so a single-view host can reuse it. The project is **deliberately not** in
`Arcon.sln`, and its build state is recorded in `docs/KNOWN-UNVERIFIED.md`: the pinned SDK has no `android` workload on this
machine, so it has never compiled. Adding it to the solution before that is fixed would make `dotnet build Arcon.sln` red
for everyone — exactly what this ADR exists to prevent.
