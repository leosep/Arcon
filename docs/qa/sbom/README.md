# SBOM records

One SPDX 2.2 manifest per release, exactly as `scripts/make-sbom.ps1` produced it from the published payload. These files
are release evidence, not build output: `artifacts/` is git-ignored, so without this copy the SBOM gate in
[docs/07](../../07-TESTING-AND-CI.md) §6 would leave nothing reviewable in the repository.

| File | Version | Packages | Files |
|---|---|---|---|
| `arcon-0.9.1-win-x64.spdx.json` | 0.9.1 | 84 (`src/` only; test-only packages excluded) | 234 (the win-x64 publish) |

Two facts to keep in mind when checking one of these:

* The dependency graph covers **every** head under `src/`, including the Android head, because that is the set of projects
  the product can ship. The *file* inventory is the Windows payload only.
* Regenerating is **not** byte-identical: `sbom-tool` puts a random suffix and a timestamp in the document namespace and
  `creationInfo`. The committed file is the record of the run whose `Arcon.exe` checksum matched the shipped zip; the
  `.sha256` next to it proves the copy was not edited.
