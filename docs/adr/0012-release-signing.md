# ADR 0012 — Windows release signing: ship 1.0 unsigned

Status: Accepted (2026-12-10)

## Context

The Windows release is a portable zip and a per-user Inno Setup installer built locally by
`scripts/build-installer.ps1` (ADR 0007). Neither is code-signed: a certificate costs money every year, and the product
has no revenue and no users yet.

Unsigned binaries have real consequences that must not be discovered by a user on their own:

* Windows SmartScreen shows "Windows protected your PC — unknown publisher" on first run; the user has to choose
  *More info* → *Run anyway*.
* Some browser download flows and enterprise mail gateways flag unsigned executables.
* There is no cryptographic proof that a downloaded installer came from this project. The only integrity check a user
  can perform today is the SHA-256 published next to the file.

## Decision

| Question | Decision |
|---|---|
| Sign 1.0? | **No.** Ship unsigned, and say so in the README, the release notes and the download page (already done). |
| Where is the warning documented? | `README.md` §Download, §Windows installer, `docs/08-MANUAL-QA.md` A1/A2 (the manual pass must accept the SmartScreen flow as a known, expected behaviour, not a bug). |
| Integrity signal | Publish the SHA-256 of both artifacts with every release, and keep the local build reproducible from the tag (`scripts/build-installer.ps1`). |
| Future signing | When a certificate exists (OV/EV or Azure Trusted Signing), sign `Arcon.exe` and `Arcon-Setup-*.exe` **before** packaging the zip, and add a signature-verification step to `scripts/qa-smoke.ps1` (`Get-AuthenticodeSignature` → `Valid`). No application code changes are required: the signing step is purely a packaging concern. |
| Timestamping | Any future signature must be timestamped (RFC 3161) so it outlives the certificate. |

## Consequences

* The release is honest about being unsigned instead of hiding it, and the manual QA pass treats the SmartScreen prompt
  as expected. A user who is warned cannot be surprised later.
* Anyone can verify the build by re-running the script from the tag and comparing hashes, but there is no publisher
  identity: this is an accepted residual risk for a pre-1.0, no-telemetry, local-first product, and it is documented in
  `docs/02-SECURITY-THREAT-MODEL.md` (supply chain, T10) as "signed releases: not yet".
* Signing becomes a packaging change only, which keeps the roadmap cost of the decision at zero.
