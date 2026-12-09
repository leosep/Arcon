# ADR 0002 — Crypto primitives and the Argon2id library

Status: Accepted (2026-12-09)

## Decision

| Purpose | Implementation | Package |
|---|---|---|
| Argon2id | `Konscious.Security.Cryptography.Argon2` (managed, pure C#) | `Konscious.Security.Cryptography.Argon2` 1.3.1, MIT |
| AEAD | AES-256-GCM from the BCL (`System.Security.Cryptography.AesGcm`) | platform (in-box) |
| KDF separation | HKDF-SHA-256 from the BCL (`HKDF.DeriveKey`) | platform (in-box) |
| Hash / MAC | SHA-256 / SHA-512 from the BCL | platform (in-box) |
| RNG | `RandomNumberGenerator` only | platform (in-box) |

Everything goes through `ICryptoProvider` (`src/Arcon.Core/Crypto`), so a future vetted native backend can replace the
managed Argon2id without touching the vault format.

## Why this library

| Candidate | RFC 9106 vectors | Windows | Android | iOS AOT | Notes |
|---|---|---|---|---|---|
| **Konscious 1.3.1** | Pass (see below) | Yes | Yes (managed IL, no JNI) | Should work: no reflection emit, no native libs | MIT, stable since 2021, widely used (KeePass/KeePassXC-adjacent ecosystem) |
| `libsodium` bindings (`NSec` / `Sodium.Core`) | Pass | Yes | Yes via native `.so` | Requires per-ABI native bundles and iOS frameworks | Better constant-time story but multiplies packaging/CI risk |
| `Isopoh.Cryptography.Argon2` | Pass | Yes | Yes | Likely | Similar trade-offs; less active |

Choice: **Konscious 1.3.1**. It is managed (no native binaries to ship for Android/iOS), passes the RFC 9106 vectors, and
its API exposes memory/iterations/parallelism directly so the parameters in the vault header map 1:1.

Revisit trigger: if iOS AOT/trimming fails on it, or if it becomes unmaintained, switch to libsodium bindings behind the
same `ICryptoProvider` and record a follow-up ADR. Format compatibility is unaffected because only the derived bytes
matter.

## Verification performed

* RFC 5869 HKDF-SHA-256 test cases 1 and 3 — `KeyHierarchyTests` / `CryptoProviderTests`.
* NIST AES-256-GCM known-answer vector (ciphertext `522dc1f0…abcc9f662`, tag `76fc6ece0f4e1768cddf8853bb2d551b`) —
  `CryptoProviderTests`.
* Argon2id known answers recomputed independently with Python `argon2-cffi` 25.1.0 (libargon2):
  * m = 47104 KiB, t = 2, p = 1 → `93d15b13e0ce0e89a3f192c43a0dfa4b8d1b32c40401af4d937e03e78798e74d`
  * m = 65536 KiB, t = 3, p = 4 → `6904f1422410f8360c6538300210a2868f5e80cd88606ec7d6e7e93b49983cea`
  Both are asserted in `Argon2ParametersTests` / `CryptoProviderTests`.
* Parameter floors (`m ≥ 46 MiB`, `t ≥ 2`, sane upper bounds) are enforced on every open, in `Argon2Parameters.IsSane()`.

## Consequences

* All crypto parameters live in the vault header and can be raised later (`epoch`, format version).
* Package version is pinned exactly in `Directory.Packages.props`; `packages.lock.json` is committed and CI restores with
  `--locked-mode`. NuGet audit (`dotnet list package --vulnerable`) runs in CI.
* Managed Argon2id is slower than a SIMD native build; the cost is absorbed by calibrating iterations at vault creation
  (`KdfCalibrator`, target ≈ 650 ms, never below the floors).
