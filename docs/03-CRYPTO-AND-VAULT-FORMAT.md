# 03 — Cryptography & Vault Format (normative)

Do not deviate. Parameters live in the vault header so they can be upgraded (crypto agility). Format version starts at 1.

## 1. Primitives
| Purpose | Primitive |
|---|---|
| Password KDF | **Argon2id** (RFC 9106). Defaults: memory 64 MiB mobile / 256 MiB desktop, iterations t=3, parallelism p=4 (mobile p=2). **Floors**: m>=46 MiB, t>=2. Calibrate at vault creation to ~500–800 ms on the device, never below floors. Stored in header |
| Key derivation / separation | **HKDF-SHA-256** (RFC 5869) with distinct `info` labels |
| AEAD | **AES-256-GCM** (BCL `AesGcm`, 96-bit random nonce, 128-bit tag). Alternative XChaCha20-Poly1305 only via ADR if a vetted lib is verified on Android+iOS |
| MAC / integrity of manifest | HMAC-SHA-256 (or AEAD with AAD) |
| Hash | SHA-256 / SHA-512 |
| RNG | `RandomNumberGenerator` |
| Secret Key format | 128-bit random, displayed Base32 Crockford with checksum: `A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (prefix = format version) |
| Wipe | `CryptographicOperations.ZeroMemory` |
Argon2id library: choose via spike (candidates: managed libs on NuGet, or libsodium bindings). Requirements: runs on
Windows, macOS, Android, iOS (AOT-compatible on iOS), maintained, constant-memory-safe, passes RFC 9106 test vectors.
Record decision in docs/adr/0002. Hide it behind `ICryptoProvider`.

## 2. Key hierarchy (two-secret key derivation, 2SKD)
```
master_password (UTF-8, NFKD normalized) ──Argon2id(salt, m,t,p)──► pw_key (32B)
secret_key (16B, never stored in cloud) ──HKDF(salt, "arc/secretkey/v1")──► sk_key (32B)
KEK = HKDF-SHA256( ikm = pw_key || sk_key, salt = vault_salt, info = "arc/kek/v1", L = 32 )
Vault Key (VK, 32B random) is wrapped: wrapped_vk = AES-256-GCM(KEK, nonce, VK, AAD = header_hash)
Subkeys from VK via HKDF:
  k_index    = HKDF(VK, "arc/index/v1")
  k_manifest = HKDF(VK, "arc/manifest/v1")
  k_item(id) = HKDF(VK, "arc/item/v1" || item_id)       // per-item subkey
```
- If the user disables the Secret Key (allowed, with warning), `sk_key` = 32 zero bytes is NOT used; instead KEK derivation
  uses only pw_key with a different info label `"arc/kek/v1-nosk"`. Header records `secret_key_enabled`.
- Changing master password: derive new KEK, re-wrap VK. No item re-encryption. The Secret Key stays the same (or is
  removed on request); a new one is only made by an explicit rotation, which must show it to the user (ADR 0014).
- Rotating Secret Key or Vault Key: re-wrap / re-encrypt as appropriate, bump `epoch`, resync fully.

## 3. Vault container layout (binary, little-endian)
```
Header (plaintext, authenticated as AAD)
  magic       "ARCN" (4B)
  format_ver  u16 (=1)
  vault_id    16B random
  kdf_id      u8 (1 = Argon2id)   kdf params: m_kib u32, t u32, p u8, salt 32B
  kek_info_id u8
  secret_key_enabled u8
  epoch       u32
  wrapped_vk  nonce12 || ct32 || tag16
  header_hash SHA-256 over all above bytes
Body
  manifest_record : AEAD(k_manifest) { revision u64, item_count, [item_id -> record_hash, record_rev], prev_manifest_hash,
                                      device_id, hlc_timestamp }
  index_record    : AEAD(k_index)    { item_id, folder, type, title, tags, favorite, modified_hlc }  // titles are ENCRYPTED
  item_records[]  : AEAD(k_item(id)) { json payload (all fields) }
Each AEAD record: record_type u8 | nonce12 | ciphertext | tag16, AAD = vault_id || epoch || record_type || item_id || item_rev
```
- Padding: pad plaintext to 256-byte buckets to blunt length leakage.
- Each item subkey is used for a bounded number of encryptions (rotate item record by generating a new item_rev; nonce random 96-bit;
  safe under 2^32 limit per key — enforce a counter cap).
- Deleted items become **tombstones** (id, deleted_hlc) kept for 90 days for sync correctness.

## 4. Atomic persistence
Write `vault.tmp` in the same dir (app-private) -> flush/fsync -> rename over `vault.arc`; keep `vault.arc.bak-N` rotated
encrypted backups (default 5). Never leave plaintext tmp. Verify by re-reading and authenticating before replacing.

## 5. Rollback & integrity
Manifest holds monotonic `revision` and `prev_manifest_hash` (hash chain). Device stores `last_seen_revision` + hash in
IKeystore-protected storage. On open/sync: if remote revision < last_seen or chain broken => `RollbackDetectedException`;
UI offers explicit "accept older version" only after re-auth + explanation.

## 6. Quick unlock (biometrics)
Generate random `QK` (32B) held in hardware keystore (non-exportable where supported, biometric-bound, invalidated on
biometric set change). Store `wrapped = AES-GCM(QK, VK)` in app-private storage. Unlock: biometric -> QK -> VK.
Policy: force full unlock after reboot (where detectable), 5 failed biometrics, timeout, or Secret Key/epoch change.

## 7. Emergency Kit
PDF generated locally containing: vault id, Secret Key, date, instructions, QR of Secret Key. Never uploaded.
The kit does NOT contain the master password.

## 8. Test vectors required
Argon2id (RFC 9106), HKDF (RFC 5869), AES-GCM (NIST), TOTP (RFC 6238), plus self-generated golden vault files committed
in tests/ for format regression. Negative tests: flipped bit anywhere, truncated file, swapped records between vaults/items,
wrong AAD, downgraded KDF params below floor => must fail.
