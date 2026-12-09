# ADR 0003 — Header hashing, AAD bindings and the Secret Key display format

Status: Accepted (2026-12-09)

`docs/03` is normative; this ADR records three points where the implementation had to fill in details, so code and docs
agree. None of them weakens the format.

## 1. Header hash and wrap AAD

`docs/03 §3` lists `header_hash` as "SHA-256 over all above bytes" and the wrapped Vault Key as AAD-bound to the header.
Hashing a field that contains the hash is circular, so the header is split:

* **prefix** — the fixed 70 bytes: `magic(4) | format_ver(u16) | vault_id(16) | kdf_id(1) | m_kib(u32) | t(u32) |
  p(u8) | salt(32) | kek_info_id(1) | secret_key_enabled(1) | epoch(u32)`.
* `wrapped_vk` — `nonce(12) | ct(32) | tag(16)`, 60 bytes.
* `header_hash` — `SHA-256(prefix || wrapped_vk)`, stored as the last 32 bytes. Every header byte is therefore covered.
* The Vault Key wrap uses **`SHA-256(prefix)`** as associated data. That binds the key wrap to the KDF parameters, the
  vault id, the KEK mode, the Secret Key flag and the epoch — everything an attacker would want to edit — while keeping
  the hash non-circular.

Result: flipping any byte of the header (including inside `wrapped_vk` or `header_hash`) makes the container fail to open;
flipping any prefix byte additionally makes the Vault Key unwrap fail. Both paths are covered by
`KeyHierarchyTests.Header_TamperingAnyByte_IsDetected`.

## 2. Record AAD

Records are authenticated with `AAD = vault_id || epoch || record_type || item_id || item_rev` (docs/03 §3). Two details:

* **Manifest and index records** have no item id and no per-item revision; they use `item_id = empty` and `item_rev = 0`.
  Their freshness comes from the manifest hash chain and `revision`, not from the AAD.
* **Item records** use the item record revision (starting at 1). Swapping a record between items or vaults changes the AAD
  and fails authentication, which is asserted by `VaultContainerTests`.

Plaintexts are padded to 256-byte buckets before encryption so ciphertext length does not leak field sizes.

## 3. Secret Key display format

`docs/03 §1` shows a 32-character example. A 128-bit key needs only 26 Base32 Crockford characters, so the canonical form is:

```
A3-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX
```

* `A3` — format version prefix (public).
* 26 Base32 characters encoding the 16 key bytes.
* 1 checksum character (Crockford check symbol over the key bytes), appended to the last group: total 27 characters
  after the prefix, grouped `6-6-5-5-5`.
* Parsing is case-insensitive, ignores dashes and spaces, and maps the Crockford look-alikes `O/o→0`, `I/i/l/L→1` before
  validating the checksum. A wrong checksum is rejected (`SecretKeyTests`).

The displayed string is a presentation format only; the key material is always 16 raw bytes in `SecureBuffer`.
