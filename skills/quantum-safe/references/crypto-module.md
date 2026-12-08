# The crypto module: one place, algorithm IDs, swap by config

## Contents
- Why
- Module shape
- Algorithm IDs and wire format
- Config and allow-lists
- Migrating callers safely
- Hybrid KEM without a library hybrid
- Anti-patterns

## Why

The PQ migration won't be the last one. Draft formats (composite signatures, HPKE PQ suites) will change, and a parameter set may need to be raised. If every call site picks its own algorithm, every future change is a code hunt. If every stored blob says what algorithm produced it, you can change the writer by config and keep reading old data forever.

## Module shape

One module (`crypto/`, `app/security/crypto.py`, `src/lib/crypto/`, `Crypto` namespace) that:

- is the **only** place importing primitives (`crypto`, `cryptography`, `javax.crypto`, `System.Security.Cryptography`, `golang.org/x/crypto`, `jose`, etc.). Lint rule or a test that greps for direct imports elsewhere is a cheap guard.
- exposes **intent-level** functions; callers never pass algorithm names:

| Function | Purpose |
|---|---|
| `seal(plaintext, aad, recipient)` / `open(blob, aad, keyring)` | encrypt to a recipient public key (hybrid KEM + AEAD) |
| `encrypt(plaintext, aad, keyId)` / `decrypt(blob, aad, keyring)` | symmetric data encryption under a managed key |
| `wrapKey(dek, kek)` / `unwrapKey(blob, keyring)` | envelope encryption |
| `sign(message, purpose)` / `verify(message, sig, purpose, trustedKeys)` | signatures, with a per-purpose context string |
| `hash(data)`, `mac(key, data)`, `randomBytes(n)`, `hashPassword` / `verifyPassword` | the rest |

- returns **self-describing** outputs (see wire format), and takes keys by **key ID** from a keyring, not raw bytes passed around the app.
- delegates everything to vetted libraries. The module is glue and policy, never an implementation.

## Algorithm IDs and wire format

Every ciphertext, wrapped key, signature and stored public key carries:

1. a **format version** (so the envelope layout itself can change), and
2. an **algorithm ID** from a registry you own, and
3. a **key ID** (which key, so rotation works).

Use stable, explicit, lowercase IDs. Suggested registry:

| ID | Meaning |
|---|---|
| `aes256gcm` | AES-256-GCM, 96-bit random nonce, 128-bit tag |
| `chacha20poly1305` | ChaCha20-Poly1305 (IETF) |
| `mlkem768x25519` | Hybrid KEM ML-KEM-768 + X25519 (state which construction: `xwing`, `hpke-<suite>`, or `app-combiner-v1`) |
| `mlkem1024p384` | Hybrid KEM ML-KEM-1024 + P-384 |
| `rsaoaep256` | RSA-OAEP-SHA-256 (legacy, read-only) |
| `mldsa65`, `mldsa87` | ML-DSA |
| `slhdsa-sha2-128s` | SLH-DSA |
| `ed25519`, `es256`, `rs256` | classical (legacy, verify-only after migration) |
| `mldsa65+ed25519` | dual signature, both must verify |

Binary layout example (all integers big-endian):

```
magic(2) "QS" | version(1) | alg_id_len(1) | alg_id | key_id_len(1) | key_id | params... | ciphertext
```

Text layout example (fits DB text columns, headers, JSON):

```
qs1.mlkem768x25519+aes256gcm.k2024-11.<b64url(kem_ct)>.<b64url(nonce)>.<b64url(ct||tag)>
```

Rules:
- **Authenticate the header.** Pass the version, algorithm ID and key ID as AEAD associated data so they can't be swapped.
- **Never guess the algorithm** from length, field name or context. Unknown → fail closed with a clear error.
- **Legacy data without a header** gets an implicit ID by explicit rule in one place (e.g. "column `secret_v1` is always `rsaoaep256`"), not scattered heuristics.
- Signatures: sign over `context || version || alg_id || key_id || message` (or use the ML-DSA context parameter for the purpose string), so a signature can't be replayed under another algorithm or purpose.

## Config and allow-lists

```yaml
crypto:
  write:
    seal: mlkem768x25519+aes256gcm
    sign: mldsa65
    encrypt: aes256gcm
  read_allow:            # what we still accept
    seal: [mlkem768x25519+aes256gcm, rsaoaep256+aes256gcm]
    sign: [mldsa65, mldsa65+ed25519, ed25519]
  min_rsa_bits: 3072     # for anything legacy still accepted
```

- The write algorithm is a single value; read is an allow-list. Removing a legacy algorithm from `read_allow` is a separate, later, deliberate change after data is migrated.
- Ship new algorithms in `read_allow` **before** turning them on in `write` across a fleet (deploy readers first, then writers), so a rolling deploy never produces data an old instance can't read.
- Defaults live in code; config can only choose among implemented, allowed IDs.

## Migrating callers safely

1. Write characterization tests for current behavior (round trips and decrypting a fixture made by the current code).
2. Move call sites behind the module with **the same algorithms** as today. Tests must pass unchanged.
3. Add the new algorithm IDs to readers; tests prove both old fixtures and new outputs work.
4. Switch the writer by config. Tests prove new writes use the new ID.
5. Leave re-encryption/re-signing of old data to a separate job (`data-at-rest.md`).

## Hybrid KEM without a library hybrid

Prefer, in order:
1. A **vetted library hybrid KEM**: Go `crypto/hpke`, Python `cryptography.hazmat.primitives.hpke` (`KEM.MLKEM768_X25519`, `KEM.MLKEM1024_P384`), `libsodium 1.0.22+` / PHP 8.6+ `crypto_kem_*` (X-Wing), Node WebCrypto `MLKEM768-X25519` / `MLKEM1024-P384`, `.NET 11` `Hpke`/`CompositeMLKem`, Google Cloud KMS `KEM_XWING`, Tink C++ X-Wing, or BoringSSL/AWS-LC hybrid APIs.
2. Pure ML-KEM-768/1024 from a vetted library if policy allows.
3. Keep the agile envelope and leave `TODO(pqc)` per `SKILL.md` Rule 6 rather than having an agent author a custom combiner (Rule 1 forbids agent-written KDF combiners).

**Human-cryptographer escape hatch only:** if a qualified cryptographer decides to combine library ML-KEM and X25519 primitives where no library hybrid exists, follow **NIST SP 800-227 §4.6** or **X-Wing** (`draft-connolly-cfrg-xwing-kem`: `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)` with official test vectors), and mark the site `// SECURITY-REVIEW(pqc): hybrid KEM combiner` in code and in `QUANTUM_SAFE.md`. Note that a full-transcript KDF combiner binding `(ss_pq, ss_ec, ct_pq, eph_pk, pk_pq, pk_ec)` is **not wire-compatible with X-Wing** (which intentionally omits `ct_pq`/`pk_pq` and uses SHA3-256 directly).

If implementing a human-reviewed SP 800-227 §4.6 full-transcript combiner:
- Bind `ss_pq`, `ss_ec`, both ciphertexts (`ct_pq`, `eph_pk`), both public keys (`pk_pq`, `pk_ec`), and a fixed domain-separation label into the KDF input (or extract-then-expand per SP 800-227 §4.6.2).
- **Decapsulation invariants:** ML-KEM decapsulation uses implicit rejection (returning a pseudorandom shared secret on invalid `ct_pq` rather than an error); validate `eph_pk` and reject all-zero `ss_ec` without creating a timing or error-differentiation oracle between the classical and PQ halves.
- Fixed-length inputs per algorithm ID make concatenation unambiguous; if any input is variable-length, length-prefix it.
- Use the derived key only for an AEAD (AES-256-GCM) or as KDF input for subkeys — never directly as a nonce or IV.
- Add tests: round trip, tampered `ct_pq` fails, tampered `eph_pk` fails, wrong recipient fails, and (for X-Wing) official spec test vectors pass.

## Anti-patterns

- Implementing any primitive, padding, KDF or constant-time compare yourself.
- `if (sig.length > 1000) useMLDSA()`: algorithm inference by size.
- Global "crypto mode" flags that switch reading and writing together.
- Reusing one key across algorithms or purposes (same seed for ML-DSA and Ed25519, same key for encryption and MAC).
- Deterministic nonces with AES-GCM except via a proven counter scheme; random 96-bit nonces are fine up to ~2^32 messages per key, then rotate keys or use XChaCha20-Poly1305 / AES-GCM-SIV.
- Catching decryption/verification errors and continuing ("best effort").
