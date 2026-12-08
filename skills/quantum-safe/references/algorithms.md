# Algorithms, parameters, sizes and deadlines

## Contents
- What quantum computers break
- Late-2026 frontier AI lab & quantum disclosures
- Recommended choices
- Parameter sets and sizes
- TLS and SSH identifiers
- What NOT to change
- Standards and deadlines
- Obsolete / pre-standard names to remove

## What quantum computers break

| Primitive | Quantum impact | Action |
|---|---|---|
| RSA (any size), DH, DSA, ECDH, ECDSA, EdDSA (Ed25519/Ed448), X25519/X448, ECIES | **Broken** by Shor's algorithm. Bigger keys don't help. | Replace or hybridize |
| AES-128 | Weakened in theory (Grover), still considered secure in practice; NIST does not deprecate it | AES-256 for new code, long-lived data, CNSA 2.0 |
| AES-192/256, ChaCha20 | Secure | Keep |
| SHA-256, SHA-384, SHA-512, SHA-3 | Secure (collision/preimage margins remain adequate) | Keep; prefer SHA-384+ for new designs |
| HMAC-SHA-256/384/512 | Secure | Keep |
| MD5, SHA-1, DES, 3DES, RC4 | Already broken classically | Remove from security uses |
| argon2id, scrypt, bcrypt, PBKDF2 (adequate iterations) | Fine | Keep |

"Harvest now, decrypt later" (HNDL) applies to **confidentiality** (key exchange, key transport, encryption to a public key). For **quantum** attacks, signatures cannot be forged retroactively before a CRQC exists, but two caveats apply: (1) immutable hardware/firmware roots of trust face **"trust now, forge later" (TNFL)** procurement lock-in and fast-clock CRQCs enable "on-spend" mempool / "on-setup" ECDLP commitment attacks (Google Quantum AI, Mar 2026); (2) late-2026 frontier-AI classical-cryptanalysis disclosures (Anthropic/OpenAI, Dec 5, 2026) mean classical signature agility—especially off 256-bit ECC/EdDSA—should not be treated as risk-free until a CRQC arrives.

## Late-2026 frontier AI lab & quantum disclosures

- **Anthropic lattice papers (30 Nov 2026, `anthropics/formal-math/lattices`) + CIRG Statement #1 + NIST (3 Dec 2026):** Four Lean-4-formalized papers describe a *galactic* quasi-polynomial quantum algorithm for structured lattices (Module-LWE, Module-SIS, NTRU) requiring `>2^1000` quantum ops on ML-KEM-512/ML-DSA-44 (asymptotic ring degree `n >= 2^29`, whereas NIST fixes `n=256`). Both CIRG and NIST confirmed **no practical impact** on ML-KEM/ML-DSA and urged continuing migration; CIRG further advises choosing **the highest security level each application can support** (e.g. ML-KEM-1024 / ML-DSA-87 where feasible) and maintaining mathematical diversity (Papers 2–4 strengthen unstructured lattices; SLH-DSA is hash-based and HQC is code-based, outside structured lattices).
- **Anthropic & OpenAI joint disclosure (5 Dec 2026):** While testing unreleased models, both labs independently found **pre-existing weaknesses in the underlying mathematics** of classical internet cryptography (exact algorithms withheld; NIST PQC unaffected; explicitly unrelated to Anthropic's Nov 30 lattice papers; no immediate public threat). Both labs accelerated internal PQC migration to **H1 2027** (critical systems earlier).
- **Google Quantum AI (Mar 2026) & Gidney (May 2025):** Updated resource estimates cut RSA-2048 factoring to `<1M` noisy physical qubits (<1 week) and 256-bit ECDLP (`secp256k1` / P-256) to `<500k` physical qubits (~9–12 min primed on fast-clock superconducting CRQCs). Larger classical curves (P-384, P-521, BLS12-381) offer only temporary classical reprieve—**not** quantum security.
- **Google Chrome ECDSA P-256 CA distrust (3 Dec 2026):** Effective **2027-03-15 00:00 UTC** (Chrome 164+, no grandfathering), Chrome blocks public WebPKI TLS certificates chaining to any ECDSA P-256 root/sub-CA/cross-cert (~25% of unexpired certs). Public PQ HTTPS will roll out via **Merkle Tree Certificates (MTCs)**, not PQ X.509 in the Chrome Root Store.

## Recommended choices

| Use | Default | High assurance / CNSA 2.0 | Notes |
|---|---|---|---|
| TLS key exchange | `X25519MLKEM768` (hybrid) | `SecP384r1MLKEM1024` (OpenSSL/Go/AWS-LC/JDK) or pure `MLKEM1024` (BoringSSL/Envoy) | Keep `X25519` fallback. Choose `SecP384r1MLKEM1024` / `MLKEM1024` where NSA/CNSA applies (PP-26-4956 flags non-P-384/P-521 curves) or when adopting CIRG's highest-tolerable-level guidance |
| SSH key exchange | `mlkem768x25519-sha256` | same | `sntrup761x25519-sha512` acceptable too |
| App-level KEM | ML-KEM-768 hybrid with X25519 (HPKE PQ hybrid, X-Wing, library hybrid) | ML-KEM-1024 (optionally + P-384) | Never ML-KEM-512 for new work; consider ML-KEM-1024 where size/latency allow (CIRG) |
| Signatures | ML-DSA-65 | ML-DSA-87 | Hedged (randomized) signing, the library default; prefer ML-DSA-87 where size allows (CIRG) |
| Long-lived roots, firmware | SLH-DSA-SHA2-128s | **CNSA 2.0:** LMS/XMSS in an HSM. **NIST high assurance (not CNSA 2.0):** SLH-DSA-SHA2-192s/256s | SLH-DSA is **not approved in CNSA 2.0**; hash-based schemes provide non-lattice diversity; stateful LMS/XMSS only with hardware-managed state |
| Symmetric encryption | AES-256-GCM, ChaCha20-Poly1305 | AES-256-GCM | GCM-SIV / XChaCha20 for random-nonce-heavy uses |
| Hash | SHA-384 / SHA-512 / SHA3-256+ | SHA-384 / SHA-512 | SHA-256 acceptable where already used |
| MAC | HMAC-SHA-256 | HMAC-SHA-384 | |
| KDF | HKDF-SHA-256/384 | HKDF-SHA-384 | |
| Passwords | argon2id | argon2id / PBKDF2-HMAC-SHA-512 (FIPS) | Not a quantum issue |
| Randomness | OS CSPRNG (`crypto/rand`, `secrets`, `crypto.randomBytes`, `SecureRandom`, `RandomNumberGenerator`) | same | Never `Math.random`, `random`, `rand()` |

FN-DSA (Falcon, FIPS 206) is in development (no public draft yet as of Dec 2026); don't adopt it yet. HQC was selected in March 2025 as a code-based backup KEM (non-lattice diversity); no FIPS standard yet; don't adopt it yet. Avoid unstandardized NIST Round 3 signature candidates such as **HAWK** (Claude Mythos Preview halved HAWK's effective key size via a lattice automorphism in July 2026).

## Parameter sets and sizes (bytes)

**ML-KEM (FIPS 203)**

| Set | Security category | Encapsulation (public) key | Decapsulation (private) key | Ciphertext | Shared secret |
|---|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 | 1632 | 768 | 32 |
| ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 5 | 1568 | 3168 | 1568 | 32 |

Store ML-KEM private keys as the 64-byte seed `(d, z)` when the library allows it (Go `dk.Bytes()`, `raw-seed` in WebCrypto). It is smaller and avoids expanded-key format mismatches.

**ML-DSA (FIPS 204)**

| Set | Category | Public key | Private key (expanded) | Signature |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 3 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 5 | 2592 | 4896 | 4627 |

Private keys can also be stored as a 32-byte seed. ML-DSA supports a context string (up to 255 bytes); use one per purpose (e.g. `"myapp/license/v1"`) to prevent cross-protocol signature reuse, and keep it fixed forever for that purpose.

**SLH-DSA (FIPS 205)** — public key 32/48/64 bytes; signatures:

| Set | Signature | Notes |
|---|---|---|
| SLH-DSA-SHA2-128s / SHAKE-128s | 7,856 | small, slow signing |
| SLH-DSA-SHA2-128f / SHAKE-128f | 17,088 | fast signing, large |
| SLH-DSA-SHA2-192s | 16,224 | |
| SLH-DSA-SHA2-256s | 29,792 | |

**Comparison:** Ed25519 signature 64, public key 32. ECDSA P-256 signature ~72, public key 65. RSA-2048 signature 256. X25519 share 32. Expect 10–100x growth in signatures and public keys.

**Hybrid TLS key shares:** `X25519MLKEM768` client share 1,216 bytes, server share 1,120 bytes. The ClientHello grows past one typical packet; some old middleboxes and badly written servers fail on that (see `testing.md`).

## TLS and SSH identifiers

| Name | Codepoint / name | Spec |
|---|---|---|
| X25519MLKEM768 | TLS group `0x11EC` | RFC 10024 (ECDHE-MLKEM hybrids) |
| SecP256r1MLKEM768 | `0x11EB` | same |
| SecP384r1MLKEM1024 | `0x11ED` | same |
| X25519Kyber768Draft00 / SecP256r1Kyber768Draft00 | `0x6399` / `0x639A` | **obsolete pre-standard Kyber (RFC 10024 §7.4); remove** |
| mlkem768x25519-sha256 | SSH KEX | OpenSSH 9.9+ (opt-in), default since 10.0 |
| sntrup761x25519-sha512 (also `@openssh.com`) | SSH KEX | `@openssh.com` default 9.0–9.8; bare name added in 9.9 |

| ssh-mldsa44-ed25519 | SSH signature / key type | OpenSSH 10.4 (experimental `@openssh.com`); enabled in 10.6; CA signing in 10.6p2. **Upgrade 10.4–10.5 to 10.6+**: Anthropic disclosed pre-auth ML-DSA parsing exposure even when disabled. |

OpenSSH 10.1+ warns client-side when a connection uses a non-PQ key exchange (`ssh_config` `WarnWeakCrypto`); 10.6+ adds server-side `sshd_config` `WarnWeakCrypto`.

## What NOT to change

These look like "crypto to migrate" but changing them adds risk without quantum benefit:

- **Password hashing** (argon2id, scrypt, bcrypt, PBKDF2). Never replace with a plain hash.
- **SHA-256 inside fixed protocols:** git object IDs, AWS SigV4, OAuth PKCE `S256`, Stripe/GitHub/Slack webhook HMACs, TLS cipher suites, Subresource Integrity, Docker digests, package lockfile integrity hashes, blockchain formats. The other side expects SHA-256.
- **Non-security hashes:** cache keys, ETags, content dedup, sharding, checksums for corruption detection. MD5/SHA-1 here is not a vulnerability. Note it; don't break it (a cache key change can invalidate a production cache or change URLs).
- **HMAC-SHA-256 / HS256 JWTs.** Symmetric; already quantum-resistant if the key is ≥ 256 bits.
- **Third-party protocols you don't control** (a payment provider's RSA-signed callbacks, a partner's SFTP keys). Document; don't change unilaterally.
- **Public WebPKI certificates (non-P256 CA chains).** **Do** immediately replace any public chain with an **ECDSA P-256 CA key** before Chrome's **2027-03-15** distrust (switch to P-384 or RSA-3072+ CA chains; migrate server keys off P-256). Beyond that interim step, public PQ HTTPS rolls out via **Merkle Tree Certificates (MTCs)** in Chrome's CQRS (early 2027, ACME-only — Chrome will not add PQ X.509 to Chrome Root Store); mark `TODO(pqc)` for MTCs. For **private/enterprise PKIs**, Chrome 150+ already verifies ML-DSA X.509 certs.
- **Test vectors and fixtures** that intentionally use classical algorithms to test legacy paths.

## Standards and deadlines

- **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), **FIPS 205** (SLH-DSA): final, August 2024. **FIPS 206** (FN-DSA/Falcon): in development (no public draft yet as of Dec 2026). **SP 800-227** (final, September 2025): KEM and hybrid combiner guidance.
- **NIST IR 8547** (final, October 27, 2026): **all** quantum-vulnerable public-key algorithms (`>=112`-bit classical strength, including RSA-2048/3072+, P-256 [128-bit], P-384, P-521, Ed25519/X25519, DH/ECDH) are **deprecated after 2030** and **disallowed after 2035** (112-bit symmetric & FIPS SHA-1 are disallowed after 2030; hybrid key establishment with `>=1` approved PQ KEM remains FIPS 140-validatable). **NIST Dec 3, 2026 statement:** remains confident in NIST PQC standards and will soon release a **revised, more aggressive deprecation timeline**.
- **Executive Order 14412 (June 22, 2026) & OMB M-26-15 (June 24, 2026):** binding U.S. federal civil deadlines — TLS 1.3 support by **2030-01-02**, HVA/high-impact PQC key establishment by **2030-12-31**, HVA/high-impact PQC signatures by **2031-12-31**; FAR proposed rule (due Dec 19, 2026) requiring covered contractors PQC FIPS by **2030-12-31**; CISA/NIST CBOM guidance due **2027-03-19** (NSS governed separately by NSM-10 / CNSA 2.0).
- **NSM-10 (2022) & NSA CNSA 2.0 (CNSSP 15, FAQ v2.2 Oct 2026):** ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware (**SLH-DSA is not CNSA 2.0 approved**), AES-256, SHA-384/512. **2027-01-01:** required in all new commercial NSS acquisitions; **2030-12-31:** legacy non-CNSA NSS equipment phased out; **2031-12-31:** mandatory operational use (2033 legacy categories / 2035 NSM-10 ceiling). Emphasizes **TNFL** for hardware/firmware roots.
- **NSA advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" (2 Dec 2026):** six actions in order: (1) inventory & flag algorithms outside CNSA 2.0/1.0 (**DSA**, **elliptic curves other than P-384/P-521 for ECDH or ECDSA**, **EdDSA**, **deprecated DH groups**, **pairing-based cryptography**) across TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity; (2) TLS 1.3 with hybrid PQ key exchange (RFC 10024 accepted); (3) PQ CAs and roots of trust (classical baseline: RSA-3072+ or P-384; 2K footnoted for legacy); (4) reissue certificates and re-sign software/firmware; (5) apply vendor PQ updates; (6) triage, isolate, and add **live detection for residual weak cryptography**. Issued alongside the ONCD/NSA/CISA joint statement (citing EO 14412; no immediate, widespread threat) and a 9-company industry statement (Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, Oracle) backing NIST PQC adoption "as soon as possible".
- **European & UK timelines:** **EU Coordinated Roadmap (June 2025):** start transition by end-2026, high-risk by end-2030, broad by end-2035. **UK NCSC (Mar 2025 + Dec 2–3, 2026 urgent updates):** 2028 discovery/plan, **2031-01-01** high-priority migrations, 2035 full. **German BSI TR-02102-1 v2026-01 (Dec 3, 2026 update):** **hybrid mandatory**, 2030-12-31 classified/KRITIS, **2031-12-31** end of standalone classical KEX, 2035-12-31 standalone signatures. **French ANSSI:** Phase 2 **hybrid mandatory**, **2027** PQC qualification gate, post-2030 procurement cutoff.
- **JOSE/COSE:** **RFC 9964** (May 2026) registers `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and key type `AKP` (`priv` MUST be 32-byte seed, `ctx` MUST be empty, HashML-DSA unsupported). Composite JOSE signatures & JOSE ML-KEM: drafts.
- **X.509 (IETF LAMPS):** **RFC 9881** (ML-DSA, Oct 2025), **RFC 9909** (SLH-DSA, Dec 2025), **RFC 9935** (ML-KEM, Mar 2026), and **RFC 10073** (Composite ML-DSA, Nov 2026 — verify library targets RFC 10073, as earlier drafts are incompatible). Composite ML-KEM (`draft-ietf-lamps-pq-composite-kem`) remains a draft.

## Obsolete / pre-standard names to remove

`Kyber`, `Kyber512/768/1024`, `X25519Kyber768Draft00` (`0x6399`), `SecP256r1Kyber768Draft00` (`0x639A`), `Dilithium2/3/5`, `SPHINCS+` (`sphincs`), `Falcon` (pre-FIPS 206), `HAWK` (unstandardized Round 3 candidate whose effective key size was halved in Jul 2026). Pre-standard Kyber/Dilithium are **not interoperable** with final ML-KEM/ML-DSA (different encodings and domain separation). Replace with the FIPS names. Data signed or encrypted with draft versions needs a dual-read period and re-encryption/re-signing.
