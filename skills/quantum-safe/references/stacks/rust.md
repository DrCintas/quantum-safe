# Rust

Check: `cargo tree -e features -i rustls`, `cargo tree | grep -E 'ring|aws-lc|openssl|rustls|native-tls'` to see which TLS/crypto backends are actually compiled in. Many crates pull `ring` by default; `ring` has no ML-KEM.

| Feature | Where |
|---|---|
| TLS `X25519MLKEM768` | rustls 0.23.x with the **aws-lc-rs** provider. `prefer-post-quantum` has been in `default` features since `0.23.27` (May 2025), and **`rustls 0.23.48`** (Dec 2026) made `aws-lc-rs` always prefer `X25519MLKEM768` (making `prefer-post-quantum` a no-op and deprecating `ring::default_provider()`). Check `docs.rs/rustls` → `manual::_05_defaults` |
| ML-KEM primitives | `aws-lc-rs` (`kem` module). **FIPS warning:** validated AWS-LC FIPS v3 (CMVP #5298/#5314) requires pinning **`aws-lc-rs < 1.18.0`**; `v1.18.0+` switched the `fips` feature to `AWS-LC-FIPS 4.x` (in CMVP review, not yet validated) |
| ML-DSA | `aws-lc-rs` — stable in `aws_lc_rs::signature` (`PqdsaKeyPair`, `ML_DSA_44`/`ML_DSA_65`/`ML_DSA_87`) |
| OpenSSL-backed | `openssl` crate linked to OpenSSL 3.5+ (TLS defaults include the hybrid group) |
| RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa` crates | pure Rust; check audit status and version maturity before production use |

## TLS

- With rustls: make sure the crypto provider is aws-lc-rs (`rustls = { version = "0.23", features = ["aws-lc-rs"] }`; `0.23.27+` defaults `prefer-post-quantum` on and `0.23.48+` enforces it unconditionally while deprecating `ring::default_provider()`), and that you don't build a `ClientConfig`/`ServerConfig` with an explicit `kx_groups` list that excludes `X25519MLKEM768`. `reqwest`, `hyper-rustls`, `tokio-rustls`, `tonic` pick up the provider selected by features; check `default-features` settings so `ring` doesn't win.
- With `native-tls`/`openssl`: the system OpenSSL version decides; Linux images need OpenSSL 3.5+.
- Verify with `scripts/check_tls.sh`, and in tests via `ServerConnection::negotiated_key_exchange_group()` (name may vary by version).

## ML-KEM / ML-DSA (aws-lc-rs)

Use `aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768}`: `DecapsulationKey::generate(&ML_KEM_768)?`, `.encapsulation_key()?`, `.encapsulate()?` → `(ciphertext, shared_secret)`, `.decapsulate(Ciphertext::from(ct_bytes))?`. ML-DSA lives in `aws_lc_rs::signature` (`PqdsaKeyPair`, `ML_DSA_65`). Gate PQ code behind a cargo feature if some build targets (e.g. wasm, some embedded) can't compile aws-lc-rs, and keep a classical path + `TODO(pqc)` there.

## Symmetric, hashes, randomness

`aws_lc_rs::aead::AES_256_GCM` / `CHACHA20_POLY1305`, or RustCrypto `aes-gcm` / `chacha20poly1305`. `sha2::Sha384`, `sha3`. `rand::rngs::OsRng` / `getrandom`. Passwords: `argon2` crate. Avoid `md5`, `sha1`, `des`, `rc4` crates in security uses.

## Grep hints

`RsaPrivateKey`, `Oaep::new`, `Pkcs1v15Encrypt`, `p256::ecdh`, `x25519_dalek`, `ed25519_dalek`, `ring::agreement`, `ring::signature::RSA_`, `ECDSA_P256`, `jsonwebtoken::Algorithm::RS256`, `kx_groups`, `crypto_box`.
