# .NET (C#, F#, VB)

Check: `dotnet --info` (SDK and runtime), `<TargetFramework>` in project files, the OS (crypto is delegated to the platform: Windows CNG, OpenSSL on Linux, Apple frameworks on macOS).

| Feature | Version / platform |
|---|---|
| `MLKem` (FIPS 203), `MLDsa` (FIPS 204) | .NET 10+; **not** `[Experimental]` as types (`GenerateKey`/`Encapsulate`/`Decapsulate`/`SignData`/`VerifyData` are stable). PKCS#8/SPKI/PEM members carried `SYSLIB5006` in .NET 10 and **stabilized in .NET 11** (Nov 2026); only `SignMu`/`SignPreHash` remain `SYSLIB5006` |
| `SlhDsa` (FIPS 205), `CompositeMLDsa`, `CompositeMLKem` (.NET 11) | Class-level `[Experimental("SYSLIB5006")]`. `CompositeMLDsa` targets pre-RFC drafts — **Microsoft says don't depend on it in production** |
| `.NET 11` GA additions (Nov 2026) | `Hpke` (`SYSLIB5009`), `CompositeMLKem` (`SYSLIB5006`), CMS ML-KEM encryption, stabilized `MLKem`/`MLDsa` PKCS#8/SPKI/PEM |
| Platform support | Linux with OpenSSL 3.5+/4.x, Windows with CNG PQC support. **Not macOS** in .NET 10 **or .NET 11** (Apple frameworks `NotSupported`) |
| Older TFMs | `Microsoft.Bcl.Cryptography` package exposes some of these types downlevel; check its docs |
| TLS (`SslStream`, Kestrel, `HttpClient`) hybrid groups | Comes from the OS TLS stack (OpenSSL 3.5+ on Linux; Windows Schannel on Windows). **Windows 11 / Server 2025 Schannel hybrid ML-KEM (`x25519_mlkem768`) is disabled by default** — opt in via `Enable-TlsEccCurve x25519_mlkem768 -Position 0` or GPO |

Always check `MLKem.IsSupported` / `MLDsa.IsSupported` / `SlhDsa.IsSupported` at startup and fail loudly (or keep the classical path + `TODO(pqc)`) when false. Suppressing `SYSLIB5006` is acceptable with a comment explaining the decision; record it in the report.

## TLS

- Linux containers: use a base image with OpenSSL 3.5+ (check `openssl version` in the image; e.g. newer Debian/Ubuntu/Azure Linux releases). Kestrel and `HttpClient` then negotiate hybrid groups by default.
- Windows: Schannel decides. Windows 11 and Windows Server 2025 ship hybrid ML-KEM (`x25519_mlkem768`) **disabled by default** — enable it explicitly via `Enable-TlsEccCurve x25519_mlkem768 -Position 0` or Group Policy and verify with `scripts/check_tls.sh`. Document.
- Remove code that restricts cipher suites/curves via `CipherSuitesPolicy` or registry/OpenSSL config overrides unless required.

## ML-KEM

```csharp
if (!MLKem.IsSupported) throw new PlatformNotSupportedException("ML-KEM requires OpenSSL 3.5+ or Windows CNG PQC");

using MLKem recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
byte[] publicKey = recipient.ExportEncapsulationKey();

using MLKem sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publicKey);
sender.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);

byte[] shared2 = recipient.Decapsulate(ciphertext);
```

Check exact member names against the docs for your .NET version (APIs were refined across previews).

## ML-DSA / SLH-DSA

```csharp
using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
byte[] sig = key.SignData(message, context: "myapp/license/v1"u8.ToArray());
bool ok = key.VerifyData(message, sig, context: "myapp/license/v1"u8.ToArray());
```

Store keys in standard SPKI/PKCS#8 (`ExportSubjectPublicKeyInfo`, `ExportPkcs8PrivateKey` — these export/import members emit `SYSLIB5006` on `.NET 10` only and are stabilized in `.NET 11`; `SlhDsa`/`CompositeMLDsa` require `SYSLIB5006` at class level), never custom formats. Avoid `CompositeMLDsa` in persisted data until libraries target RFC 10073.

## Symmetric, hashes, randomness

`AesGcm(key32, tagSizeInBytes: 16)`, `ChaCha20Poly1305`. `SHA384.HashData`, `SHA3_256` (check `SHA3_256.IsSupported`). `RandomNumberGenerator.GetBytes`. Passwords: ASP.NET Core Identity `PasswordHasher` (PBKDF2-HMAC-SHA512 in v3 format) or Argon2 via Konscious/Isopoh. Remove `MD5`, `SHA1` in security uses, `TripleDES`, `DES`, `RC2`, `CipherMode.ECB`, `RSACryptoServiceProvider` with PKCS#1 v1.5 encryption.

## Libraries

- **Microsoft.IdentityModel / System.IdentityModel.Tokens.Jwt / Duende IdentityServer:** check ML-DSA (RFC 9964) support; otherwise `kid` agility + `TODO(pqc)`.
- **ASP.NET Core Data Protection:** symmetric (AES-256-CBC + HMACSHA256 by default) protecting cookies/antiforgery; not quantum-broken. Check how the **key ring** is protected at rest (`ProtectKeysWithCertificate` uses RSA → vulnerable; prefer Azure Key Vault / DPAPI-NG / KMS symmetric).

## Grep hints

`RSA.Create`, `RSACryptoServiceProvider`, `RSAEncryptionPadding`, `ECDsa.Create`, `ECDiffieHellman`, `DSA.Create`, `SignData(... HashAlgorithmName.SHA256, RSASignaturePadding`, `SecurityAlgorithms.RsaSha256`, `EcdsaSha256`, `ProtectKeysWithCertificate`, `MD5.Create`, `SHA1.Create`, `TripleDES`, `CipherMode.ECB`.
