# Java / Kotlin / JVM

Check: `java -version` (runtime, and the vendor), Gradle/Maven `release`/`toolchain`, the base image (`eclipse-temurin:XX`, `amazoncorretto:XX`), and whether TLS is done by JSSE (default), Conscrypt/BoringSSL, netty-tcnative/OpenSSL, or AWS CRT.

| Feature | Version |
|---|---|
| `KEM` API (JEP 452, JDK 21+) + ML-KEM-512/768/1024 (JEP 496, JDK 24+) | JDK 21+ (`KEM` API) / JDK 24+ (ML-KEM provider) |
| ML-DSA-44/65/87 via `KeyPairGenerator`/`Signature`/`KeyFactory` (JEP 497) | JDK 24+ (vendors may build it differently; check `Security.getProviders()`) |
| JSSE TLS 1.3 hybrid `X25519MLKEM768` (default, preferred), plus opt-in `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (JEP 527) | JDK 27 (Sep 2026) and backported to **Oracle JDK 25.0.5+** (Oct 2026; JDK 21/17 planned H1 2027). Note: `SecP256r1MLKEM768` & `SecP384r1MLKEM1024` are **disabled by default** — opt in via `jdk.tls.namedGroups` / `setNamedGroups` |
| Bouncy Castle ML-KEM, ML-DSA, SLH-DSA, composite, PQ TLS (BCJSSE) | BC 1.79+ (BC 1.80+ for keytool/BCJSSE) |

LTS reality: JDK 25.0.5+ LTS already has JEP 527 hybrid PQ TLS (check your vendor build), while JDK 21 LTS has the `KEM` API (JEP 452) without built-in ML-KEM/ML-DSA providers and JDK 17 has neither. Options: upgrade to JDK 25.0.5+/27 (preferred), use Bouncy Castle (mature, widely used provider), or terminate TLS at a PQ-capable proxy in front of the JVM. Record the choice in the report.

## TLS (JSSE)

On a JDK with JEP 527, defaults already put `X25519MLKEM768` first. Remove overrides:
- System property `jdk.tls.namedGroups` (in `JAVA_TOOL_OPTIONS`, startup scripts, `java.security` overrides). If one must exist: `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1`.
- Code calling `SSLParameters.setNamedGroups(...)` (JDK 20+) with a classical-only list.
- Spring Boot `server.ssl.*`, Tomcat `<SSLHostConfig>` and Netty `SslContextBuilder` settings that pin curves or protocols.

Verify: connect to the server with `scripts/check_tls.sh`; for the JVM as client, `-Djavax.net.debug=ssl:handshake` shows the negotiated named group (don't leave debug logging on).

## ML-KEM (JDK 24+)

```java
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768");   // or "ML-KEM" + NamedParameterSpec.ML_KEM_768
KeyPair kp = g.generateKeyPair();

KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey sender = enc.key();                // 32-byte shared secret
byte[] ct = enc.encapsulation();             // 1088 bytes

SecretKey receiver = kem.newDecapsulator(kp.getPrivate()).decapsulate(ct);
```

Use the shared secret as an AES-256-GCM key (or HKDF input; JDK 25 has a KDF API with HKDF, JEP 510). For hybrid with X25519, check whether your JDK/BC version exposes a hybrid KEM (e.g. via HPKE support); otherwise see `crypto-module.md`.

## ML-DSA (JDK 24+)

```java
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA-65");
KeyPair kp = g.generateKeyPair();
Signature s = Signature.getInstance("ML-DSA");
s.initSign(kp.getPrivate()); s.update(msg); byte[] sig = s.sign();
s.initVerify(kp.getPublic()); s.update(msg); boolean ok = s.verify(sig);
```

Check the JDK docs for context-string support in your version. Keys encode as standard X.509 SPKI / PKCS#8.

## Symmetric, hashes, randomness

`Cipher.getInstance("AES/GCM/NoPadding")` with a 256-bit key and `GCMParameterSpec(128, iv12)`; `ChaCha20-Poly1305` (JDK 11+). Never `"AES"` alone (defaults to ECB) or `AES/ECB/*`. `MessageDigest.getInstance("SHA-384")`, `"SHA3-256"`. `SecureRandom` (not `java.util.Random`/`Math.random`). Passwords: Spring Security `Argon2PasswordEncoder` or BC.

## Libraries

- **JJWT, Nimbus JOSE+JWT, Auth0 java-jwt, Spring Security OAuth2:** check ML-DSA JWS support in the installed version; Nimbus and BC-backed stacks tend to lead. Otherwise `kid` agility + `TODO(pqc)`.
- **AWS SDK for Java v2:** the AWS CRT HTTP client supports hybrid PQ TLS to AWS endpoints; check the SDK docs.
- **Android:** Conscrypt (`com.android.conscrypt`) is a Project Mainline module updated via Google Play System Updates on Android 10+ (independently of OS version); apps can also bundle `conscrypt-android` 2.10.0+. Android 17 adds hardware-backed Keystore `ML-DSA-65/87`; app-level PQ via Bouncy Castle or Google Tink (`tink-java` v1.24+ ships ML-DSA/SLH-DSA). Document device support.

## Grep hints

`KeyPairGenerator.getInstance("RSA")`, `"EC"`, `"Ed25519"`, `"X25519"`, `"XDH"`, `"DSA"`, `"DH"`, `KeyAgreement.getInstance("ECDH")`, `Cipher.getInstance("RSA/`, `Signature.getInstance("SHA256withRSA")`, `SHA256withECDSA`, `jdk.tls.namedGroups`, `setNamedGroups`, `SignatureAlgorithm.RS256`, `JWSAlgorithm.ES256`, `"MD5"`, `"SHA-1"`, `"DESede"`, `"AES/ECB`.
