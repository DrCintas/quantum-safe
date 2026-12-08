# pqc-scan: ignore-file
"""Static rule tables, dependency catalogs, and file-classification sets for pqc_scan.py."""

import re
from typing import List, Optional, Pattern, Tuple

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

CODE_EXT = {
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts", ".go",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".clj", ".cs", ".fs", ".vb", ".rs", ".rb",
    ".php", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm", ".swift",
    ".dart", ".ex", ".exs", ".erl", ".lua", ".pl", ".pm", ".sh", ".bash", ".zsh", ".ps1",
    ".vue", ".svelte", ".astro", ".sol", ".zig", ".nim", ".r", ".jl",
}
CONFIG_EXT = {
    ".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml",
    ".properties", ".tf", ".hcl", ".tfvars", ".j2", ".tpl", ".service",
    ".gradle", ".plist", ".config",
}
CONFIG_NAMES = {
    "dockerfile", "containerfile", "nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf",
    "haproxy.cfg", "caddyfile", "sshd_config", "ssh_config", "openssl.cnf", "makefile",
    "procfile", "jenkinsfile", "vagrantfile", "docker-compose.yml", "docker-compose.yaml",
}
DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".adoc"}
KEY_EXT = {".pem", ".key", ".crt", ".cer", ".der", ".p8", ".p12", ".pfx", ".jks",
           ".keystore", ".ppk", ".pub", ".csr", ".asc", ".gpg"}
PRIVATE_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "dist",
    "build", "out", "target", ".next", ".nuxt", ".svelte-kit", ".output", "coverage",
    ".nyc_output", "__pycache__", ".venv", "venv", ".env", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea", ".vscode",
    ".terraform", "Pods", "DerivedData", ".cache", ".parcel-cache", ".turbo", ".yarn",
    "site-packages", ".dart_tool", ".pub-cache", "obj",
}
VENDOR_DIRS = {"vendor", "third_party", "third-party", "thirdparty", "external", "deps", "Godeps"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "test-data",
             "fixtures", "__fixtures__", "mocks", "__mocks__", "testing", "e2e"}
TEST_FILE_RE = re.compile(
    r"(_test\.go|\.test\.[cm]?[jt]sx?|\.spec\.[cm]?[jt]sx?|^test_.*\.py|_test\.py|Tests?\.java|"
    r"Tests?\.kt|Tests?\.cs|_spec\.rb|Test\.php|_test\.rs)$"
)
SKIP_FILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock", "cargo.lock", "go.sum",
    "composer.lock", "gemfile.lock", "packages.lock.json", "podfile.lock", "pubspec.lock",
    "mix.lock", "flake.lock", "quantum_safe.md", "claude.md", "agents.md", ".pqcignore",
}
SKIP_FILE_RE = re.compile(r"(\.min\.(js|css)|\.map|\.snap|\.svg|\.lock)$", re.IGNORECASE)
ENV_FILE_RE = re.compile(r"^\.env(\..+)?$|^.+\.env$", re.IGNORECASE)
ENV_SAFE_RE = re.compile(r"\.(example|sample|template|dist|defaults)$", re.IGNORECASE)

PQ_LINE = re.compile(r"(?i)ml-?kem|mlkem|sntrup761|x[_-]?wing|ml-?dsa|mldsa|slh-?dsa|slhdsa")
SECURITY_CONTEXT = re.compile(
    r"(?i)sign|verif|passw|passwd|pwd|hmac|token|secret|auth|cert|credential|integrity|"
    r"digest_?auth|salt|nonce|session|csrf|otp|api_?key|private"
)
SHA1_SECURITY_CONTEXT = re.compile(
    r"(?i)sign|verif|passw|passwd|pwd|token|secret|auth|cert|credential|integrity|"
    r"digest_?auth|salt|nonce|session|csrf|otp|api_?key|private"
)
HMAC_LINE = re.compile(r"(?i)\bhmac\b|hmac[-_]?sha1")
KMS_ENCRYPT_CONTEXT = re.compile(r"(?i)ENCRYPT_DECRYPT|KEY_AGREEMENT|RSA_DECRYPT_OAEP")
RANDOM_CONTEXT = re.compile(
    r"(?i)token|secret|key|nonce|salt|passw|otp|session|csrf|\biv\b|uuid|reset|invite"
)
CIPHER_LINE = re.compile(
    r"(?i)ssl_?ciphers|ciphersuites?|cipher_?suites?|cipherString|-AES\d|_WITH_|:!|"
    r"-CHACHA20|\bkx_groups\b"
)
PQ_OR_CIPHER = re.compile(PQ_LINE.pattern + "|" + CIPHER_LINE.pattern[4:], re.IGNORECASE)
IGNORE_HDR_RE = re.compile(r"^\s*(?:#|//|--|/\*)\s*pqc-scan:\s*ignore-file\b")
PEM_PRIV_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_PRIV_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
CURVE_256_RE = re.compile(
    r"(?i)\b(?:p-?256|secp256r1|prime256v1|secp256k1|x25519|ed25519|curve25519|"
    r"es256k?|eddsa|nistp256|ecc_nist_p256|ecc_secg_p256k1|ec_sign_p256\w*)\b"
)
CURVE_384_RE = re.compile(
    r"(?i)\b(?:p-?384|p-?521|secp384r1|secp521r1|x448|ed448|es384|es512|"
    r"nistp384|nistp521|ecc_nist_p(?:384|521)|ec_sign_p384\w*)\b"
)
CURVE_RULES = {"ec-signatures", "ecdh-dh", "kms-asymmetric-spec", "tls-groups-pinned", "key-material-file", "p256-ca-cert"}
OID_SECP256R1 = b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
OID_BASIC_CONSTRAINTS = b"\x06\x03\x55\x1d\x13"


class Rule:
    def __init__(
        self,
        rule_id: str,
        severity: str,
        category: str,
        title: str,
        pattern: str,
        advice: str,
        applies_to: Tuple[str, ...] = ("code", "config"),
        flags: int = 0,
        suppress_if: Optional[Pattern] = None,
        escalate_if: Optional[Pattern] = None,
        escalate_to: Optional[str] = None,
        require_context: Optional[Pattern] = None,
        redact_match: bool = False,
        negation_aware: bool = False,
    ):
        self.id = rule_id
        self.severity = severity
        self.category = category
        self.title = title
        self.regex = re.compile(pattern, flags)
        self.prefilter = re.compile(pattern, flags | re.MULTILINE)
        self.hints: Tuple[str, ...] = ()
        self.advice = advice
        self.applies_to = applies_to
        self.suppress_if = suppress_if
        self.escalate_if = escalate_if
        self.escalate_to = escalate_to
        self.require_context = require_context
        self.redact_match = redact_match
        self.negation_aware = negation_aware


I = re.IGNORECASE

RULES: List[Rule] = [
    Rule("prestandard-pq", "critical", "pq-prestandard",
         "Pre-standard post-quantum name (Kyber/Dilithium/SPHINCS+/Falcon/HAWK)",
         r"\b(?:(?:x25519|secp256r1)kyber768\w*|kyber(?:512|768|1024)?|dilithium[235]?|"
         r"sphincs(?:\+|plus)?|falcon(?:[-_]?(?:512|1024))?|hawk(?:[-_]?(?:256|512|1024))?)\b",
         "Pre-standard/unstandardized schemes are not interoperable with FIPS 203/204/205 (and HAWK's "
         "effective key size was halved in 2026). Replace with ML-KEM / ML-DSA / SLH-DSA.",
         ("code", "config", "manifest"), I),
    Rule("jwt-alg-none", "critical", "signature",
         "JWT 'none' algorithm accepted or used",
         r"""\balg(?:orithms?)?["']?\s*(?:[:=]|===?|==)\s*\[?\s*["']none["']|["']none["']\s*(?:===?|==)\s*\w*\.?alg\b""",
         "Remove 'none'. Verifiers must use an explicit allow-list per key.", ("code", "config"), I,
         suppress_if=re.compile(r"""(?i)(?:===?|==)\s*["']none["'][^\n]*(?:\bthrow\b|\braise\b|\breject|\bError\(|\breturn\s+(?:false|null|none|err)\b|\babort\b)""")),
    Rule("legacy-tls", "critical", "protocol",
         "Legacy TLS/SSL version enabled or referenced (SSLv2/3, TLS 1.0/1.1)",
         r"\b(?:SSLv[23]|TLSv1(?:\.[01])?(?![.\d_])|TLSv1(?:_client|_server)?_method\b|TLSv1_1|"
         r"VersionTLS1[01]|VersionSSL30\b|PROTOCOL_TLSv1(?:_1)?\b|"
         r"PROTOCOL_SSLv[23]\b|SslProtocols\.(?:Tls|Tls11|Ssl3|Ssl2)\b|TLS1_VERSION|TLS1_1_VERSION|"
         r"SSL3_VERSION)",
         "Require TLS 1.2+ (TLS 1.3 needed for hybrid ML-KEM groups).", ("code", "config"),
         negation_aware=True),
    Rule("weak-cipher-des", "critical", "symmetric",
         "DES / 3DES",
         r"(?:\b3des\b|\btriple_?des\b|\bdes-?ede3?\b|\bdesede\b|\bdes-(?:cbc|ecb|cfb|ofb)\b|"
         r"\bEVP_des_|crypto/des\b|\bDES\.Create\b|\bTripleDES\b|[\"']DES/|\bDES3\b|"
         r"Cipher\s+import\s+DES\b|\bDESCryptoServiceProvider\b)",
         "Replace with AES-256-GCM or ChaCha20-Poly1305; keep a decrypt-only legacy path for old data.",
         ("code", "config"), I, negation_aware=True),
    Rule("weak-cipher-rc4", "critical", "symmetric", "RC4 / ARC4",
         r"\b(?:rc4|arc4|arcfour)\b|\bEVP_rc4\b",
         "Replace with AES-256-GCM or ChaCha20-Poly1305.", ("code", "config"), I, negation_aware=True),
    Rule("ecb-mode", "critical", "symmetric", "ECB mode (or Java 'AES' default = ECB)",
         r"(?:\bMODE_ECB\b|\bmodes\.ECB\(|/ECB/|\bCipherMode\.ECB\b|\baes-\d{3}-ecb\b|\bEVP_aes_\d+_ecb\b|"
         r"\bNewECB\w*|Cipher\.getInstance\(\s*\"AES\"\s*\))",
         "Use an AEAD mode: AES-256-GCM (or GCM-SIV) / ChaCha20-Poly1305.", ("code", "config"), I),
    Rule("ssh-dss", "critical", "signature", "ssh-dss (DSA) SSH keys/algorithms",
         r"\bssh-dss\b", "Remove DSA SSH keys and algorithms.", ("code", "config"), I, negation_aware=True),
    Rule("ssh-rsa-sha1", "critical", "signature", "ssh-rsa (SHA-1) SSH signature algorithm",
         r"\bssh-rsa\b", "Remove SHA-1 ssh-rsa from SSH configs; use rsa-sha2-256/512, ed25519, or ssh-mldsa44-ed25519 (OpenSSH 10.6+).",
         ("code", "config"), I, negation_aware=True),
    Rule("weak-hash-md5", "low", "hash", "MD5 (critical if used for security)",
         r"(?<![A-Za-z0-9_])md5(?![0-9a-z])|\bEVP_md5\b",
         "Fine for cache keys/ETags/checksums. For signatures, passwords, MACs or integrity "
         "against attackers: use SHA-384/SHA-512/SHA3 (HMAC-SHA-256 for MACs, argon2id for passwords).",
         ("code", "config"), I, escalate_if=SECURITY_CONTEXT, escalate_to="critical", negation_aware=True),
    Rule("weak-hash-sha1", "low", "hash", "SHA-1 (critical if used for security; HMAC-SHA1 stays low)",
         r"(?<![A-Za-z0-9_])sha[-_]?1(?![0-9])|hmac[-_]?sha1(?![0-9])|\bEVP_sha1\b",
         "Fine for git object IDs and non-security checksums; HMAC-SHA1 is low (below target). "
         "For signatures, certificates, or passwords: use SHA-384+.",
         ("code", "config"), I, escalate_if=SHA1_SECURITY_CONTEXT, escalate_to="critical", negation_aware=True),
    Rule("rsa-encryption", "high", "key-transport",
         "RSA encryption / key wrapping (quantum-vulnerable confidentiality)",
         r"(?:publicEncrypt|privateDecrypt|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|"
         r"padding\.OAEP|PKCS1_OAEP|PKCS1_v1_5|\bRSA-OAEP(?:-\d+)?\b|\bRSA1_5\b|RSA/ECB/|RSA/NONE/|"
         r"RSAEncryptionPadding|RSA_public_encrypt|RSA_private_decrypt|openssl_public_encrypt|"
         r"openssl_private_decrypt|\bOaep::new|Pkcs1v15Encrypt|\bpublic_encrypt\b|\bprivate_decrypt\b|"
         r"RSAES_OAEP_SHA_(?:1|256)|RSA_DECRYPT_OAEP\w*|RSA_OAEP_\d+)",
         "Harvest-now-decrypt-later risk. Move to hybrid ML-KEM-768 (+X25519) + AES-256-GCM, or "
         "symmetric KMS envelope encryption. Keep RSA decrypt for old data until re-encrypted.",
         ("code", "config"), I),
    Rule("ecdh-dh", "high", "key-exchange",
         "ECDH / X25519 / DH / ECIES / sealed boxes (quantum-vulnerable key agreement)",
         r"(?:(?-i:\bECDHE?\b)|::ecdh\b|ECDH-ES|createECDH|ECDiffieHellman|KeyAgreement\.getInstance|"
         r"KeyPairGenerator\.getInstance\(\s*[\"']DH[\"']|dh\.generate_parameters|getDiffieHellman|"
         r"\bX25519\b|\bX448\b|x25519_dalek|\bcurve25519\b|crypto_box(?:_seal|_easy|_open)?\b|"
         r"crypto_scalarmult|\bSealedBox\b|sealed_?box|nacl\.public|nacl/box|"
         r"\bdiffieHellman\b|createDiffieHellman|(?-i:\bDHE\b)|ecdh\.(?:P256|P384|P521|X25519)|"
         r"ring::agreement|\bECIES\b|\bXDH\b|EVP_PKEY_X25519|EVP_PKEY_DH\b|ECDH_compute_key|"
         r"DH_compute_key|X25519PrivateKey|X25519PublicKey|ec\.ECDH|DHKEM|tweetnacl.*\bbox\b|"
         r"\bnacl\.box\b|sodium_crypto_box|RbNaCl::Box|KEY_AGREEMENT)",
         "Harvest-now-decrypt-later risk (rank 256-bit curves above P-384/P-521 per PP-26-4956). "
         "Use hybrid ML-KEM (X25519MLKEM768 in TLS; HPKE PQ suite / X-Wing for app-level encryption).",
         ("code", "config"), I, suppress_if=PQ_OR_CIPHER),
    Rule("tls-groups-pinned", "high", "tls-config",
         "TLS curve/group list or classical LB policy set without a hybrid ML-KEM group",
         r"(?:ssl_ecdh_curve|\becdhCurve\b|\becdh_curves?\b|set_ecdh_curve|CurvePreferences|"
         r"curvePreferences|jdk\.tls\.namedGroups|setNamedGroups|SSL(?:_CTX)?_set1_(?:curves|groups)(?:_list)?|"
         r"ssl-default-(?:bind|server)-curves|SSLOpenSSLConfCmd\s+(?:Groups|Curves)|\bkx_groups\b|"
         r"ssl-ecdh-curve|\bset_groups\b|DEFAULT_ECDH_CURVE|\bssl_groups\b|"
         r"ELBSecurityPolicy-(?!.*PQ)[\w-]+|^\s*curves\s+[\w\s:-]*(?:x25519|x448|secp|prime|p-256|p-384)|"
         r"(?-i:^\s*Groups\s*=\s*[\w:-]*(?:X25519|X448|P-\d{3}|secp|prime|ffdhe)))",
         "Put X25519MLKEM768 first (keep X25519 fallback), switch LB policies to *-PQ-*, or remove "
         "the override so the PQ-capable library default applies.",
         ("code", "config"), I, suppress_if=re.compile(r"""(?i)mlkem|(?:[:=\s]["']?\s*auto\b(?:\s*[;,'"}\)]|$))""")),
    Rule("ssh-kex-pinned", "high", "ssh-config",
         "SSH KexAlgorithms pinned without a post-quantum hybrid",
         r"\bKexAlgorithms\b|\bkex_algorithms\b",
         "Delete the pin (OpenSSH 10+ defaults to mlkem768x25519-sha256) or put "
         "mlkem768x25519-sha256,sntrup761x25519-sha512 first.",
         ("code", "config"), I, suppress_if=re.compile(r"(?i)mlkem|sntrup")),
    Rule("godebug-pq-off", "high", "tls-config", "Go GODEBUG disables post-quantum TLS",
         r"tls(?:secp)?mlkem\s*=\s*0|tlskyber\s*=\s*0",
         "Remove it so Go's default hybrid ML-KEM key exchange applies.", ("code", "config")),
    Rule("pgp-encrypt", "high", "key-transport", "PGP/GPG public-key encryption",
         r"(?:\bgpg2?\s+[^\n]*(?:--encrypt\b|\s-e\b|--recipient\b)|openpgp\.encrypt\b|"
         r"\bpgp\.encrypt\b|gpg\.encrypt\b|\b(?:gpg|pgp)\.encrypt_file\()",
         "Archives/backups encrypted to RSA/ECC PGP keys are harvest-now targets. Use symmetric KMS "
         "keys or OpenPGP RFC 9980 ML-KEM composite encryption.",
         ("code", "config"), I),
    Rule("private-key-inline", "high", "secret",
         "Private key material embedded in a file (value not shown)",
         r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
         "Do not read or print it. Tell the user: move it to a secret manager and rotate it.",
         ("code", "config", "doc"), 0, redact_match=True),
    Rule("rsa-keys-signatures", "medium", "signature",
         "RSA keys / signatures (high if the key is used for encryption)",
         r"(?:generateKeyPair(?:Sync)?\(\s*[\"']rsa|rsa\.GenerateKey|rsa\.generate_private_key|"
         r"\bRSA\.generate\b|\bRSA\.Create\b|\[RSA\]::Create|RSACryptoServiceProvider|"
         r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|SignPKCS1v15|SignPSS|padding\.PSS\b|RSA_PKCS1_PSS_PADDING|"
         r"\bSHA\d+with(?:RSA|RSAandMGF1)\b|\bRSASSA|\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b|"
         r"\brsa-sha2-\d+\b|\bRSA_sign\b|EVP_PKEY_RSA\b|OPENSSL_KEYTYPE_RSA|RsaPrivateKey|"
         r"from\s+Crypto\.PublicKey\s+import\s+RSA|OpenSSL::PKey::RSA|new\s+NodeRSA|RSASignaturePadding|"
         r"ring::signature::RSA|SecurityAlgorithms\.Rsa|JWSAlgorithm\.(?:RS|PS)\d+|"
         r"SignatureAlgorithm\.(?:RS|PS)\d+|openssl\s+genrsa|openssl\s+genpkey\b[^\n]*-algorithm\s+rsa\b|"
         r"\bRSA_\d{4}\b|-newkey\s+rsa)",
         "Signatures: plan ML-DSA-65 behind an algorithm ID (verify both, then sign new). "
         "If this key encrypts/wraps data, treat it as high (harvest-now risk).",
         ("code", "config"), I, suppress_if=PQ_OR_CIPHER),
    Rule("ec-signatures", "medium", "signature",
         "ECDSA / EdDSA / named curves (quantum-vulnerable signatures; prioritize 256-bit curves)",
         r"(?:\bECDSA\b|\becdsa\.|\bES(?:256|384|512)K?\b|\bEdDSA\b|\bEd25519\b|\bEd448\b|ed25519_dalek|"
         r"Ed25519PrivateKey|ec\.generate_private_key|generateKeyPair(?:Sync)?\(\s*[\"'](?:ec|ed25519|ed448)[\"']|"
         r"KeyPairGenerator\.getInstance\(\s*\"(?:EC|Ed25519|Ed448|EdDSA)\"|\bSHA\d+withECDSA\b|"
         r"ECDsa\.Create|\bsecp256k1\b|\bsecp256r1\b|\bprime256v1\b|\bsecp384r1\b|\bsecp521r1\b|"
         r"\bP-(?:256|384|521)\b|\bcrypto_sign(?:_detached|_keypair)?\b|nacl\.signing|"
         r"require\(\s*[\"']elliptic[\"']\s*\)|from\s+[\"']elliptic[\"']|SecurityAlgorithms\.Ecdsa|"
         r"JWSAlgorithm\.(?:ES\d+|EdDSA)|SignatureAlgorithm\.ES\d+|\becdsa-sha2-nistp\d+\b|"
         r"\bssh-ed25519\b|EVP_PKEY_EC\b|OPENSSL_KEYTYPE_EC|\bECC_NIST_P\d+\b|\bECC_SECG_P256K1\b|"
         r"openssl\s+ecparam)",
         "Prioritize 256-bit curves (P-256/Ed25519/secp256k1) above P-384/P-521 (NSA PP-26-4956, "
         "Chrome P-256 CA distrust 2027-03-15); plan ML-DSA-65/87 (SLH-DSA for long-lived roots) behind an alg ID.",
         ("code", "config"), I, suppress_if=PQ_OR_CIPHER),
    Rule("dsa", "medium", "signature", "DSA signatures (deprecated)",
         r"(?<![-_A-Za-z0-9])DSA(?![-_A-Za-z0-9])|crypto/dsa\b|\bdsa\.GenerateKey|\bSHA\d*withDSA\b|"
         r"dsa\.generate_private_key",
         "DSA is deprecated (FIPS 186-5) and flagged in NSA PP-26-4956. Move to ML-DSA.",
         ("code", "config"), 0, suppress_if=re.compile(r"(?i)(?:ml|slh|ec|ed|fn)-?dsa")),
    Rule("cert-or-key-generation", "medium", "pki",
         "Certificate / key generation commands or APIs",
         r"(?:x509\.CreateCertificate|X509v3CertificateBuilder|x509\.CertificateBuilder\(|"
         r"openssl\s+req\s|ssh-keygen\s+[^\n]*-t\s*(?:rsa|ecdsa|ed25519|dsa)\b|"
         r"CertificateRequest\(|cfssl\s+gencert|step\s+certificate\s+create)",
         "Check the key algorithm. Avoid ECDSA P-256 CA keys (Chrome distrusts P-256 WebPKI CA chains "
         "2027-03-15); internal PKI can adopt ML-DSA now.",
         ("code", "config"), I, suppress_if=PQ_LINE),
    Rule("kms-asymmetric-spec", "medium", "kms",
         "Cloud KMS asymmetric key spec (high if used for ENCRYPT_DECRYPT / KEY_AGREEMENT)",
         r"(?:customer_master_key_spec|key_spec|KeySpec|keySpec|algorithm)\s*[=:]\s*[\"']?"
         r"(?:RSA_\d+|ECC_\w+|RSA_DECRYPT_\w+|RSA_SIGN_\w+|EC_SIGN_\w+)",
         "Use symmetric KMS keys for data encryption; ML-DSA / ML-KEM specs where supported (AWS KMS, GCP Cloud KMS).",
         ("code", "config"), I, escalate_if=KMS_ENCRYPT_CONTEXT, escalate_to="high"),
    Rule("pq-prototype-lib", "medium", "library",
         "liboqs / oqs-provider (research/prototyping library)",
         r"(?:\bliboqs\w*|oqs-?provider|open-quantum-safe|^\s*import\s+oqs\b|^\s*from\s+oqs\b)",
         "liboqs states it is not recommended for production. Use OpenSSL 3.5+, BoringSSL/AWS-LC, "
         "or your language's standard library for production.",
         ("code", "config", "manifest"), I),
    Rule("insecure-random", "medium", "randomness",
         "Non-cryptographic RNG used near security-sensitive values",
         r"(?:Math\.random\(\)|\brandom\.(?:random|randint|choice|choices|getrandbits|randrange)\(|"
         r"new\s+Random\(|java\.util\.Random\b|\brand\.(?:Intn|Int|Read|Seed)\(|\"math/rand(?:/v2)?\"|"
         r"\bmt_rand\(|\brand\(\)|\bsrand\(|\bRandom\.new\b|System\.Random\b)",
         "Use the OS CSPRNG (crypto/rand, secrets, crypto.randomBytes/getRandomValues, SecureRandom, "
         "RandomNumberGenerator).",
         ("code",), 0, require_context=RANDOM_CONTEXT),
    Rule("cbc-unauthenticated", "low", "symmetric",
         "CBC mode (no built-in integrity; padding-oracle risk unless MAC'd)",
         r"(?:\baes-\d{3}-cbc\b|/CBC/|\bMODE_CBC\b|\bmodes\.CBC\(|\bCipherMode\.CBC\b|\bEVP_aes_\d+_cbc\b|NewCBC(?:En|De)crypter)",
         "Not a quantum issue. Use an AEAD (AES-256-GCM / ChaCha20-Poly1305) for new data; keep a "
         "decrypt-only path for old records.", ("code", "config"), I, suppress_if=CIPHER_LINE),
    Rule("aes-128", "low", "symmetric", "AES-128 (fine today; AES-256 for new/long-lived data, CNSA 2.0)",
         r"(?:\baes-?128\w*|\bAES_128\w*|\bAes128\w*|EVP_aes_128_\w+|bit_length\s*=\s*128|"
         r"keySize\s*[:=]\s*128\b|key_size\s*=\s*128\b|\bA128(?:GCM|CBC-HS256|KW)\b)",
         "Not broken by quantum computers in practice. Use AES-256 for new code and long-lived data.",
         ("code", "config"), I, suppress_if=CIPHER_LINE),
    Rule("pq-present", "info", "pq",
         "Post-quantum algorithm already referenced",
         r"(?:\bml-?kem(?:-?(?:512|768|1024))?\b|\bmlkem\w*|\bml-?dsa(?:-?(?:44|65|87))?\b|\bmldsa\w*|"
         r"\bslh-?dsa[\w-]*|\bx[_-]?wing\b|sntrup761\w*|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)",
         "Good. Confirm the library is vetted and that classical fallback/dual-read is intentional.",
         ("code", "config", "manifest"), I),
]

RULE_HINTS = {
    "prestandard-pq": ("kyber", "dilithium", "sphincs", "falcon", "hawk"),
    "jwt-alg-none": ("none",),
    "legacy-tls": ("sslv", "tlsv1", "versiontls1", "versionssl30", "protocol_", "sslprotocols", "tls1_", "ssl3_"),
    "weak-cipher-des": ("3des", "triple", "des-", "desede", "evp_des", "crypto/des", "des.create",
                        "des/", "des3", "import", "descryptoserviceprovider"),
    "weak-cipher-rc4": ("rc4", "arcfour"),
    "ecb-mode": ("ecb", "getinstance("),
    "ssh-dss": ("ssh-dss",),
    "ssh-rsa-sha1": ("ssh-rsa",),
    "weak-hash-md5": ("md5",),
    "weak-hash-sha1": ("sha1", "sha-1", "sha_1"),
    "rsa-encryption": ("encrypt", "decrypt", "oaep", "pkcs1", "rsa"),
    "ecdh-dh": ("ecdh", "x25519", "x448", "curve25519", "crypto_box", "scalarmult", "sealed", "nacl",
                "diffie", "dhe", "agreement", "ecies", "xdh", "evp_pkey_dh", "dh_compute", "dhkem", "box",
                "dh.generate_parameters", '"dh"', "'dh'", "key_agreement"),
    "tls-groups-pinned": ("curve", "groups", "elbsecuritypolicy-"),
    "ssh-kex-pinned": ("kex",),
    "godebug-pq-off": ("tlsmlkem", "tlssecpmlkem", "tlskyber"),
    "pgp-encrypt": ("gpg", "pgp"),
    "private-key-inline": ("private key",),
    "rsa-keys-signatures": ("rsa", "signpkcs1", "signpss", "padding.pss", "rs256", "rs384", "rs512",
                            "ps256", "ps384", "ps512", "jwsalgorithm.", "signaturealgorithm.", "genpkey"),
    "ec-signatures": ("ecdsa", "es256", "es384", "es512", "eddsa", "ed25519", "ed448", "ec.generate", "'ec'",
                      '"ec"', "secp", "prime256", "p-256", "p-384", "p-521", "crypto_sign", "nacl.signing",
                      "elliptic", "nistp", "evp_pkey_ec", "keytype_ec", "ecc_", "ecparam",
                      "jwsalgorithm.", "signaturealgorithm."),
    "dsa": ("dsa",),
    "cert-or-key-generation": ("x509", "certificate", "openssl", "ssh-keygen", "cfssl"),
    "kms-asymmetric-spec": ("rsa_", "ecc_", "ec_sign"),
    "pq-prototype-lib": ("oqs", "open-quantum-safe"),
    "insecure-random": ("random", "rand.", "math/rand", "mt_rand", "rand(", "srand("),
    "aes-128": ("128",),
    "cbc-unauthenticated": ("cbc",),
    "pq-present": ("kem", "dsa", "wing", "sntrup"),
}
for _r in RULES:
    _r.hints = RULE_HINTS.get(_r.id, ())

DEP_MANIFESTS = {
    "npm": {"package.json"},
    "python": {"requirements.txt", "requirements-dev.txt", "requirements.in", "pyproject.toml",
               "pipfile", "setup.py", "setup.cfg", "environment.yml"},
    "go": {"go.mod"},
    "rust": {"cargo.toml"},
    "java": {"pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml"},
    "ruby": {"gemfile", "*.gemspec"},
    "php": {"composer.json"},
    "dotnet": {"*.csproj", "*.fsproj", "*.vbproj", "packages.config", "directory.packages.props"},
}

DEP_TEMPLATES = {
    "npm": r"\"{n}\"\s*:",
    "python": r"(?:^|[\s\"'\[,(])(?:{n})\s*(?:\[|[<>=!~;@]|[\"',\])]|$)",
    "go": r"(?:^|\s)(?:{n})(?:/v\d+)?(?:\s|$)",
    "rust": r"^\s*(?:\[[\w.-]*dependencies\.)?\"?(?:{n})\"?\s*[=\]]",
    "java": r"<artifactId>\s*(?:{n})\s*</artifactId>|[\"'][\w.-]+:(?:{n})(?::|[\"'])",
    "ruby": r"^\s*(?:gem|spec\.add_(?:runtime_|development_)?dependency)\s*\(?\s*[\"'](?:{n})[\"']",
    "php": r"\"(?:{n})\"\s*:",
    "dotnet": r"(?:Include|id)\s*=\s*\"(?:{n})\"",
}

SUPERSEDES = {
    "private-key-inline": {"*"},
    "tls-groups-pinned": {"ecdh-dh", "ec-signatures"},
    "ssh-kex-pinned": {"ecdh-dh", "ec-signatures"},
    "kms-asymmetric-spec": {"rsa-keys-signatures", "ec-signatures"},
    "rsa-encryption": {"rsa-keys-signatures", "weak-hash-sha1", "ecb-mode"},
    "ecdh-dh": {"ec-signatures"},
    "prestandard-pq": {"pq-present"},
}

DEPENDENCIES = {
    "npm": [
        ("node-rsa", "medium", "Classical RSA only; move RSA use behind the crypto module, plan ML-KEM/ML-DSA."),
        ("ursa", "medium", "Unmaintained RSA library; replace with node:crypto."),
        ("elliptic", "medium", "Classical ECC; has had signature-malleability CVEs; prefer node:crypto."),
        ("eccrypto", "high", "ECIES encryption (harvest-now risk); move to hybrid ML-KEM."),
        ("tweetnacl", "medium", "X25519/Ed25519 only; box() is harvest-now exposed."),
        ("libsodium-wrappers", "medium", "crypto_box / sealed boxes are harvest-now exposed; check libsodium 1.0.22+ X-Wing support."),
        ("crypto-js", "low", "Discontinued; passphrase AES uses an MD5-based KDF. Use node:crypto/WebCrypto."),
        ("node-forge", "low", "Pure-JS crypto; prefer native node:crypto for new code."),
        ("jsonwebtoken", "info", "Check alg (RS/ES/PS = classical); no ML-DSA support known."),
        ("jose", "info", "Check alg values and whether the installed version supports ML-DSA (RFC 9964)."),
        ("openpgp", "info", "Check whether v6 + RFC 9980 PQC (ML-KEM composite) encryption is available/used."),
        ("crystals-kyber", "critical", "Pre-standard Kyber; not FIPS 203 ML-KEM."),
        ("pqc-kyber", "critical", "Pre-standard Kyber; not FIPS 203 ML-KEM."),
        ("@noble/post-quantum", "info", "Pure-JS PQ; review audit status for the algorithms used; pin versions."),
        ("@noble/curves", "info", "Classical ECC (secp256k1/P-256/ed25519/x25519); check uses."),
        ("@noble/ed25519", "info", "Ed25519 signatures (classical)."),
    ],
    "python": [
        ("pycrypto", "critical", "Dead project with known vulnerabilities; use pyca/cryptography."),
        ("pycryptodome", "info", "Check RSA/ECC/ECB/DES uses; no ML-KEM/ML-DSA."),
        ("pycryptodomex", "info", "Check RSA/ECC/ECB/DES uses; no ML-KEM/ML-DSA."),
        ("rsa", "medium", "Pure-Python RSA; replace with pyca/cryptography; plan ML-KEM/ML-DSA."),
        ("ecdsa", "medium", "Pure-Python ECDSA (timing side channels per its README); use pyca/cryptography."),
        ("pynacl", "medium", "X25519/Ed25519; Box/SealedBox are harvest-now exposed."),
        ("cryptography", "info", "ML-KEM/ML-DSA/HPKE need >=48 with OpenSSL 3.5+ (>=47 on AWS-LC/BoringSSL); 51.x bundles OpenSSL 4.1."),
        ("pyopenssl", "info", "Check TLS context options and key types."),
        ("pyjwt", "info", "Check algorithms; RS/ES/PS/EdDSA are classical."),
        ("python-jose", "info", "Check algorithms; consider maintained alternatives (joserfc, authlib)."),
        ("paramiko", "info", "Check KEX support for mlkem768x25519-sha256 / sntrup761."),
        ("m2crypto", "info", "Check algorithms; consider pyca/cryptography."),
        ("liboqs-python", "medium", "Prototype-only library (liboqs)."),
        ("kyber-py", "critical", "Educational pure-Python Kyber/ML-KEM; not for production."),
        ("dilithium-py", "critical", "Educational pure-Python Dilithium/ML-DSA; not for production."),
        ("pqcrypto", "medium", "Check provenance and maintenance; prefer pyca/cryptography >=48."),
    ],
    "go": [
        ("golang.org/x/crypto", "info", "Check ssh, nacl/box, curve25519, ed25519 uses."),
        ("github.com/golang-jwt/jwt", "info", "Check SigningMethod (RS/ES/PS/EdDSA are classical)."),
        ("github.com/cloudflare/circl", "info", "Has PQ (ML-KEM/ML-DSA/X-Wing); prefer stdlib crypto/mlkem, crypto/mldsa where available."),
        ("github.com/open-quantum-safe/liboqs-go", "medium", "Prototype-only library (liboqs)."),
    ],
    "rust": [
        ("rsa", "medium", "Classical RSA (and had the Marvin timing issue); plan ML-KEM/ML-DSA."),
        ("x25519-dalek", "high", "X25519 key agreement (harvest-now risk); hybrid with ML-KEM."),
        ("ed25519-dalek", "medium", "Ed25519 signatures (classical)."),
        ("p256", "medium", "Classical P-256."),
        ("p384", "medium", "Classical P-384."),
        ("k256", "medium", "Classical secp256k1."),
        ("ring", "info", "ring has no ML-KEM; rustls PQ needs the aws-lc-rs provider."),
        ("aws-lc-rs", "info", "Provides ML-KEM & stable ML-DSA (signature); pin <1.18.0 for CMVP-validated FIPS v3."),
        ("jsonwebtoken", "info", "Check algorithms; RS/ES/PS/EdDSA are classical."),
        ("crypto_box", "high", "X25519 box encryption (harvest-now risk)."),
        ("pqcrypto", "medium", "Check provenance/maintenance; prefer aws-lc-rs."),
        ("oqs", "medium", "Prototype-only library (liboqs)."),
    ],
    "java": [
        (r"bcprov[\w.-]*", "info", "Bouncy Castle: has ML-KEM/ML-DSA/SLH-DSA in recent versions; check version and uses."),
        (r"bcpkix[\w.-]*", "info", "Bouncy Castle PKIX: check certificate key algorithms."),
        (r"jjwt[\w.-]*", "info", "Check SignatureAlgorithm (RS/ES/PS = classical)."),
        (r"nimbus-jose-jwt", "info", "Check JWSAlgorithm; check ML-DSA support in installed version."),
        (r"java-jwt", "info", "Check Algorithm (RSA/ECDSA = classical)."),
        (r"jsch", "info", "Check KEX support for PQ hybrids."),
        (r"liboqs-java", "medium", "Prototype-only library (liboqs)."),
    ],
    "ruby": [
        ("rbnacl", "medium", "X25519/Ed25519; Box is harvest-now exposed."),
        ("jwt", "info", "Check algorithms (RS/ES/PS/EdDSA are classical)."),
        ("ed25519", "medium", "Ed25519 signatures (classical)."),
        ("net-ssh", "info", "Check KEX support for PQ hybrids."),
    ],
    "php": [
        ("phpseclib/phpseclib", "info", "Check RSA/EC uses."),
        ("firebase/php-jwt", "info", "Check algorithms (RS/ES = classical)."),
        ("lcobucci/jwt", "info", "Check signers (RSA/ECDSA = classical)."),
        ("paragonie/sodium_compat", "medium", "crypto_box / sealed boxes are harvest-now exposed."),
    ],
    "dotnet": [
        ("BouncyCastle.Cryptography", "info", "Check version for ML-KEM/ML-DSA; check uses."),
        ("Portable.BouncyCastle", "low", "Old BC fork; move to BouncyCastle.Cryptography."),
        ("System.IdentityModel.Tokens.Jwt", "info", "Check SecurityAlgorithms (Rsa*/Ecdsa* = classical)."),
        ("jose-jwt", "info", "Check algorithms."),
        ("SSH.NET", "info", "Check KEX support for PQ hybrids."),
    ],
}
