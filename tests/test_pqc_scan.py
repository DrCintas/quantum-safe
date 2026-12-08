"""Regression tests for skills/quantum-safe/scripts/pqc_scan.py (stdlib unittest, no deps).

Run from the repo root:  python3 -m unittest discover -s tests -v
"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "skills", "quantum-safe", "scripts"))

import pqc_scan  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "sample_app")


def run(*args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = pqc_scan.main(list(args))
    return code, buf.getvalue()


class ScanFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings, cls.stats = pqc_scan.scan(FIXTURE)
        cls.by = {}
        for f in cls.findings:
            cls.by.setdefault((f.rule, f.path), []).append(f)

    def has(self, rule, path, severity=None, line=None):
        items = self.by.get((rule, path), [])
        if line is not None:
            items = [f for f in items if f.line == line]
        if severity is not None:
            items = [f for f in items if f.severity == severity]
        return bool(items)

    def rules_in_line(self, path, line):
        return {f.rule for f in self.findings if f.path == path and f.line == line}

    def rules_in(self, path):
        return {f.rule for f in self.findings if f.path == path}

    # ---- true positives -------------------------------------------------------------
    def test_rsa_encryption_is_high(self):
        self.assertTrue(self.has("rsa-encryption", "app/crypto.py", "high", 5))
        self.assertTrue(self.has("rsa-encryption", "server.js", "high", 2))

    def test_key_agreement_is_high(self):
        self.assertTrue(self.has("ecdh-dh", "app/crypto.py", "high", 17))

    def test_signatures_are_medium(self):
        self.assertTrue(self.has("ec-signatures", "app/crypto.py", "medium", 20))
        self.assertTrue(self.has("ec-signatures", "Services/Crypto.cs", "medium", 1))
        self.assertTrue(self.has("rsa-keys-signatures", "server.js", "medium", 6))  # JWT RS256
        self.assertTrue(self.has("rsa-keys-signatures", "main.go", "medium", 12))

    def test_md5_escalates_only_in_security_context(self):
        self.assertTrue(self.has("weak-hash-md5", "app/crypto.py", "critical", 8))  # password
        self.assertTrue(self.has("weak-hash-md5", "app/crypto.py", "low", 11))      # cache key

    def test_sha1_etag_is_low(self):
        self.assertTrue(self.has("weak-hash-sha1", "server.js", "low", 5))

    def test_broken_ciphers_and_modes(self):
        self.assertTrue(self.has("weak-cipher-des", "main.go", "critical"))
        self.assertTrue(self.has("weak-cipher-des", "src/main/java/Crypto.java", "critical", 4))
        self.assertTrue(self.has("ecb-mode", "src/main/java/Crypto.java", "critical", 2))

    def test_legacy_tls_enabled(self):
        self.assertTrue(self.has("legacy-tls", "deploy/nginx.conf", "critical", 1))

    def test_tls_group_pins_without_pq(self):
        self.assertTrue(self.has("tls-groups-pinned", "server.js", "high", 3))
        self.assertTrue(self.has("tls-groups-pinned", "main.go", "high", 9))
        self.assertTrue(self.has("tls-groups-pinned", "app/crypto.py", "high", 26))

    def test_ssh_kex_pin_without_pq(self):
        self.assertTrue(self.has("ssh-kex-pinned", "deploy/sshd_config", "high", 1))
        # supersedes the generic curve25519 match on the same line
        self.assertFalse(self.has("ecdh-dh", "deploy/sshd_config"))

    def test_prestandard_pq(self):
        self.assertTrue(self.has("prestandard-pq", "app/legacy_pq.py", "critical", 1))

    def test_insecure_random_near_token(self):
        self.assertTrue(self.has("insecure-random", "app/crypto.py", "medium", 14))
        self.assertTrue(self.has("insecure-random", "Services/Crypto.cs", "medium", 3))

    def test_pq_present_is_info(self):
        self.assertTrue(self.has("pq-present", "app/crypto.py", "info", 23))
        self.assertTrue(self.has("pq-present", "Services/Crypto.cs", "info", 2))

    def test_dependencies(self):
        deps = {(f.path, f.snippet.split(":")[0].split("=")[0].strip().strip('"')): f.severity
                for f in self.findings if f.rule == "dependency"}
        self.assertEqual(deps.get(("package.json", "node-rsa")), "medium")
        self.assertEqual(deps.get(("package.json", "crystals-kyber")), "critical")
        self.assertEqual(deps.get(("package.json", "jose")), "info")
        self.assertEqual(deps.get(("requirements.txt", "pycrypto")), "critical")
        self.assertEqual(deps.get(("Cargo.toml", "x25519-dalek")), "high")
        self.assertTrue(any(p == "go.mod" for p, _ in deps))

    def test_manifest_lines_not_double_reported(self):
        lines = [(f.path, f.line) for f in self.findings if f.path in {"package.json", "requirements.txt"}]
        self.assertEqual(len(lines), len(set(lines)))

    def test_alg_none_comparison(self):
        self.assertTrue(self.has("jwt-alg-none", "server.js", "critical", 7))

    def test_ecdh_variable_names_and_curves(self):
        line8 = self.rules_in_line("server.js", 8)
        self.assertIn("ecdh-dh", line8)                # createECDH is key agreement
        self.assertNotIn("ec-signatures", line8)       # prime256v1 here is not a signature
        self.assertFalse(self.has("ecdh-dh", "app/fp.py"))

    def test_cbc_flagged_low(self):
        self.assertTrue(self.has("cbc-unauthenticated", "server.js", "low", 9))

    def test_oaep_sha1_reported_once_as_rsa(self):
        self.assertEqual(self.rules_in_line("app/crypto.py", 5), {"rsa-encryption"})

    # ---- false-positive guards -------------------------------------------------------
    def test_false_positive_file_is_info_only(self):
        non_info = [f for f in self.findings if f.path == "app/fp.py" and f.severity != "info"]
        self.assertEqual(non_info, [], [(f.rule, f.line, f.snippet) for f in non_info])

    def test_disabling_legacy_tls_is_not_flagged(self):
        self.assertFalse(self.has("legacy-tls", "deploy/apache.conf"))

    def test_pq_group_lists_are_not_flagged(self):
        self.assertFalse(self.has("tls-groups-pinned", "deploy/nginx.conf"))
        self.assertFalse(self.has("tls-groups-pinned", "main.go", line=10))
        self.assertFalse(self.has("tls-groups-pinned", "server.js", line=4))
        self.assertFalse(self.has("ssh-kex-pinned", "deploy/sshd_pq_config"))

    def test_cipher_suite_strings_are_not_key_usage(self):
        nginx = {(f.rule, f.line) for f in self.findings if f.path == "deploy/nginx.conf"}
        self.assertFalse(any(line == 2 for _, line in nginx), nginx)

    def test_prose_in_manifests_is_not_a_dependency(self):
        self.assertFalse(any(f.path == "Cargo.toml" and f.line == 3 for f in self.findings))  # "ring buffer"
        self.assertFalse(any(f.path == "package.json" and f.line == 3 for f in self.findings))  # "node-jose"

    # ---- scope -----------------------------------------------------------------------
    def test_vendor_tests_docs_skipped_by_default(self):
        paths = {f.path for f in self.findings}
        self.assertFalse(any(p.startswith(("vendor/", "tests/", "docs/")) for p in paths), paths)
        self.assertGreaterEqual(self.stats["skipped_test_dirs"], 1)
        self.assertGreaterEqual(self.stats["skipped_vendor_dirs"], 1)

    def test_include_flags(self):
        f, _ = pqc_scan.scan(FIXTURE, include_tests=True, include_vendor=True, include_docs=True)
        paths = {x.path for x in f}
        self.assertIn("tests/test_x.py", paths)
        self.assertIn("vendor/lib/rsa_util.py", paths)
        self.assertIn("docs/README.md", paths)

    def test_pqcignore(self):
        self.assertFalse(any(f.path == "app/ignored.py" for f in self.findings))

    # ---- secrets ---------------------------------------------------------------------
    def test_private_key_reported_but_never_printed(self):
        self.assertTrue(self.has("private-key-file", "keys/server.key", "high"))
        for fmt in ("markdown", "json", "text"):
            _, out = run(FIXTURE, "--format", fmt)
            self.assertNotIn("TEST-ONLY-NOT-A-REAL-KEY", out, fmt)
            self.assertNotIn("TEST-ONLY-ENV-VALUE", out, fmt)

    def test_env_file_not_read(self):
        self.assertTrue(self.has("env-file", ".env", "info"))
        self.assertEqual(self.stats["env_files_not_read"], 1)

    def test_redaction(self):
        line = [f for f in self.findings if f.path == "app/crypto.py" and f.line == 29][0]
        self.assertNotIn("supersecretvalue12345", line.snippet)
        blob = [f for f in self.findings if f.path == "app/crypto.py" and f.line == 30][0]
        self.assertNotIn("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY", blob.snippet)
        # code words are not mistaken for secrets
        cs = [f for f in self.findings if f.path == "Services/Crypto.cs" and f.line == 3][0]
        self.assertIn("new Random()", cs.snippet)

    def test_redact_unit(self):
        self.assertIn("[REDACTED]", pqc_scan.redact('api_key = "abc"'))
        self.assertIn("[REDACTED]", pqc_scan.redact("password: hunter2hunter2"))
        self.assertEqual(pqc_scan.redact("token = None"), "token = None")
        self.assertIn("[REDACTED]", pqc_scan.redact("x = " + "a1" * 30))

    # ---- CLI -------------------------------------------------------------------------
    def test_json_output_shape(self):
        code, out = run(FIXTURE, "--format", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(set(data), {"version", "root", "stats", "summary", "findings"})
        self.assertEqual(sum(data["summary"].values()), len(data["findings"]))

    def test_fail_on(self):
        self.assertEqual(run(FIXTURE, "--fail-on", "high", "--format", "text")[0], 1)
        self.assertEqual(run(FIXTURE, "--fail-on", "never", "--format", "text")[0], 0)

    def test_clean_tree_passes_fail_on(self):
        clean = os.path.join(FIXTURE, "app")
        code, _ = run(clean, "--fail-on", "critical", "--format", "text", "--ignore-file", os.devnull)
        self.assertEqual(code, 1)  # app/ has a critical (md5 password) -> still fails
        code, _ = run(os.path.join(FIXTURE, "deploy"), "--fail-on", "critical", "--format", "text")
        self.assertEqual(code, 1)  # nginx TLSv1
        code, _ = run(os.path.join(FIXTURE, "certs"), "--fail-on", "low", "--format", "text")
        self.assertEqual(code, 0)  # only info

    def test_markdown_renders(self):
        _, out = run(FIXTURE)
        self.assertIn("# Post-quantum crypto inventory", out)
        self.assertIn("## CRITICAL", out)
        self.assertIn("| critical | high | medium | low | info |", out)

    def test_bad_path(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            from contextlib import redirect_stderr
            with redirect_stderr(io.StringIO()):
                self.assertEqual(pqc_scan.main(["/nonexistent/path/xyz"]), 2)

    def test_keyword_hints_never_change_results(self):
        """Hints are a speed optimization only: results must be identical without them."""
        kwargs = dict(include_tests=True, include_vendor=True, include_docs=True)
        with_hints, _ = pqc_scan.scan(FIXTURE, **kwargs)
        saved = {r.id: r.hints for r in pqc_scan.RULES}
        try:
            for r in pqc_scan.RULES:
                r.hints = ()
            without, _ = pqc_scan.scan(FIXTURE, **kwargs)
        finally:
            for r in pqc_scan.RULES:
                r.hints = saved[r.id]
        self.assertEqual([f.as_dict() for f in with_hints], [f.as_dict() for f in without])

    def test_every_rule_has_hints(self):
        self.assertEqual([r.id for r in pqc_scan.RULES if not r.hints], [])

    def test_self_scan_is_quiet(self):
        """The skill scripts carry the ignore marker, so vendoring them doesn't fail --fail-on high."""
        f, _ = pqc_scan.scan(os.path.join(ROOT, "skills", "quantum-safe", "scripts"))
        self.assertEqual([x for x in f if x.severity != "info"], [])


class Regressions(unittest.TestCase):
    """Cases the shared fixture does not cover; each uses its own temp tree."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pqcscan-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, name, text):
        full = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_pyca_cipher_modes(self):
        found = pqc_scan.scan_text("c = Cipher(algorithms.AES(k), modes.ECB())", "a.py", "code")
        self.assertEqual([(f.rule, f.severity) for f in found], [("ecb-mode", "critical")])
        found = pqc_scan.scan_text("c = Cipher(algorithms.AES(k), modes.CBC(iv))", "a.py", "code")
        self.assertEqual([(f.rule, f.severity) for f in found], [("cbc-unauthenticated", "low")])
        found = pqc_scan.scan_text("c = Cipher(algorithms.AES(k), modes.GCM(iv))", "a.py", "code")
        self.assertEqual(found, [])

    def test_env_template_is_scanned_but_env_is_not(self):
        self.write(".env", "KMS_KEY_SPEC=RSA_4096\n")
        self.write(".env.example", "KMS_KEY_SPEC=RSA_4096\n")
        findings, stats = pqc_scan.scan(self.root)
        rules = {(f.path, f.rule) for f in findings}
        self.assertIn((".env", "env-file"), rules)
        self.assertIn((".env.example", "kms-asymmetric-spec"), rules)
        self.assertNotIn((".env", "kms-asymmetric-spec"), rules)
        self.assertEqual(stats["env_files_not_read"], 1)

    def test_max_per_rule_truncates(self):
        self.write("a.py", "h = md5(a)\nh = md5(b)\nh = md5(c)\n")
        _, md = run(self.root, "--max-per-rule", "1")
        self.assertIn("and 2 more", md)
        self.assertEqual(md.count("| `a.py:"), 1)

    def test_max_per_rule_rejects_non_positive(self):
        for bad in ("0", "-1"):
            with self.subTest(bad=bad), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    run(self.root, "--max-per-rule", bad)
                self.assertEqual(cm.exception.code, 2)

    # ---- A-002: secret redaction & inline PEM block suppression ----------------------
    def test_inline_pem_private_key_body_never_printed(self):
        pem = (
            'KEY = """\n'
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7o4\n"
            "ab+RS256+cd1234567890==\n"
            "a/X25519/b12345678901==\n"
            "-----END PRIVATE KEY-----\n"
            '"""\n'
        )
        found = pqc_scan.scan_text(pem, "leak.py", "code")
        self.assertEqual([f.rule for f in found], ["private-key-inline"])
        joined = "\n".join(f.snippet for f in found)
        self.assertNotIn("ab+RS256", joined)
        self.assertNotIn("a/X25519", joined)

    def test_redact_quoted_spaces_uri_creds_bearer_and_short_secrets(self):
        s1 = pqc_scan.redact('password = "my super secret passphrase" # rsa-oaep')
        self.assertNotIn("super", s1)
        self.assertNotIn("passphrase", s1)
        s2 = pqc_scan.redact("url = 'postgres://admin:SuperSecretPass99@db.local/app?ssl=TLSv1'")
        self.assertNotIn("SuperSecretPass99", s2)
        s3 = pqc_scan.redact('header = "Authorization: Bearer eyJhbGciOiJub25lIn0.payload.sig"')
        self.assertNotIn("eyJhbGci", s3)
        s4 = pqc_scan.redact("client_secret: MyPass1")
        self.assertNotIn("MyPass1", s4)

    # ---- A-014: combined cert+key PEM bundles, PKCS#12 exports, raw .key -------------
    def test_keyfile_bundles_bag_attributes_and_raw_key(self):
        self.write(
            "haproxy_bundle.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
        )
        self.write(
            "exported.pem",
            ("Bag Attributes\n    friendlyName: prod-key\n" * 6)
            + "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----\n",
        )
        self.write("raw.key", "opaque-raw-key-material-no-pem-header\n")
        findings, _ = pqc_scan.scan(self.root)
        by_path = {f.path: (f.rule, f.severity) for f in findings}
        self.assertEqual(by_path.get("haproxy_bundle.pem"), ("private-key-file", "high"))
        self.assertEqual(by_path.get("exported.pem"), ("private-key-file", "high"))
        self.assertEqual(by_path.get("raw.key"), ("private-key-file", "high"))

    # ---- A-015: linear-time redaction (no O(n^3) ReDoS) ------------------------------
    def test_redact_no_redos(self):
        import time as _time
        t0 = _time.monotonic()
        pqc_scan.redact("RSA " + "secret." * 550 + "!")
        self.assertLess(_time.monotonic() - t0, 0.2)

    # ---- A-017: 256-bit curve priority over P-384/P-521 ------------------------------
    def test_256_bit_curves_prioritized_over_384_plus(self):
        self.write("a.go", "k1, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)\n")
        self.write("b.go", "k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n")
        findings, _ = pqc_scan.scan(self.root)
        ec = [f for f in findings if f.rule == "ec-signatures"]
        self.assertEqual(len(ec), 2)
        self.assertEqual(ec[0].path, "b.go")
        self.assertEqual(ec[0].curve_tier, "256-bit")
        self.assertEqual(ec[1].path, "a.go")
        self.assertEqual(ec[1].curve_tier, "384-plus")

    def test_p256_ca_cert_flagged_high(self):
        import base64 as _b64
        der = b"\x30\x20" + pqc_scan.OID_SECP256R1 + pqc_scan.OID_BASIC_CONSTRAINTS + b"\x04\x05\x30\x03\x01\x01\xff"
        pem = "-----BEGIN CERTIFICATE-----\n" + _b64.b64encode(der).decode("ascii") + "\n-----END CERTIFICATE-----\n"
        self.write("ca.crt", pem)
        findings, _ = pqc_scan.scan(self.root)
        self.assertTrue(any(f.rule == "p256-ca-cert" and f.severity == "high" and f.curve_tier == "256-bit" for f in findings), findings)

    # ---- A-018: 12 verified false negatives ------------------------------------------
    def test_false_negative_regressions(self):
        cases = [
            ("a.py", "sig = Falcon512.sign(msg)", "prestandard-pq"),
            ("a.py", "from Crypto.Cipher import  DES", "weak-cipher-des"),
            ("a.java", "alg = JWSAlgorithm.RS1024;", "rsa-keys-signatures"),
            ("a.java", "alg = SignatureAlgorithm.ES128;", "ec-signatures"),
            ("a.js", "secureProtocol: 'TLSv1_method'", "legacy-tls"),
            ("a.go", "MinVersion: tls.VersionSSL30", "legacy-tls"),
            ("a.rs", "let s = p256::ecdh::EphemeralSecret::random(&mut rng);", "ecdh-dh"),
            ("a.rs", "use x_wing::EncapsulationKey;", "pq-present"),
            ("a.py", "params = dh.generate_parameters(2, 2048)", "ecdh-dh"),
            ("a.py", "sig = key.sign(msg, padding.PSS(mgf=None, salt_length=0), hashes.SHA256())", "rsa-keys-signatures"),
            ("a.java", 'KeyPairGenerator.getInstance("DH")', "ecdh-dh"),
            ("a.js", "crypto.getDiffieHellman('modp14')", "ecdh-dh"),
            ("a.js", "padding: crypto.constants.RSA_PKCS1_PSS_PADDING", "rsa-keys-signatures"),
            ("a.sh", "openssl genpkey -algorithm RSA -out k.pem", "rsa-keys-signatures"),
            ("a.c", 'SSL_set1_groups_list(ssl, "X25519:P-256");', "tls-groups-pinned"),
            ("Caddyfile", "curves x25519 secp256r1", "tls-groups-pinned"),
            ("main.tf", 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"', "tls-groups-pinned"),
        ]
        for fname, text, expected in cases:
            kind = pqc_scan.classify(os.path.basename(fname)) or "code"
            rules = {f.rule for f in pqc_scan.scan_text(text, fname, kind)}
            with self.subTest(fname=fname, text=text):
                self.assertIn(expected, rules, f"Expected {expected}, got {rules}")

    def test_utf16_and_deploy_env_dir_scanned(self):
        ps1 = os.path.join(self.root, "win.ps1")
        with open(ps1, "wb") as fh:
            fh.write("using System; $r = [RSA]::Create(2048)\n".encode("utf-16"))
        self.write("deploy/env/nginx.conf", "ssl_protocols TLSv1;\n")
        findings, _ = pqc_scan.scan(self.root)
        paths = {(f.path, f.rule) for f in findings}
        self.assertIn(("win.ps1", "rsa-keys-signatures"), paths)
        self.assertIn(("deploy/env/nginx.conf", "legacy-tls"), paths)

    # ---- A-036: 7 verified false positives & silent suppressions ---------------------
    def test_false_positive_and_suppression_regressions(self):
        # Java RSA/ECB/OAEP is RSA-OAEP, not critical ECB mode
        java_oaep = pqc_scan.scan_text('Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', "A.java", "code")
        self.assertEqual({f.rule for f in java_oaep}, {"rsa-encryption"})
        # Negated OpenSSL ciphers (!3DES:!RC4:!MD5) must not fire
        neg = pqc_scan.scan_text("ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4:!SHA1;", "nginx.conf", "config")
        self.assertEqual(neg, [])
        # Defensive JWT alg !== 'none' and throwing on === 'none' must not fire
        self.assertEqual(pqc_scan.scan_text("if (header.alg !== 'none') verify(t);", "a.js", "code"), [])
        self.assertEqual(pqc_scan.scan_text("if (header.alg === 'none') throw new Error('bad');", "a.js", "code"), [])
        # Generic encrypt_file() is not PGP
        self.assertEqual(pqc_scan.scan_text("encrypt_file(path, aes_key)", "a.py", "code"), [])
        # Comment containing 'auto' must not suppress a classical curve pin
        pin = pqc_scan.scan_text("ssl_ecdh_curve prime256v1; # auto generated by terraform", "nginx.conf", "config")
        self.assertIn("tls-groups-pinned", {f.rule for f in pin})
        # Commented requirements.txt lines must not trigger dependency findings
        deps = pqc_scan.scan_manifest("# Do not use pycrypto or rsa\nrequests==2.32.0 # replaces pycrypto\n", "requirements.txt", "python")
        self.assertEqual(deps, [])

    # ---- A-037: symlink escape protection --------------------------------------------
    @unittest.skipIf(os.name == "nt", "symlinks require privilege on Windows")
    def test_file_symlink_outside_root_is_skipped(self):
        outside = tempfile.mkdtemp(prefix="pqcscan-out-")
        self.addCleanup(shutil.rmtree, outside, True)
        target = os.path.join(outside, "secret.py")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("rsa.generate_private_key(65537, 2048)\n")
        os.symlink(target, os.path.join(self.root, "linked_secret.py"))
        findings, _ = pqc_scan.scan(self.root)
        self.assertEqual([f for f in findings if f.path == "linked_secret.py"], [])

    # ---- A-038: cross-file severity alignment ----------------------------------------
    def test_severity_alignment_ssh_rsa_hmac_sha1_and_kms(self):
        ssh_cfg = pqc_scan.scan_text("HostKeyAlgorithms +ssh-rsa", "sshd_config", "config")
        self.assertTrue(any(f.severity == "critical" for f in ssh_cfg), ssh_cfg)
        ssh_neg = pqc_scan.scan_text("HostKeyAlgorithms -ssh-rsa", "sshd_config", "config")
        self.assertEqual(ssh_neg, [])
        hmac_f = pqc_scan.scan_text("mac = hmac.new(key, msg, hashlib.sha1)", "a.py", "code")
        self.assertEqual([(f.rule, f.severity) for f in hmac_f], [("weak-hash-sha1", "low")])
        kms_enc = pqc_scan.scan_text('key_usage = "ENCRYPT_DECRYPT"\nkey_spec = "RSA_2048"\n', "kms.tf", "config")
        self.assertTrue(any(f.rule == "kms-asymmetric-spec" and f.severity == "high" for f in kms_enc), kms_enc)

    # ---- A-039: CLI/ignore/output contract fixes -------------------------------------
    def test_missing_explicit_ignore_file_exits_2(self):
        with redirect_stderr(io.StringIO()):
            code, _ = run(self.root, "--ignore-file", os.path.join(self.root, "does-not-exist.ignore"))
        self.assertEqual(code, 2)

    def test_pqcignore_normalizes_dot_slash_and_backslashes(self):
        self.write("app/a.py", "rsa.generate_private_key(65537, 2048)\n")
        self.write("app/b.py", "rsa.generate_private_key(65537, 2048)\n")
        self.write(".pqcignore", "./app/a.py\napp\\b.py\n")
        findings, _ = pqc_scan.scan(self.root)
        self.assertEqual(findings, [])

    def test_ignore_file_marker_must_be_header_comment(self):
        code = "\n" * 15 + 'doc = "mention pqc-scan: ignore-file in docs"\nrsa.generate_private_key(65537, 2048)\n'
        found = pqc_scan.scan_text(code, "a.py", "code")
        self.assertTrue(any(f.rule == "rsa-keys-signatures" for f in found))

    def test_render_text_caps_per_severity_rule_and_reports_truncation(self):
        self.write("a.py", "h1 = md5(password)\nh2 = md5(password)\nh3 = md5(cache_key)\n")
        _, txt = run(self.root, "--format", "text", "--max-per-rule", "1")
        self.assertIn("[CRITICAL] weak-hash-md5", txt)
        self.assertIn("[LOW] weak-hash-md5", txt)
        self.assertIn("truncated", txt.lower())


if __name__ == "__main__":
    unittest.main()
