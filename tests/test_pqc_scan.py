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

    # ---- classify / pem_label / is_ignored ------------------------------------
    def test_classify(self):
        self.assertEqual(pqc_scan.classify("app.py"), "code")
        self.assertEqual(pqc_scan.classify("main.go"), "code")
        self.assertEqual(pqc_scan.classify("Dockerfile"), "config")
        self.assertEqual(pqc_scan.classify("config.yaml"), "config")
        self.assertEqual(pqc_scan.classify(".env"), "envfile")
        self.assertEqual(pqc_scan.classify(".env.example"), "config")
        self.assertEqual(pqc_scan.classify("id_rsa"), "keyfile")
        self.assertEqual(pqc_scan.classify("key.pem"), "keyfile")
        self.assertEqual(pqc_scan.classify("requirements.txt"), "manifest:python")
        self.assertEqual(pqc_scan.classify("package.json"), "manifest:npm")
        self.assertEqual(pqc_scan.classify("go.mod"), "manifest:go")
        self.assertEqual(pqc_scan.classify("README.md"), "doc")
        self.assertIsNone(pqc_scan.classify("image.png"))

    def test_pem_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = os.path.join(tmp, "key.pem")
            with open(key, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n")
            self.assertEqual(pqc_scan.pem_label(key), "RSA PRIVATE KEY")
            with open(os.path.join(tmp, "id.pub"), "w", encoding="utf-8") as fh:
                fh.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n")
            self.assertEqual(pqc_scan.pem_label(os.path.join(tmp, "id.pub")), "ssh-ed25519")
            self.assertIsNone(pqc_scan.pem_label(os.path.join(tmp, "missing.pem")))

    def test_is_ignored(self):
        ignores = [("app/*.py", None), ("src/legacy.py", 12), ("deploy/", None)]
        self.assertTrue(pqc_scan.is_ignored("app/x.py", 5, ignores))
        self.assertTrue(pqc_scan.is_ignored("src/legacy.py", 12, ignores))
        self.assertFalse(pqc_scan.is_ignored("src/legacy.py", 13, ignores))
        self.assertTrue(pqc_scan.is_ignored("deploy/f.conf", 1, ignores))
        self.assertFalse(pqc_scan.is_ignored("other.py", 1, ignores))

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
        """The scanner file carries the ignore marker, so vendoring it doesn't flag its own patterns."""
        f, _ = pqc_scan.scan(os.path.join(ROOT, "skills", "quantum-safe", "scripts"))
        self.assertEqual([x for x in f if x.path == "pqc_scan.py"], [])


class Regressions(unittest.TestCase):
    """Cases the shared fixture does not cover; each uses its own temp tree."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pqcscan-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as fh:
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


if __name__ == "__main__":
    unittest.main()
