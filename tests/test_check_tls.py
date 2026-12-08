"""Behavioral regression tests for skills/quantum-safe/scripts/check_tls.sh (stdlib only)."""

import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "skills", "quantum-safe", "scripts", "check_tls.sh")


def _find_openssl_35():
    candidates = [
        os.environ.get("OPENSSL", ""),
        shutil.which("openssl") or "",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ]
    for c in candidates:
        if not c or not os.path.isfile(c):
            continue
        try:
            out = subprocess.check_output([c, "version"], text=True, stderr=subprocess.STDOUT)
        except OSError:
            continue
        m = re.match(r"OpenSSL\s+(\d+)\.(\d+)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            return c
    return None


@unittest.skipIf(os.name == "nt", "check_tls.sh requires bash")
class CheckTlsUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="checktls-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_fake_openssl(self, body: str) -> str:
        path = os.path.join(self.tmp, "fake_openssl.sh")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write('if [ "${1:-}" = "version" ]; then echo "OpenSSL 3.5.10 1 Jan 2026"; exit 0; fi\n')
            fh.write(body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def _run(self, args, fake_openssl=None, timeout=5):
        env = os.environ.copy()
        if fake_openssl:
            env["OPENSSL"] = fake_openssl
        return subprocess.run(
            ["bash", SCRIPT, *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_help_prints_all_exit_codes(self):
        res = self._run(["--help"])
        self.assertEqual(res.returncode, 2)
        for token in ("0 ", "1 ", "2 ", "3 "):
            self.assertIn(token, res.stdout)

    def test_trailing_servername_missing_arg_exits_fast(self):
        res = self._run(["example.com", "--servername"], timeout=3)
        self.assertEqual(res.returncode, 2)

    def test_classical_preferred_default_does_not_pass(self):
        fake = self._make_fake_openssl(
            'groups=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "-groups" ]; then groups="$2"; shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            'echo "Protocol version: TLSv1.3"\n'
            'if [ "$groups" = "X25519MLKEM768" ]; then\n'
            '  echo "Negotiated TLS1.3 group: X25519MLKEM768"\n'
            'else\n'
            '  echo "Negotiated TLS1.3 group: X25519"\n'
            'fi\n'
        )
        res = self._run(["example.com"], fake_openssl=fake)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("default:", res.stdout)

    def test_cnsa_p384_server_passes_with_also_p384(self):
        fake = self._make_fake_openssl(
            'groups=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "-groups" ]; then groups="$2"; shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            'case "$groups" in\n'
            '  ""|*SecP384r1MLKEM1024*)\n'
            '    echo "Protocol version: TLSv1.3"\n'
            '    echo "Negotiated TLS1.3 group: SecP384r1MLKEM1024"\n'
            '    ;;\n'
            '  *P-384*)\n'
            '    echo "Protocol version: TLSv1.3"\n'
            '    echo "Peer Temp Key: ECDH, secp384r1, 384 bits"\n'
            '    ;;\n'
            '  *)\n'
            '    echo "alert handshake failure" >&2\n'
            '    exit 1\n'
            '    ;;\n'
            'esac\n'
        )
        res = self._run(["cnsa.example.com", "--also-p384"], fake_openssl=fake)
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn("p384-pq:", res.stdout)
        self.assertIn("secp384r1", res.stdout)
        self.assertNotIn("OK ECDH ", res.stdout)

    def test_nist_curve_not_truncated_to_ecdh(self):
        fake = self._make_fake_openssl(
            'echo "Protocol version: TLSv1.2"\n'
            'echo "Peer Temp Key: ECDH, prime256v1, 256 bits"\n'
        )
        res = self._run(["legacy.example.com"], fake_openssl=fake)
        self.assertEqual(res.returncode, 1)
        self.assertIn("OK prime256v1 TLSv1.2", res.stdout)

    def test_ip_literal_omits_sni_unless_explicit(self):
        log_path = os.path.join(self.tmp, "args.log")
        fake = self._make_fake_openssl(
            f'printf "%s\\n" "$*" >> "{log_path}"\n'
            'echo "Protocol version: TLSv1.3"\n'
            'echo "Negotiated TLS1.3 group: X25519MLKEM768"\n'
        )
        res = self._run(["127.0.0.1:8443"], fake_openssl=fake)
        self.assertEqual(res.returncode, 0, res.stdout)
        with open(log_path, encoding="utf-8") as fh:
            logged = fh.read()
        self.assertNotIn("-servername", logged)

        os.remove(log_path)
        res2 = self._run(["127.0.0.1:8443", "--servername", "app.example.com"], fake_openssl=fake)
        self.assertEqual(res2.returncode, 0, res2.stdout)
        with open(log_path, encoding="utf-8") as fh:
            logged2 = fh.read()
        self.assertIn("-servername app.example.com", logged2)


@unittest.skipIf(os.name == "nt" or _find_openssl_35() is None, "Needs bash and local OpenSSL 3.5+")
class CheckTlsLoopback(unittest.TestCase):
    def setUp(self):
        self.ossl = _find_openssl_35()
        self.tmp = tempfile.mkdtemp(prefix="checktls-live-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key = os.path.join(self.tmp, "key.pem")
        self.cert = os.path.join(self.tmp, "cert.pem")
        subprocess.check_call(
            [self.ossl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
             "-keyout", self.key, "-out", self.cert, "-days", "1", "-nodes", "-subj", "/CN=localhost"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def _start_server(self, extra_args):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        proc = subprocess.Popen(
            [self.ossl, "s_server", "-accept", f"127.0.0.1:{port}", "-key", self.key, "-cert", self.cert,
             "-www", *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        def _stop():
            proc.kill()
            proc.wait(timeout=3)
        self.addCleanup(_stop)
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        return port

    def test_loopback_pq_default_vs_serverpref_classical(self):
        env = os.environ.copy()
        env["OPENSSL"] = self.ossl

        port_ok = self._start_server(["-groups", "X25519MLKEM768:X25519:P-256"])
        r_ok = subprocess.run(["bash", SCRIPT, f"127.0.0.1:{port_ok}"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout)

        port_bad = self._start_server(["-groups", "X25519:X25519MLKEM768", "-serverpref"])
        r_bad = subprocess.run(["bash", SCRIPT, f"127.0.0.1:{port_bad}"], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(r_bad.returncode, 1, r_bad.stdout)


if __name__ == "__main__":
    unittest.main()
