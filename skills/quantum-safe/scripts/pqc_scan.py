#!/usr/bin/env python3
# pqc-scan: ignore-file
"""
pqc_scan.py - read-only inventory of quantum-vulnerable and legacy cryptography.

Part of the `quantum-safe` agent skill. Python 3.9+, standard library only.

What it does
  Walks a source tree and reports candidate uses of RSA, ECDH/X25519/DH, ECDSA/EdDSA/DSA,
  legacy ciphers/hashes/TLS versions, pre-standard post-quantum names, TLS/SSH settings that
  pin classical-only groups, crypto dependencies, and key material present in the repo.
  It also reports post-quantum algorithms that are already in use (info).

What it never does
  Modify files, make network calls, print private-key contents, or print secret values.
  Matched lines are redacted (URI creds, Bearer tokens, key=value secrets, long blobs) and truncated.

Findings are candidates for human/agent review, not verdicts.
Files with a standalone header comment "pqc-scan: ignore-file" in lines 1-10 are skipped.

Usage
  python3 pqc_scan.py [PATH] [--format markdown|json|text] [--include-tests] [--include-docs]
                      [--include-vendor] [--fail-on critical|high|medium|low|never]
                      [--max-per-rule N] [--ignore-file FILE]

Exit codes
  0  no finding at or above --fail-on (default: never fail)
  1  at least one finding at or above --fail-on
  2  usage error
"""

import argparse
import base64
import fnmatch
import json
import os
import re
import stat
import sys
from typing import Dict, Iterable, List, Optional, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from pqc_rules import (  # noqa: E402
    CODE_EXT,
    CONFIG_EXT,
    CONFIG_NAMES,
    CURVE_256_RE,
    CURVE_384_RE,
    CURVE_RULES,
    DEP_MANIFESTS,
    DEP_TEMPLATES,
    DEPENDENCIES,
    DOC_EXT,
    ENV_FILE_RE,
    ENV_SAFE_RE,
    HMAC_LINE,
    IGNORE_HDR_RE,
    KEY_EXT,
    OID_BASIC_CONSTRAINTS,
    OID_SECP256R1,
    PEM_PRIV_BEGIN,
    PEM_PRIV_END,
    PRIVATE_KEY_NAMES,
    RULE_HINTS,
    RULES,
    Rule,
    SEVERITY_ORDER,
    SKIP_DIRS,
    SKIP_FILE_RE,
    SKIP_FILES,
    SUPERSEDES,
    TEST_DIRS,
    TEST_FILE_RE,
    VENDOR_DIRS,
)

__version__ = "1.0.0"
MAX_FILE_BYTES = 1_500_000

# --------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------

_SECRET_KEY_WORDS = (
    "secret", "password", "passwd", "pwd", "token", "api_key", "api-key", "apikey",
    "private_key", "private-key", "access_key", "access-key", "credential", "auth_key",
    "auth-key", "signing_key", "signing-key", "encryption_key", "encryption-key", "jwt_key", "jwt-key",
)
_SECRET_KV = re.compile(
    r"""(?<![\w.-])([\w.-]+)(\s*[:=]\s*|"\s*:\s*)(?:(["'])((?:\\.|(?!\3).)*)\3|([^\s,;}"']+))"""
)
_URI_CRED = re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)", re.IGNORECASE)
_BEARER_TOK = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_LONG_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{40,}")
_HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_NON_SECRET_WORDS = {"none", "null", "true", "false", "undefined", "new", "env"}


def _redact_kv(m) -> str:
    key = m.group(1)
    klow = key.lower()
    if not any(w in klow for w in _SECRET_KEY_WORDS):
        return m.group(0)
    sep, quote, uval = m.group(2), m.group(3), m.group(5)
    if quote is not None:
        return key + sep + quote + "[REDACTED]" + quote
    val = uval or ""
    if "(" in val or val.lower() in _NON_SECRET_WORDS or val.startswith(("$", "{", "[")) or len(val) < 4:
        return m.group(0)
    return key + sep + "[REDACTED]"


def redact(line: str, max_len: int = 180) -> str:
    out = _URI_CRED.sub(r"\1[REDACTED]\3", line)
    out = _BEARER_TOK.sub(r"\1[REDACTED]", out)
    out = _SECRET_KV.sub(_redact_kv, out)
    out = _LONG_BLOB.sub("[REDACTED]", out)
    out = _HEX_BLOB.sub("[REDACTED]", out)
    out = out.strip()
    if len(out) > max_len:
        out = out[: max_len - 1] + "…"
    return out


# --------------------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------------------


class Finding:
    __slots__ = ("rule", "severity", "category", "title", "path", "line", "snippet", "advice", "curve_tier")

    def __init__(self, rule, severity, category, title, path, line, snippet, advice, curve_tier=None):
        self.rule = rule
        self.severity = severity
        self.category = category
        self.title = title
        self.path = path
        self.line = line
        self.snippet = snippet
        self.advice = advice
        self.curve_tier = curve_tier

    def as_dict(self) -> Dict:
        d = {k: getattr(self, k) for k in self.__slots__ if k != "curve_tier"}
        if self.curve_tier is not None:
            d["curve_tier"] = self.curve_tier
        return d


def _norm_ignore_pat(pat: str) -> str:
    pat = pat.replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    return pat


def load_ignore(root: str, ignore_file: Optional[str]) -> List[Tuple[str, Optional[int]]]:
    path = ignore_file or os.path.join(root, ".pqcignore")
    entries: List[Tuple[str, Optional[int]]] = []
    if not os.path.exists(path) or os.path.isdir(path):
        return entries
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            item = raw.split("#", 1)[0].strip()
            if not item:
                continue
            m = re.match(r"^(.*?):(\d+)$", item)
            if m:
                entries.append((_norm_ignore_pat(m.group(1)), int(m.group(2))))
            else:
                entries.append((_norm_ignore_pat(item), None))
    return entries


def is_ignored(rel: str, line: Optional[int], ignores: List[Tuple[str, Optional[int]]]) -> bool:
    for pattern, pline in ignores:
        if fnmatch.fnmatch(rel, pattern) or rel == pattern or rel.startswith(pattern.rstrip("/") + "/"):
            if pline is None or pline == line:
                return True
    return False


def classify(name: str) -> Optional[str]:
    lower = name.lower()
    if lower in SKIP_FILES or SKIP_FILE_RE.search(lower):
        return None
    if ENV_FILE_RE.match(name):
        return "config" if ENV_SAFE_RE.search(name) else "envfile"
    if lower in PRIVATE_KEY_NAMES:
        return "keyfile"
    _, ext = os.path.splitext(lower)
    if ext in KEY_EXT:
        return "keyfile"
    for eco, names in DEP_MANIFESTS.items():
        for n in names:
            if fnmatch.fnmatch(lower, n):
                return "manifest:" + eco
    if lower.startswith("requirements") and lower.endswith(".txt"):
        return "manifest:python"
    if ext in CODE_EXT:
        return "code"
    if lower in CONFIG_NAMES or ext in CONFIG_EXT or lower.startswith("dockerfile") \
            or lower.endswith("_config") or lower.startswith("nginx") and ext in {".conf", ""}:
        return "config"
    if ext in DOC_EXT:
        return "doc"
    return None


def _is_venv_dir(path: str) -> bool:
    return (os.path.isfile(os.path.join(path, "pyvenv.cfg"))
            or os.path.isfile(os.path.join(path, "bin", "activate"))
            or os.path.isfile(os.path.join(path, "Scripts", "activate")))


def _within_root(real_root: str, path: str) -> bool:
    try:
        return os.path.commonpath([real_root, os.path.realpath(path)]) == real_root
    except ValueError:
        return False


def iter_files(root: str, include_tests: bool, include_vendor: bool, include_docs: bool,
               stats: Dict[str, int]) -> Iterable[Tuple[str, str, str]]:
    real_root = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in dirnames:
            if d in SKIP_DIRS or (d.startswith(".") and d not in {".github", ".gitlab", ".circleci", ".devcontainer", ".ssh", ".config"}):
                continue
            if d == "env" and _is_venv_dir(os.path.join(dirpath, d)):
                continue
            if not include_vendor and d in VENDOR_DIRS:
                stats["skipped_vendor_dirs"] += 1
                continue
            if not include_tests and d.lower() in TEST_DIRS:
                stats["skipped_test_dirs"] += 1
                continue
            keep.append(d)
        dirnames[:] = sorted(keep)
        for fn in sorted(filenames):
            kind = classify(fn)
            if kind is None:
                continue
            if kind == "doc" and not include_docs:
                continue
            if not include_tests and TEST_FILE_RE.search(fn):
                stats["skipped_test_files"] += 1
                continue
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) and not _within_root(real_root, full):
                continue
            try:
                if not stat.S_ISREG(os.stat(full).st_mode):
                    continue
            except OSError:
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            yield full, rel, kind


def read_text(path: str) -> Optional[str]:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _inspect_keyfile(path: str) -> Tuple[Optional[str], bool, bool]:
    """Return (first_label, has_private_key, is_p256_ca_cert) without returning key material."""
    first_label: Optional[str] = None
    is_p256_ca = False
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None, False, False
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES)
    except OSError:
        return None, False, False
    text = raw.decode("ascii", errors="replace")
    for m in re.finditer(r"-----BEGIN ([A-Z0-9 ]{3,40})-----", text):
        lbl = m.group(1)
        if first_label is None:
            first_label = lbl
        if "PRIVATE KEY" in lbl:
            return lbl, True, False
    if first_label is None:
        m = re.match(r"(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-[\w@.-]+)\s", text)
        if m:
            first_label = m.group(1)
    if first_label == "CERTIFICATE":
        for cm in re.finditer(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----", text):
            try:
                der = base64.b64decode("".join(cm.group(1).split()), validate=False)
            except Exception:
                continue
            bc = der.find(OID_BASIC_CONSTRAINTS)
            if OID_SECP256R1 in der and bc != -1 and b"\x01\x01\xff" in der[bc:bc + 24]:
                is_p256_ca = True
                break
    return first_label, False, is_p256_ca


def scan_keyfile(full: str, rel: str) -> List[Finding]:
    name = os.path.basename(rel).lower()
    _, ext = os.path.splitext(name)
    skip_pem = ext in {".p12", ".pfx", ".jks", ".keystore", ".der", ".gpg"}
    label, has_priv, is_p256_ca = (None, False, False) if skip_pem else _inspect_keyfile(full)
    public_labels = {"CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY", "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}
    is_raw_key = ext == ".key" and (label is None or (label not in public_labels and not label.startswith(("ssh-", "ecdsa-", "sk-"))))
    if name in PRIVATE_KEY_NAMES or has_priv or ext in {".ppk", ".p8"} or is_raw_key:
        return [Finding("private-key-file", "high", "secret", "Private key file in the repository (not read)",
                        rel, None, label or ext or name,
                        "Do not open or print it. Tell the user: remove from the repo, move to a secret "
                        "manager, rotate the key, and purge it from git history if it was committed.")]
    if ext in {".p12", ".pfx", ".jks", ".keystore"}:
        return [Finding("keystore-file", "high", "secret", "Keystore file in the repository (not read)",
                        rel, None, ext,
                        "May contain private keys. Do not open it. Tell the user to move it to a secret "
                        "manager and rotate if it is real.")]
    if is_p256_ca:
        return [Finding("p256-ca-cert", "high", "pki", "ECDSA P-256 CA certificate (Chrome distrusts WebPKI P-256 CA chains 2027-03-15)",
                        rel, None, "CERTIFICATE (ECDSA P-256 CA)",
                        "Chrome blocks public WebPKI chains with any P-256 CA key starting 2027-03-15 (no grandfathering). "
                        "Switch WebPKI issuance to a P-384 / RSA-3072+ CA chain; plan MTCs (public) or ML-DSA (private PKI).",
                        curve_tier="256-bit")]
    if label:
        sev = "critical" if label == "ssh-dss" else "info"
        return [Finding("key-material-file", sev, "pki", "Certificate / public key file",
                        rel, None, label,
                        "Check its algorithm (`openssl x509 -noout -text -in FILE | grep -E 'Public Key|ASN1 OID|CA:'`). "
                        "Ensure public WebPKI chains have no P-256 CA keys before 2027-03-15; internal PKI can plan ML-DSA.")]
    return []


def _strip_manifest_comment(line: str, eco: str) -> str:
    if eco in {"python", "ruby", "rust"}:
        return line.split("#", 1)[0]
    if eco == "go":
        return line.split("//", 1)[0]
    return line


def scan_manifest(text: str, rel: str, eco: str) -> List[Finding]:
    found: List[Finding] = []
    lines = text.splitlines()
    template = DEP_TEMPLATES[eco]
    for name, sev, note in DEPENDENCIES.get(eco, []):
        is_regex = any(ch in name for ch in "\\[]*+")
        body = name if is_regex else re.escape(name)
        rx = re.compile(template.replace("{n}", body), re.IGNORECASE)
        for i, raw in enumerate(lines, 1):
            line = _strip_manifest_comment(raw, eco)
            if line and rx.search(line):
                found.append(Finding("dependency", sev, "dependency", "Crypto dependency: " + name.replace("\\", ""),
                                     rel, i, redact(raw), note))
                break
    return found


def _first_match(rule: Rule, line: str):
    if not rule.negation_aware:
        return rule.regex.search(line)
    for m in rule.regex.finditer(line):
        start = m.start()
        before = line[max(0, start - 3):start]
        if before.endswith(("!", "NO_", "no_", "No_")):
            continue
        if before.endswith("-") and (start < 2 or not (line[start - 2].isalnum() or line[start - 2] == "_")):
            continue
        return m
    return None


def _has_header_ignore(lines: List[str]) -> bool:
    return any(IGNORE_HDR_RE.match(ln) for ln in lines[:10])


def _code_before_comment(line: str) -> str:
    m = re.search(r"\s(?:#|//)", line)
    return line[:m.start()] if m else line


def _classify_curve_tier(rule_id: str, line: str) -> Optional[str]:
    if rule_id not in CURVE_RULES:
        return None
    if CURVE_256_RE.search(line):
        return "256-bit"
    if CURVE_384_RE.search(line):
        return "384-plus"
    return None


def scan_text(text: str, rel: str, kind: str, stats: Optional[Dict[str, int]] = None) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()
    if _has_header_ignore(lines):
        if stats is not None:
            stats["skipped_ignored_files"] = stats.get("skipped_ignored_files", 0) + 1
        return findings
    if kind == "doc":
        applicable = [r for r in RULES if {"code", "config", "doc"} & set(r.applies_to)]
    else:
        applicable = [r for r in RULES if kind in r.applies_to]
    lower = text.lower()
    applicable = [r for r in applicable if not r.hints or any(h in lower for h in r.hints)]
    applicable = [r for r in applicable if r.hints or r.prefilter.search(text)]
    if not applicable:
        return findings
    in_priv_block = False
    for i, line in enumerate(lines, 1):
        if in_priv_block:
            if PEM_PRIV_END.search(line):
                in_priv_block = False
            continue
        if PEM_PRIV_BEGIN.search(line):
            in_priv_block = True
        if len(line) > 4000:
            line = line[:4000]
        hits: List[Finding] = []
        low = line.lower()
        code_part = _code_before_comment(line)
        for rule in applicable:
            if rule.hints and not any(h in low for h in rule.hints):
                continue
            m = _first_match(rule, line)
            if not m:
                continue
            if rule.suppress_if is not None:
                target = code_part if rule.id in {"ec-signatures", "ecdh-dh", "tls-groups-pinned"} else line
                if rule.suppress_if.search(target):
                    continue
            if rule.require_context is not None:
                window = "\n".join(lines[max(0, i - 3):i])
                if not rule.require_context.search(window):
                    continue
            sev = rule.severity
            if rule.escalate_if is not None and rule.escalate_to:
                esc_text = "\n".join(lines[max(0, i - 3):min(len(lines), i + 2)]) if rule.id == "kms-asymmetric-spec" else line
                if not (rule.id == "weak-hash-sha1" and HMAC_LINE.search(line)) and rule.escalate_if.search(esc_text):
                    sev = rule.escalate_to
            snippet = m.group(0) if rule.redact_match else redact(line)
            tier = _classify_curve_tier(rule.id, line)
            hits.append(Finding(rule.id, sev, rule.category, rule.title, rel, i, snippet, rule.advice, tier))
        if len(hits) > 1:
            ids = {h.rule for h in hits}
            dropped = set()
            for winner, losers in SUPERSEDES.items():
                if winner in ids:
                    dropped |= (ids - {winner}) if "*" in losers else losers
            if any(h.rule == "kms-asymmetric-spec" and h.severity == "high" for h in hits):
                dropped.add("rsa-encryption")
            hits = [h for h in hits if h.rule not in dropped]
        findings.extend(hits)
    return findings


def scan(root: str, include_tests: bool = False, include_vendor: bool = False,
         include_docs: bool = False, ignore_file: Optional[str] = None) -> Tuple[List[Finding], Dict[str, int]]:
    root = os.path.abspath(root)
    stats = {"files_scanned": 0, "skipped_test_dirs": 0, "skipped_test_files": 0,
             "skipped_vendor_dirs": 0, "skipped_large_or_binary": 0, "skipped_ignored_files": 0,
             "env_files_not_read": 0}
    ignores = load_ignore(root, ignore_file)
    findings: List[Finding] = []
    for full, rel, kind in iter_files(root, include_tests, include_vendor, include_docs, stats):
        if is_ignored(rel, None, [(p, l) for p, l in ignores if l is None]):
            continue
        if kind == "envfile":
            stats["env_files_not_read"] += 1
            findings.append(Finding("env-file", "info", "secret", "Environment file present (not read)",
                                    rel, None, os.path.basename(rel),
                                    "Not scanned to avoid exposing secrets. Check by hand which keys/algorithms "
                                    "it configures, without printing values."))
            continue
        if kind == "keyfile":
            stats["files_scanned"] += 1
            findings.extend(scan_keyfile(full, rel))
            continue
        text = read_text(full)
        if text is None:
            stats["skipped_large_or_binary"] += 1
            continue
        stats["files_scanned"] += 1
        if kind.startswith("manifest:"):
            eco = kind.split(":", 1)[1]
            deps = scan_manifest(text, rel, eco)
            dep_lines = {f.line for f in deps}
            findings.extend(deps)
            findings.extend(f for f in scan_text(text, rel, "manifest", stats) if f.line not in dep_lines)
        else:
            findings.extend(scan_text(text, rel, kind, stats))
    findings = [f for f in findings if not is_ignored(f.path, f.line, ignores)]
    findings.sort(key=lambda f: (
        -SEVERITY_ORDER[f.severity], f.rule,
        0 if f.curve_tier == "256-bit" else (1 if f.curve_tier == "384-plus" else 2),
        f.path, f.line or 0,
    ))
    return findings, stats


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------


def summarize(findings: List[Finding]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'")


def render_markdown(findings: List[Finding], stats: Dict[str, int], root: str, max_per_rule: int) -> str:
    counts = summarize(findings)
    out = ["# Post-quantum crypto inventory (pqc_scan {})".format(__version__), ""]
    out.append("Root: `{}` · files scanned: {}".format(_md_escape(os.path.abspath(root)), stats["files_scanned"]))
    out.append("")
    out.append("| critical | high | medium | low | info |")
    out.append("|---|---|---|---|---|")
    out.append("| {critical} | {high} | {medium} | {low} | {info} |".format(**counts))
    out.append("")
    skipped = []
    if stats["skipped_test_dirs"] or stats["skipped_test_files"]:
        skipped.append("{} test dirs / {} test files (use --include-tests)".format(
            stats["skipped_test_dirs"], stats["skipped_test_files"]))
    if stats["skipped_vendor_dirs"]:
        skipped.append("{} vendor dirs (use --include-vendor)".format(stats["skipped_vendor_dirs"]))
    if stats["skipped_large_or_binary"]:
        skipped.append("{} large/binary files".format(stats["skipped_large_or_binary"]))
    if stats.get("skipped_ignored_files"):
        skipped.append("{} files via pqc-scan: ignore-file".format(stats["skipped_ignored_files"]))
    if skipped:
        out.append("Skipped: " + "; ".join(skipped) + ".")
        out.append("")
    out.append("Findings are candidates. Open each location and confirm before changing anything.")
    out.append("")
    if not findings:
        out.append("_No findings._")
        return "\n".join(out) + "\n"

    by_rule: Dict[Tuple[str, str], List[Finding]] = {}
    order: List[Tuple[str, str]] = []
    for f in findings:
        key = (f.severity, f.rule if f.rule != "dependency" else "dependency")
        if key not in by_rule:
            by_rule[key] = []
            order.append(key)
        by_rule[key].append(f)

    current_sev = None
    for key in order:
        sev, rule = key
        items = by_rule[key]
        if sev != current_sev:
            out.append("## {}".format(sev.upper()))
            out.append("")
            current_sev = sev
        title = items[0].title if rule != "dependency" else "Crypto dependencies"
        out.append("### {} — `{}` ({})".format(_md_escape(title), rule, len(items)))
        out.append("")
        if rule != "dependency":
            out.append("> " + _md_escape(items[0].advice))
            out.append("")
        out.append("| Location | Match |" + (" Note |" if rule == "dependency" else ""))
        out.append("|---|---|" + ("---|" if rule == "dependency" else ""))
        for f in items[:max_per_rule]:
            loc = "{}:{}".format(f.path, f.line) if f.line else f.path
            badge = " [256-bit]" if f.curve_tier == "256-bit" else ""
            row = "| `{}` | `{}`{} |".format(_md_escape(loc), _md_escape(f.snippet), badge)
            if rule == "dependency":
                row += " {} |".format(_md_escape(f.title.replace("Crypto dependency: ", "") + " — " + f.advice))
            out.append(row)
        if len(items) > max_per_rule:
            out.append("")
            out.append("_…and {} more (use --format json for all)._".format(len(items) - max_per_rule))
        out.append("")
    return "\n".join(out) + "\n"


def render_text(findings: List[Finding], stats: Dict[str, int], max_per_rule: int) -> str:
    counts = summarize(findings)
    lines = ["pqc_scan {}: {} files; critical={critical} high={high} medium={medium} low={low} info={info}".format(
        __version__, stats["files_scanned"], **counts)]
    per_key: Dict[Tuple[str, str], int] = {}
    truncated = 0
    for f in findings:
        key = (f.severity, f.rule)
        per_key[key] = per_key.get(key, 0) + 1
        if per_key[key] > max_per_rule:
            truncated += 1
            continue
        loc = "{}:{}".format(f.path, f.line) if f.line else f.path
        badge = " [256-bit]" if f.curve_tier == "256-bit" else ""
        lines.append("[{}] {} {}{} :: {}".format(f.severity.upper(), f.rule, loc, badge, f.snippet))
    if truncated:
        lines.append("... {} finding(s) truncated by --max-per-rule {} (use --format json for all).".format(
            truncated, max_per_rule))
    return "\n".join(lines) + "\n"


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Read-only inventory of quantum-vulnerable and legacy cryptography.")
    p.add_argument("path", nargs="?", default=".", help="project root (default: .)")
    p.add_argument("--format", choices=["markdown", "json", "text"], default="markdown")
    p.add_argument("--include-tests", action="store_true", help="also scan test dirs/files")
    p.add_argument("--include-vendor", action="store_true", help="also scan vendor/third_party dirs")
    p.add_argument("--include-docs", action="store_true", help="also scan .md/.rst/.txt docs")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="never",
                   help="exit 1 if any finding at or above this severity (default: never)")
    p.add_argument("--max-per-rule", type=_positive_int, default=40,
                   help="rows per rule in markdown/text output (>= 1)")
    p.add_argument("--ignore-file", help="path to ignore file (default: <root>/.pqcignore)")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)

    if not os.path.isdir(args.path):
        print("error: not a directory: {}".format(args.path), file=sys.stderr)
        return 2
    if args.ignore_file is not None and (not os.path.exists(args.ignore_file) or os.path.isdir(args.ignore_file)):
        print("error: ignore file not found: {}".format(args.ignore_file), file=sys.stderr)
        return 2

    findings, stats = scan(args.path, args.include_tests, args.include_vendor, args.include_docs, args.ignore_file)

    if args.format == "json":
        json.dump({"version": __version__, "root": os.path.abspath(args.path), "stats": stats,
                   "summary": summarize(findings), "findings": [f.as_dict() for f in findings]},
                  sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.format == "text":
        sys.stdout.write(render_text(findings, stats, args.max_per_rule))
    else:
        sys.stdout.write(render_markdown(findings, stats, args.path, args.max_per_rule))

    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold and f.severity != "info" for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
