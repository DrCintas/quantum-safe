"""Structural checks for the skill package: frontmatter, size limits, and that every referenced file exists."""

import json
import os
import re
import stat
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_DIR = os.path.join(ROOT, "skills", "quantum-safe")
SKILL_MD = os.path.join(SKILL_DIR, "SKILL.md")
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))
import pqc_scan  # noqa: E402


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def frontmatter(text):
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, "SKILL.md must start with YAML frontmatter"
    fields = {}
    key = None
    buf = []
    for line in m.group(1).splitlines():
        if key is not None and (line.startswith((" ", "\t")) or not line.strip()):
            buf.append(line.strip())
            continue
        if key is not None:
            fields[key] = " ".join(x for x in buf if x).strip()
            key, buf = None, []
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        k, sep, v = line.partition(":")
        assert sep, f"Malformed frontmatter line: {line!r}"
        k = k.strip()
        v = v.strip()
        if v in {">", ">-", "|", "|-"}:
            key, buf = k, []
        else:
            if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"}:
                v = v[1:-1]
            fields[k] = v
    if key is not None:
        fields[key] = " ".join(x for x in buf if x).strip()
    return fields


class SkillPackage(unittest.TestCase):
    def setUp(self):
        self.text = read(SKILL_MD)
        self.fm = frontmatter(self.text)

    def test_frontmatter(self):
        self.assertEqual(set(self.fm), {"name", "description"})
        self.assertRegex(self.fm["name"], r"^[a-z0-9-]{1,64}$")
        self.assertNotRegex(self.fm["name"], r"anthropic|claude")
        self.assertTrue(0 < len(self.fm["description"]) <= 1024, len(self.fm["description"]))
        self.assertNotRegex(self.fm["description"], r"[<>]")

    def test_body_size(self):
        self.assertLess(len(self.text.splitlines()), 500)

    def test_referenced_files_exist(self):
        refs = set(re.findall(r"`((?:references|scripts)/[\w./<>-]+)`", self.text))
        for ref in refs:
            if "<" in ref:  # e.g. references/stacks/<lang>.md
                folder = os.path.join(SKILL_DIR, os.path.dirname(ref))
                self.assertTrue(os.path.isdir(folder), ref)
                continue
            self.assertTrue(os.path.exists(os.path.join(SKILL_DIR, ref)), ref)
        for lang in ("go", "python", "node", "java", "dotnet", "rust", "other"):
            self.assertTrue(os.path.exists(os.path.join(SKILL_DIR, "references", "stacks", lang + ".md")), lang)

    def test_cross_references_in_reference_files(self):
        ref_dir = os.path.join(SKILL_DIR, "references")
        names = set()
        if os.path.isfile(SKILL_MD):
            names.add("SKILL.md")
        for dirpath, _, files in os.walk(ref_dir):
            names |= set(files)
        for dirpath, _, files in os.walk(ref_dir):
            for fn in files:
                body = read(os.path.join(dirpath, fn))
                for ref in re.findall(r"`([\w-]+\.md)`", body):
                    if ref in {"CLAUDE.md", "AGENTS.md", "QUANTUM_SAFE.md", "README.md"}:
                        continue
                    self.assertIn(ref, names, "{} references missing {}".format(fn, ref))

    def test_long_reference_files_have_contents(self):
        for dirpath, _, files in os.walk(os.path.join(SKILL_DIR, "references")):
            for fn in files:
                body = read(os.path.join(dirpath, fn))
                if len(body.splitlines()) > 100:
                    self.assertIn("## Contents", body, fn)

    def test_scripts_are_executable(self):
        for fn in ("pqc_scan.py", "check_tls.sh"):
            path = os.path.join(SKILL_DIR, "scripts", fn)
            self.assertTrue(os.access(path, os.X_OK), fn)
            if os.name != "nt":
                self.assertTrue(bool(os.stat(path).st_mode & stat.S_IXUSR), fn)

    def test_plugin_manifests(self):
        plugin = json.loads(read(os.path.join(ROOT, ".claude-plugin", "plugin.json")))
        market = json.loads(read(os.path.join(ROOT, ".claude-plugin", "marketplace.json")))
        self.assertEqual(plugin["name"], "quantum-safe")
        self.assertEqual(market["plugins"][0]["name"], "quantum-safe")
        self.assertEqual(plugin["version"], market["plugins"][0]["version"])
        self.assertEqual(pqc_scan.__version__, plugin["version"])
        src = os.path.normpath(os.path.join(ROOT, market["plugins"][0]["source"]))
        self.assertTrue(os.path.isfile(os.path.join(src, ".claude-plugin", "plugin.json")))
        self.assertTrue(os.path.isfile(os.path.join(src, "skills", "quantum-safe", "SKILL.md")))

    def test_single_file_length_cap(self):
        """Every source, test, workflow, and documentation file stays <= 1000 lines."""
        checked_ext = {".py", ".sh", ".md", ".yml", ".yaml", ".json"}
        for dirpath, dirnames, files in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", ".venv", "venv"}]
            for fn in files:
                if os.path.splitext(fn)[1].lower() not in checked_ext:
                    continue
                path = os.path.join(dirpath, fn)
                lines = read(path).splitlines()
                rel = os.path.relpath(path, ROOT)
                self.assertLessEqual(len(lines), 1000, f"{rel} has {len(lines)} lines (>1000)")

    def test_ci_actions_pinned_by_sha(self):
        workflow = read(os.path.join(ROOT, ".github", "workflows", "test.yml"))
        uses = re.findall(r"uses:\s*([^\s#]+)", workflow)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", f"Unpinned GitHub Action: {ref}")


if __name__ == "__main__":
    unittest.main()
