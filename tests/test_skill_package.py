"""Structural checks for the skill package: frontmatter, size limits, and that every referenced file exists."""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_DIR = os.path.join(ROOT, "skills", "quantum-safe")
SKILL_MD = os.path.join(SKILL_DIR, "SKILL.md")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def frontmatter(text):
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, "SKILL.md must start with YAML frontmatter"
    fields = {}
    for line in m.group(1).splitlines():
        k, _, v = line.partition(":")
        fields[k.strip()] = v.strip()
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

    def test_plugin_manifests(self):
        plugin = json.loads(read(os.path.join(ROOT, ".claude-plugin", "plugin.json")))
        market = json.loads(read(os.path.join(ROOT, ".claude-plugin", "marketplace.json")))
        self.assertEqual(plugin["name"], "quantum-safe")
        self.assertEqual(market["plugins"][0]["name"], "quantum-safe")
        self.assertEqual(plugin["version"], market["plugins"][0]["version"])


if __name__ == "__main__":
    unittest.main()
