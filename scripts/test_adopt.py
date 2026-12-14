#!/usr/bin/env python3
"""Self-test for skill/scripts/adopt.py against throwaway repos. Run: python scripts/test_adopt.py"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ADOPT = Path(__file__).resolve().parent.parent / "skill" / "scripts" / "adopt.py"


def run(*args: str, ok: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run([sys.executable, str(ADOPT), *args], capture_output=True, text=True)
    if ok and r.returncode:
        raise AssertionError(r.stdout + r.stderr)
    return r


class Adopt(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "newapp"
        self.repo.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def cfg(self):
        return json.loads((self.repo / ".security-standard.json").read_text(encoding="utf-8"))

    def claude(self):
        return (self.repo / "CLAUDE.md").read_text(encoding="utf-8")

    def test_creates_reference_with_undecided_surfaces(self):
        run(str(self.repo))
        self.assertIsNone(self.cfg()["surfaces"])
        self.assertIn("not decided yet", self.claude())
        self.assertFalse((self.repo / ".claude").exists())

    def test_rerun_replaces_block_and_keeps_existing_text(self):
        (self.repo / "CLAUDE.md").write_text("# newapp\n\nHouse rules stay.\n", encoding="utf-8")
        run(str(self.repo), "--surfaces", "payments,sms")
        run(str(self.repo), "--surfaces", "payments,model")
        text = self.claude()
        self.assertEqual(text.count("<!-- security-standard:begin -->"), 1)
        self.assertIn("House rules stay.", text)
        self.assertIn("**payments, model**", text)
        self.assertEqual(self.cfg()["surfaces"]["sms"], False)

    def test_surfaces_survive_a_rerun_without_the_flag(self):
        run(str(self.repo), "--surfaces", "storage")
        run(str(self.repo))
        self.assertTrue(self.cfg()["surfaces"]["storage"])

    def test_unknown_surface_is_refused(self):
        r = run(str(self.repo), "--surfaces", "blockchain", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.repo / ".security-standard.json").exists())

    def test_vendor_then_unvendor(self):
        run(str(self.repo), "--vendor")
        skill = self.repo / ".claude/skills/security-standard"
        self.assertTrue((skill / "SKILL.md").exists())
        self.assertTrue((skill / ".vendored-from-security-standard").exists())
        run(str(self.repo))  # stays vendored
        self.assertTrue(skill.exists())
        run(str(self.repo), "--no-vendor")
        self.assertFalse(skill.exists())

    def test_will_not_delete_a_skill_folder_it_did_not_create(self):
        mine = self.repo / ".claude/skills/security-standard"
        mine.mkdir(parents=True)
        (mine / "SKILL.md").write_text("hand made", encoding="utf-8")
        r = run(str(self.repo), "--vendor", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((mine / "SKILL.md").read_text(encoding="utf-8"), "hand made")
        self.assertFalse((self.repo / ".security-standard.json").exists())  # refused before writing anything

    def test_remove_restores_the_repo(self):
        (self.repo / "CLAUDE.md").write_text("# newapp\n\nHouse rules stay.\n", encoding="utf-8")
        run(str(self.repo), "--vendor", "--surfaces", "")
        run(str(self.repo), "--remove")
        self.assertEqual(self.claude(), "# newapp\n\nHouse rules stay.\n")
        self.assertFalse((self.repo / ".security-standard.json").exists())
        self.assertFalse((self.repo / ".claude/skills/security-standard").exists())

    def test_dry_run_writes_nothing(self):
        run(str(self.repo), "--vendor", "--dry-run")
        self.assertEqual(list(self.repo.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
