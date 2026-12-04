"""Regression tests for the read-only file integrity verification workflow."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "incident-response" / "file-integrity.py"


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "scope"
        self.root.mkdir()
        self.baseline = self.base / "baseline.json"
        (self.root / "original").write_text("original", encoding="utf-8")

    def run_audit(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), *map(str, args)],
            capture_output=True, text=True, timeout=15,
        )

    def create_baseline(self):
        result = self.run_audit("--output", self.baseline)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verification_detects_changes(self):
        self.create_baseline()
        result = self.run_audit("--verify", self.baseline)
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.root / "original").write_text("changed", encoding="utf-8")
        (self.root / "new").touch()
        result = self.run_audit("--verify", self.baseline)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["changed"], [str((self.root / "original").resolve())])
        self.assertEqual(report["added"], [str((self.root / "new").resolve())])
        (self.root / "original").unlink()
        result = self.run_audit("--verify", self.baseline)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["removed"],
                         [str((self.root / "original").resolve())])

    def test_existing_baseline_is_preserved(self):
        self.create_baseline()
        before = self.baseline.read_bytes()
        result = self.run_audit("--output", self.baseline)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.baseline.read_bytes(), before)

    def test_output_inside_scope_is_rejected(self):
        target = self.root / "baseline.json"
        self.assertEqual(self.run_audit("--output", target).returncode, 2)
        self.assertFalse(target.exists())

    def test_malformed_baseline_is_inspection_error(self):
        for value in ([], {"file": "invalid"}, {"file": 42}):
            with self.subTest(value=value):
                self.baseline.write_text(json.dumps(value), encoding="utf-8")
                self.assertEqual(self.run_audit("--verify", self.baseline).returncode, 2)

    @unittest.skipUnless(os.name == "posix", "POSIX permission and symlink semantics")
    def test_private_baseline_and_symlink_exclusion(self):
        outside = self.base / "outside"
        outside.write_text("synthetic", encoding="utf-8")
        (self.root / "link").symlink_to(outside)
        self.create_baseline()
        self.assertEqual(self.baseline.stat().st_mode & 0o077, 0)
        self.assertEqual(set(json.loads(self.baseline.read_text(encoding="utf-8"))),
                         {str((self.root / "original").resolve())})


if __name__ == "__main__":
    unittest.main()
