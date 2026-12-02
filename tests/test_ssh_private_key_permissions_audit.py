"""Regression tests using synthetic files only; no real SSH keys are accessed."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "linux" / "ssh-private-key-permissions-audit.py"


@unittest.skipUnless(os.name == "posix", "Requires POSIX mode bits")
class SSHKeyPermissionsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.key = Path(self.temp.name) / "synthetic_key"
        self.key.write_text("not a real key", encoding="utf-8")
        self.key.chmod(0o600)

    def audit(self, *paths):
        run = subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, paths)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        return run.returncode, json.loads(run.stdout)

    def test_private_modes(self):
        for mode in (0o600, 0o400):
            with self.subTest(mode=mode):
                self.key.chmod(mode)
                code, results = self.audit(self.key)
                self.assertEqual(code, 0)
                self.assertEqual(results[0]["findings"], [])
                self.assertEqual(results[0]["mode"], format(mode, "04o"))

    def test_insecure_modes(self):
        for mode in (0o640, 0o604, 0o700, 0o200):
            with self.subTest(mode=mode):
                self.key.chmod(mode)
                code, results = self.audit(self.key)
                self.assertEqual(code, 1)
                self.assertTrue(results[0]["findings"])

    def test_symlink_and_directory_rejected(self):
        link = self.key.with_name("link")
        link.symlink_to(self.key)
        code, results = self.audit(link, self.key.parent)
        self.assertEqual(code, 2)
        self.assertTrue(all("error" in item for item in results))

    def test_missing_path_takes_precedence(self):
        self.key.chmod(0o644)
        code, results = self.audit(self.key, self.key.with_name("missing"))
        self.assertEqual(code, 2)
        self.assertTrue(results[0]["findings"])
        self.assertIn("error", results[1])

    def test_metadata_only(self):
        before = self.key.stat()
        code, results = self.audit(self.key)
        after = self.key.stat()
        self.assertEqual(code, 0)
        self.assertEqual(before.st_mode, after.st_mode)
        self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)
        self.assertNotIn("not a real key", json.dumps(results))


if __name__ == "__main__":
    unittest.main()
