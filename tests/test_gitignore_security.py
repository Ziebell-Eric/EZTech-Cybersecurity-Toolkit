"""Regression coverage for local assessment artifact ignore rules."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("git"), "Git is required")
class IgnoreRulesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "--quiet")
        shutil.copyfile(Path(__file__).resolve().parents[1] / ".gitignore",
                        self.root / ".gitignore")

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "core.excludesFile=/dev/null", *args],
            cwd=self.root, capture_output=True, text=True, timeout=10,
        )

    def assert_ignored(self, path, expected):
        result = self.git("check-ignore", "--no-index", "--quiet", "--", path)
        self.assertEqual(result.returncode, 0 if expected else 1,
                         f"{path}: {result.stderr}")

    def test_sensitive_artifacts(self):
        for path in ("reports/customer.json", "audit-output/result.txt",
                     "evidence/screenshot.png", "capture.pcapng",
                     "logs/security.evtx", "nested/.env.local",
                     "nested/id_ed25519", "private.pfx",
                     "linux_security_audit123.txt"):
            with self.subTest(path=path):
                self.assert_ignored(path, True)

    def test_shareable_source_and_templates(self):
        for path in (".env.example", "nested/.env.example", "README.md",
                     "tests/test_example.py", "linux/example.py"):
            with self.subTest(path=path):
                self.assert_ignored(path, False)


if __name__ == "__main__":
    unittest.main()
