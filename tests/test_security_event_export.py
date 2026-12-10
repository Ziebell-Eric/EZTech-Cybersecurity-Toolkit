"""Offline integration tests for the Windows event exporter using synthetic events.

Run with python -m unittest discover -s tests. Requires pwsh or Windows PowerShell.
No real event logs are queried.
"""
import csv
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHELL = shutil.which("pwsh") or shutil.which("powershell")


@unittest.skipUnless(SHELL, "PowerShell is not installed")
class SecurityEventExportTests(unittest.TestCase):
    def run_export(self, directory, include_message=False):
        wrapper = pathlib.Path(directory) / "mock.ps1"
        wrapper.write_text(
            """
param([string]$Exporter, [string]$Destination, [switch]$Detailed)
function global:Get-WinEvent {
    param($FilterHashtable, $ErrorAction)
    [pscustomobject]@{
        TimeCreated = [datetime]'2026-01-01'
        Id = 4625
        LevelDisplayName = 'Information'
        MachineName = ' =1+1'
        RecordId = 42
        ProviderName = 'SyntheticProvider'
        Message = '@SUM(1,2)'
    }
}
& $Exporter -Output $Destination -IncludeMessage:$Detailed
exit $LASTEXITCODE
""",
            encoding="utf-8",
        )
        output = pathlib.Path(directory) / "events.csv"
        command = [
            SHELL, "-NoProfile", "-NonInteractive", "-File", str(wrapper),
            "-Exporter", str(ROOT / "windows" / "export-security-events.ps1"),
            "-Destination", str(output),
        ]
        if include_message:
            command.append("-Detailed")
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        return result, output

    def test_default_export_omits_message_and_neutralizes_formula(self):
        with tempfile.TemporaryDirectory() as directory:
            result, output = self.run_export(directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            with output.open(encoding="utf-8-sig", newline="") as stream:
                row = next(csv.DictReader(stream))
            self.assertNotIn("Message", row)
            self.assertEqual(row["MachineName"], "' =1+1")
            self.assertEqual(row["ProviderName"], "SyntheticProvider")
            self.assertEqual(row["RecordId"], "42")

    def test_opt_in_message_is_neutralized(self):
        with tempfile.TemporaryDirectory() as directory:
            result, output = self.run_export(directory, include_message=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with output.open(encoding="utf-8-sig", newline="") as stream:
                row = next(csv.DictReader(stream))
            self.assertEqual(row["Message"], "'@SUM(1,2)")

    def test_existing_evidence_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "events.csv"
            original = b"existing evidence"
            output.write_bytes(original)
            result, _ = self.run_export(directory)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
