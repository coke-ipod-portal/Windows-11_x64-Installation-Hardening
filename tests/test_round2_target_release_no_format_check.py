"""Round 2 pin (operator decision): -TargetReleaseVersionInfo has no format ValidateScript.

The operator decided to remove the '^\\d{2}H[12]$' check. The value is written as given, and
an empty value is still skipped. Source contract only; UNEXECUTED on Windows.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class TargetReleaseNoFormatCheck(unittest.TestCase):
    def test_parameter_has_no_validate_script(self):
        i = SRC.index("[string] $TargetReleaseVersionInfo,")
        window = SRC[max(0, i - 400):i]
        self.assertNotIn("ValidateScript", window.split("[Parameter")[-1])
        self.assertNotIn("H[12]", SRC)

    def test_value_still_written_only_when_non_empty(self):
        self.assertIn("if (-not [string]::IsNullOrEmpty($TargetReleaseVersionInfo)) {", SRC)
        self.assertIn("Name = 'TargetReleaseVersionInfo'; Type = 'REG_SZ'; Data = $TargetReleaseVersionInfo", SRC)


if __name__ == "__main__":
    unittest.main()
