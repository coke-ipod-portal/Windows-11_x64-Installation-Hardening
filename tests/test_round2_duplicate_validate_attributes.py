"""Round 2 pin (F-R2-12): no adjacent duplicate validation attributes on the top-level parameters.

DeferFeatureDays and DeferQualityDays each carried their [ValidateRange] twice. Harmless to PowerShell
but a sign of a bad edit. Source contract only; PowerShell 5.1 binding is UNEXECUTED here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINES = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig").split("\n")


class DuplicateValidationAttributes(unittest.TestCase):
    def test_no_adjacent_duplicate_validate_lines(self):
        dups = [i + 1 for i in range(1, len(LINES))
                if LINES[i].strip().startswith("[Validate") and LINES[i].strip() == LINES[i - 1].strip()]
        self.assertEqual(dups, [])

    def test_deferral_ranges_are_intact(self):
        text = "\n".join(LINES)
        self.assertIn("[ValidateRange(0, 365)]\n    [int] $DeferFeatureDays = 30", text)
        self.assertIn("[ValidateRange(0, 30)]\n    [int] $DeferQualityDays = 0", text)


if __name__ == "__main__":
    unittest.main()
