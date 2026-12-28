"""Stress round 1 (registry snapshot): Get-ItemProperty and RegistryKey.GetValue return
REG_DWORD as a signed Int32, so 0xFFFFFFFF reads back as -1. The snapshot normaliser must
map a negative Int32 to its unsigned value before the range check, and the writer must
convert back with ToUInt32. Source-contract check; the Pester cases run on CI (PS 5.1)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
PESTER = (ROOT / "tests" / "WS2.Remediation.Tests.ps1").read_text(encoding="utf-8-sig")


class DwordSignContract(unittest.TestCase):
    def test_snapshot_maps_negative_int32_to_unsigned(self) -> None:
        self.assertIn("if ($Data -is [int] -and [long]$Data -lt 0) { $Data = [long]$Data + 4294967296 }", SCRIPT)

    def test_range_check_follows_normalisation(self) -> None:
        norm = SCRIPT.index("[long]$Data + 4294967296")
        check = SCRIPT.index("DWord registry data is out of range.")
        self.assertLess(norm, check)

    def test_writer_converts_back_with_touint32(self) -> None:
        self.assertIn("$unsigned = [Convert]::ToUInt32($Data)", SCRIPT)

    def test_pester_pins_normalisation_and_noop(self) -> None:
        self.assertIn("normalises a signed Int32 REG_DWORD read (-1)", PESTER)
        self.assertIn("plans no operation when a high-bit DWORD is unchanged", PESTER)


if __name__ == "__main__":
    unittest.main()
