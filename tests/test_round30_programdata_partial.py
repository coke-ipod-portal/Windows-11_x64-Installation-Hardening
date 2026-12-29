"""Round 30: ProgramData provisioning inventory must not report NoPackageEntries when a
subdirectory could not be enumerated. Static source-contract tests only (UNEXECUTED under PS 5.1).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
PRERELEASE = ROOT / "Prerelease" / "WIM-Servicer-2.0.0.ps1"


def _function_body(text: str, name: str) -> str:
    start = text.index("function " + name + " {")
    end = text.find("\nfunction ", start + 1)
    return text[start:end if end != -1 else len(text)]


class ProgramDataPartialEnumerationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")
        cls.body = _function_body(cls.text, "Get-OfflineProgramDataProvisioningInventory")

    def test_enumeration_failure_is_counted_and_blocks_no_package_claim(self):
        self.assertIn("$unenumerated++", self.body)
        self.assertIn("Status = 'PartialEnumeration'", self.body)
        self.assertIn("if (-not $limitReached -and $unenumerated -gt 0 -and $packageEntries -eq 0)", self.body)
        # NoPackageEntries is reachable only in the elseif branch (no unenumerated subdirectories).
        self.assertIn("elseif (-not $limitReached -and $packageEntries -eq 0)", self.body)

    def test_negative_control_unconditional_no_package_record_is_rejected(self):
        # Pre-round-30 form: NoPackageEntries emitted on any zero-package result, including after a failed enumeration.
        unconditional = "    if (-not $limitReached -and $packageEntries -eq 0) {\n        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoPackageEntries'"
        self.assertNotIn(unconditional, self.body)

    def test_prerelease_copy_matches_canonical_and_keeps_bom(self):
        self.assertEqual(SCRIPT.read_bytes(), PRERELEASE.read_bytes())
        self.assertEqual(SCRIPT.read_bytes()[:3], b"\xef\xbb\xbf")


if __name__ == "__main__":
    unittest.main()
