"""Round 2 pin (F-R2-14): a skipped certificate inventory is marked, not reported as an empty result.

Before this fix -SkipCertificateInventory produced Certificates = @() with no marker, which a reader
could take as 'no certificates present'. Source contract only; PowerShell 5.1 is UNEXECUTED here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class CertificateSkipStatus(unittest.TestCase):
    def test_skip_is_marked_next_to_the_empty_array(self):
        i = SRC.index("Certificates = if (-not $SkipCertificateInventory)")
        window = SRC[i:i + 600]
        self.assertIn("CertificateInventoryStatus = if ($SkipCertificateInventory) { 'not-inspected-operator-skip' } else { 'inspected' }", window)

    def test_removal_path_does_not_depend_on_the_inventory(self):
        i = SRC.index("if ($RemoveMdmEnrollmentCertificates) {\n            $mdmCertEvidenceDir")
        self.assertNotIn("$inventory", SRC[i:i + 3000].split("\n}\n")[0])


if __name__ == "__main__":
    unittest.main()
