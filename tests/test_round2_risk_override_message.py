"""Round 2 pin (F-R2-13): the RiskGateOverride refusal does not claim a category check that is not enforced.

The spec defines no override reason categories. The code accepts any non-empty reason, records it
verbatim, and the refusal text now says so. Source contract only; PowerShell 5.1 is UNEXECUTED here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class RiskOverrideMessage(unittest.TestCase):
    def test_refusal_does_not_claim_an_unenforced_category_check(self):
        self.assertNotIn("from the supported reason categories", SRC)
        self.assertIn("recorded verbatim; no reason category list is enforced", SRC)

    def test_empty_reason_is_still_refused(self):
        i = SRC.index("function Get-WS2OfflineRiskGateSummary")
        self.assertIn("if ($RiskGateOverride -and [string]::IsNullOrWhiteSpace($RiskGateOverrideReason))", SRC[i:i + 800])


if __name__ == "__main__":
    unittest.main()
