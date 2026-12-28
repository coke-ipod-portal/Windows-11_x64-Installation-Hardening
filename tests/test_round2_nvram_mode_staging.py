"""Round 2 pin (F-R2-09): the servicer refuses -NvramMode Compare / VerifyLifecycle before any action.

Those modes need operator-supplied observation files at payload dispatch; the servicer cannot
supply them. Staging them would record a mode the payload never runs. Source contract only;
PowerShell 5.1 behaviour is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class NvramModeStagingRefusal(unittest.TestCase):
    def test_compare_and_verify_lifecycle_are_refused_in_the_servicer(self):
        i = SRC.index("if ($NvramMode -in @('Compare', 'VerifyLifecycle')) {")
        block = SRC[i:i + 400]
        self.assertIn("throw \"Refused: -NvramMode $NvramMode is an operator-run mode", block)

    def test_refusal_precedes_the_destructive_gates(self):
        refusal = SRC.index("if ($NvramMode -in @('Compare', 'VerifyLifecycle')) {")
        discard_gate = SRC.index("if ($Discard -and $DeleteDeviceLinkFirmware) {")
        commit_gate = SRC.index("A commit-capable run requires -Backup.")
        self.assertLess(refusal, discard_gate)
        self.assertLess(refusal, commit_gate)


if __name__ == "__main__":
    unittest.main()
