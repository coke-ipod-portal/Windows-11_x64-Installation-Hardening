"""Round 13 pin: Verify must not pass when a planned egress/task check cannot run.

Source contract only. Behaviour on Windows PowerShell 5.1 is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _verify_block():
    start = SRC.index("        $auxFailed = 0\n        # Round 13 fail-closed fix")
    end = SRC.index("        $failed = $failed + $auxFailed", start)
    return SRC[start:end]


class VerifyFailClosed(unittest.TestCase):
    def test_expectation_is_derived_from_the_reviewed_plan(self):
        block = _verify_block()
        self.assertIn("$expectAux = $true", block)
        self.assertIn("if ($null -ne $reviewedPlan) {", block)
        self.assertIn("$reviewedPlan.PSObject.Properties['EgressBlockRules']", block)
        self.assertIn("$reviewedPlan.PSObject.Properties['TaskActions']", block)

    def test_every_not_run_branch_counts_as_a_failure_when_expected(self):
        block = _verify_block()
        self.assertEqual(block.count("if ($expectAux) { $auxFailed++"), 3, "three guarded not-run branches expected")
        self.assertEqual(block.count("if ($expectAux) { $auxFailed++"), 3)

    def test_verify_does_not_read_planEgressRules_outside_apply(self):
        verify = SRC[SRC.index("    if ($Phase -eq 'Verify') {"):SRC.index("    return $phaseExitCode\n}", SRC.index("    if ($Phase -eq 'Verify') {"))]
        self.assertNotIn("$planEgressRules", verify)


if __name__ == "__main__":
    unittest.main()
