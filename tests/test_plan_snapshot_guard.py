"""Ensure WS2 verifies and consumes the same serialized authorization plan bytes."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PlanSnapshotGuardTests(unittest.TestCase):
    def test_apply_hashes_and_parses_identical_plan_snapshot(self):
        source = (ROOT / "Invoke-EnrollmentRemediation.ps1").read_text(encoding="utf-8-sig")
        markers = (
            "$planBytes = [System.IO.File]::ReadAllBytes($PlanPath)",
            "$planSha.ComputeHash($planBytes)",
            "$plan = $planText | ConvertFrom-Json",
            "[object] $Inventory,",
            "[object] $Plan,",
            "[object] $FreshInventory",
        )

        def valid(text):
            return all(marker in text for marker in markers)

        self.assertTrue(valid(source))
        damaged = source.replace(markers[1], "$planSha.ComputeHash([System.IO.File]::ReadAllBytes($PlanPath))", 1)
        self.assertFalse(valid(damaged), "negative control must detect separate reads for hash and plan parse")


if __name__ == "__main__":
    unittest.main()
