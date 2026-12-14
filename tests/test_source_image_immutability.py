"""Guard the WS1 invariant that committed servicing never targets the source image."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class SourceImageImmutabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_commit_requires_distinct_working_copy_before_side_effect_gate(self):
        guard = "if (-not $Discard -and [string]::IsNullOrEmpty($script:WorkingCopyPathResolved))"
        refusal = "Commit refused: -WorkingCopyPath is required"
        backup_check = "if (-not $Discard -and -not $Backup)"
        self.assertIn(guard, self.script)
        self.assertIn(refusal, self.script)
        self.assertLess(self.script.index(guard), self.script.index(backup_check))

    def test_in_place_commit_negative_control(self):
        guard = "if (-not $Discard -and [string]::IsNullOrEmpty($script:WorkingCopyPathResolved))"
        refusal = "Commit refused: -WorkingCopyPath is required"

        def protects_source(text):
            return guard in text and refusal in text

        self.assertTrue(protects_source(self.script))
        broken = self.script.replace(guard, "if ($false)", 1)
        self.assertFalse(protects_source(broken), "negative control must detect removed in-place commit refusal")

    def test_operator_docs_no_longer_offer_in_place_commit(self):
        self.assertIn("Every commit requires `-WorkingCopyPath", self.readme)
        self.assertIn("in-place source-image commits are refused", self.readme)
        self.assertNotIn("legacy in-place servicing remains available", self.readme)


if __name__ == "__main__":
    unittest.main()
