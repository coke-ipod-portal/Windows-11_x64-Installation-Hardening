"""Round 29: Startup-folder inventory must name roots it did not inspect after the entry cap.

Static source-contract tests only. Not executed under Windows PowerShell 5.1 (UNEXECUTED).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
PRERELEASE = ROOT / "Prerelease" / "WIM-Servicer-2.0.0.ps1"


def _function_body(text: str, name: str) -> str:
    start = text.index("function " + name + " {")
    # Next top-level function marks the end of the body.
    end = text.find("\nfunction ", start + 1)
    return text[start:end if end != -1 else len(text)]


class StartupFolderCapContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")
        cls.body = _function_body(cls.text, "Get-OfflineStartupFolderInventory")

    def test_unscanned_roots_are_recorded_not_dropped(self):
        self.assertIn("Status = 'EntryLimitReached'", self.body)
        self.assertIn("Not inspected: the Startup inventory entry cap was reached first.", self.body)
        # The root loop must continue (and record) rather than break silently.
        self.assertNotIn(
            "foreach ($startupRoot in $startupRoots) {\n        if ($limitReached) { break }",
            self.body,
        )

    def test_negative_control_silent_break_form_is_rejected(self):
        # Negative control: the pre-round-29 form (break with no record) must fail the check.
        silent = "foreach ($startupRoot in $startupRoots) {\n        if ($limitReached) { break }"
        self.assertNotIn(silent, self.body)
        self.assertTrue(self.body.count("EntryLimitReached") >= 2)

    def test_prerelease_copy_matches_canonical_and_keeps_bom(self):
        self.assertEqual(SCRIPT.read_bytes(), PRERELEASE.read_bytes())
        self.assertEqual(SCRIPT.read_bytes()[:3], b"\xef\xbb\xbf")


if __name__ == "__main__":
    unittest.main()
