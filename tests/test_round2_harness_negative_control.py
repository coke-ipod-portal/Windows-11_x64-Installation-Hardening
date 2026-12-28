"""Round 2 pin (F-R2-11 follow-up): the PS 5.1 harness negative control matches the product refusal.

tests/preview-powershell51.ps1 expects the refusal text 'always creates the .bak backup' for
-KitchenSink -Backup:$false. This pin keeps the harness and the product in step. The harness runs
only in CI (Windows PowerShell 5.1 parse job); this is a source contract, not runtime evidence.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
HARNESS = (ROOT / "tests" / "preview-powershell51.ps1").read_text(encoding="utf-8-sig")
REFUSAL = "Refused: -KitchenSink always creates the .bak backup; remove -Backup:$false or drop -KitchenSink. Nothing was changed."


class HarnessNegativeControl(unittest.TestCase):
    def test_product_emits_the_refusal_text(self):
        self.assertIn(REFUSAL, PRODUCT)

    def test_harness_expects_the_refusal_fragment(self):
        self.assertIn("'always creates the .bak backup'", HARNESS)

    def test_harness_drives_kitchensink_with_explicit_backup_false(self):
        i = HARNESS.index("# Negative control (F-R2-11)")
        block = HARNESS[i:i + 700]
        self.assertIn("KitchenSink = $true; Backup = $false", block)
        self.assertIn("WhatIf = $true", block)


if __name__ == "__main__":
    unittest.main()
