"""Portable text-level checks for the Windows PowerShell parse harness.

These checks validate source markers and order only. They do not execute the
servicer, PowerShell, DISM, or Windows registry operations.
"""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.1.0.ps1"
POWERSHELL_HARNESS = ROOT / "tests" / "parse-powershell51.ps1"


def source_contract_order_is_valid(source: str) -> bool:
    markers = (
        "if ($WhatIfPreference) {",
        "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        "$PSCmdlet.ShouldProcess(",
        "[System.IO.File]::Copy($ImageFile, $backupPath, $false)",
    )
    positions = [source.find(marker) for marker in markers]
    return all(position >= 0 for position in positions) and positions == sorted(positions)


class PowerShellSourceContractTests(unittest.TestCase):
    def test_harness_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        product_markers = (
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
            "if ($Force) { throw '-Force is no longer supported:",
            "if ($WhatIfPreference) {",
            "$PSCmdlet.ShouldProcess(",
            "[System.IO.File]::Copy($ImageFile, $backupPath, $false)",
            "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        )
        harness_markers = (
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = ''High'')]",
            "if ($Force) { throw ''-Force is no longer supported:",
            "if ($WhatIfPreference) {",
            "$PSCmdlet.ShouldProcess(",
            "`$ImageFile, `$backupPath, `$false)",
            "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'",
        )
        for product_marker, harness_marker in zip(product_markers, harness_markers):
            with self.subTest(marker=product_marker):
                self.assertIn(product_marker, product)
                self.assertIn(harness_marker, harness)
        self.assertTrue(source_contract_order_is_valid(product))

    def test_missing_backup_call_is_rejected_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        backup_call = "[System.IO.File]::Copy($ImageFile, $backupPath, $false)"
        mutated = product.replace(backup_call, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(source_contract_order_is_valid(mutated))


if __name__ == "__main__":
    unittest.main()
