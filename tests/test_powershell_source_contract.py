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


def enrollment_inventory_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineEnrollmentInventory {",
        "$keyPath = 'Microsoft\\Enrollments'",
        "& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries",
        "EntryCount = $readCount",
        "SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024",
        "no enrollment state was changed or removed",
        "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
        "Enrollment inventory record: ",
    )
    if not all(marker in source for marker in required):
        return False
    # Must not emit raw enrollment entry names/values.
    forbidden = (
        "SubKeyName = $snapshot.SubKeyName",
        "EntryName = $snapshot.SubKeyName",
        "ValueName = $snapshot.ValueName",
        "Data = $data",
    )
    # Scope the forbidden-name check to the function body only.
    start = source.find("function Get-OfflineEnrollmentInventory {")
    end = source.find("function Get-OfflineAutoLogonInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if any(token in body for token in forbidden):
        return False
    # Wiring must appear before policy writes and must use the read-only subkey snapshot reader.
    wiring = source.find("$enrollmentInventory = @(Get-OfflineEnrollmentInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    subkey_reader = source.find("Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys", wiring)
    return wiring >= 0 and writes >= 0 and subkey_reader >= 0 and wiring < subkey_reader < writes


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

    def test_enrollment_inventory_is_read_only_metadata_and_wired_before_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(enrollment_inventory_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("MDM enrollment entries", doc)
        self.assertIn("Microsoft\\Enrollments", doc)
        self.assertIn("MS-MDM-ENROLLMENT-DIAGNOSTICS-024", doc)
        self.assertNotIn("is not currently inventoried by this pass", doc)

    def test_enrollment_inventory_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(enrollment_inventory_contract_is_valid(mutated))

    def test_enrollment_inventory_contract_rejects_leaked_entry_name_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        # Simulate a regression that emits enrollment entry names (tenant/device identifiers).
        start = product.find("function Get-OfflineEnrollmentInventory {")
        end = product.find("function Get-OfflineAutoLogonInventory {")
        self.assertGreater(start, -1)
        self.assertGreater(end, start)
        body = product[start:end]
        mutated_body = body.replace(
            "EntryCount = $readCount",
            "EntryCount = $readCount; SubKeyName = $snapshot.SubKeyName",
            1,
        )
        self.assertNotEqual(mutated_body, body, "negative control must mutate its fixture")
        mutated = product[:start] + mutated_body + product[end:]
        self.assertFalse(enrollment_inventory_contract_is_valid(mutated))

    def test_harness_enrollment_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineEnrollmentInventory {",
            "SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024",
            "$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {",
            "no enrollment state was changed or removed",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        # Harness must include its own negative control for the wiring guard.
        self.assertIn("Static source-contract negative control failed: missing enrollment wiring was accepted.", harness)
        self.assertIn("$mutatedEnrollmentText = $productText.Replace($enrollmentWiringMarker, '')", harness)


if __name__ == "__main__":
    unittest.main()
