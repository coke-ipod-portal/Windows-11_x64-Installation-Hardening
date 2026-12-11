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


def winlogon_persistence_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineWinlogonPersistenceInventory {",
        "$valueNames = @('Shell', 'Userinit', 'Taskman')",
        "$keyPath = 'Microsoft\\Windows NT\\CurrentVersion\\Winlogon'",
        "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {",
        "Winlogon persistence inventory record: ",
        "no logon configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineWinlogonPersistenceInventory {")
    end = source.find("function Get-OfflineLsaPersistenceInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    # Must read data (persistence values need operator review), not metadata-only.
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    if "Data = $data" not in body and "Data = $null" not in body:
        return False
    wiring = source.find("$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory")
    writes = source.find("foreach ($policy in $catalog) {")
    if not (wiring >= 0 and writes >= 0 and wiring < writes):
        return False
    wiring_block = source[wiring:writes]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in wiring_block:
        return False
    return True


def lsa_persistence_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineLsaPersistenceInventory {",
        "$valueNames = @('Authentication Packages', 'Notification Packages', 'Security Packages')",
        "$keyPath = \"$ControlSet\\Control\\Lsa\"",
        "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
        "LSA persistence inventory record: ",
        "no LSA configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineLsaPersistenceInventory {")
    end = source.find("function Get-OfflinePrintMonitorInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    if "Data = $data" not in body and "Data = $null" not in body:
        return False
    # Wiring must be in SYSTEM section before WPBT write.
    wiring = source.find("$lsaInventory = @(Get-OfflineLsaPersistenceInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeyMetadataSnapshot" in wiring_block:
        return False
    return True


def print_monitor_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflinePrintMonitorInventory {",
        "$rootPath = \"$ControlSet\\Control\\Print\\Monitors\"",
        "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
        "Print-monitor inventory record: ",
        "no print configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflinePrintMonitorInventory {")
    end = source.find("function Get-OfflineTimeProviderInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$printMonitorInventory = @(Get-OfflinePrintMonitorInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in wiring_block:
        return False
    return True


def time_provider_contract_is_valid(source: str) -> bool:
    required = (
        "function Get-OfflineTimeProviderInventory {",
        "$rootPath = \"$ControlSet\\Services\\W32Time\\TimeProviders\"",
        "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
        "Time-provider inventory record: ",
        "no time-provider configuration was changed or classified",
    )
    if not all(marker in source for marker in required):
        return False
    start = source.find("function Get-OfflineTimeProviderInventory {")
    end = source.find("function Get-OfflineRunKeyInventory {")
    if start < 0 or end <= start:
        return False
    body = source[start:end]
    if "Get-OfflineRegistryKeyMetadataSnapshot" in body:
        return False
    wiring = source.find("$timeProviderInventory = @(Get-OfflineTimeProviderInventory")
    wpbt = source.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
    if not (wiring >= 0 and wpbt >= 0 and wiring < wpbt):
        return False
    wiring_block = source[wiring:wpbt]
    if "Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys" not in wiring_block:
        return False
    if "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath" not in wiring_block:
        return False
    return True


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

    def test_product_ps1_preserves_utf8_bom(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "WIM-Servicer-0.1.0.ps1 must retain UTF-8 BOM (edit tools may strip it)")

    def test_product_ps1_bom_guard_rejects_stripped_bom_negative_control(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        mutated = raw.lstrip(b"\xef\xbb\xbf")
        self.assertNotEqual(mutated, raw, "negative control must mutate its fixture")
        self.assertFalse(mutated.startswith(b"\xef\xbb\xbf"))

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

    def test_winlogon_persistence_inventory_is_read_only_and_wired_before_writes(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(winlogon_persistence_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Winlogon persistence values", doc)
        self.assertIn("Shell", doc)
        self.assertIn("Userinit", doc)
        self.assertIn("Taskman", doc)

    def test_winlogon_persistence_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(winlogon_persistence_contract_is_valid(mutated))

    def test_winlogon_persistence_contract_rejects_metadata_only_reader_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        wiring = product.find("$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory")
        writes = product.find("foreach ($policy in $catalog) {")
        self.assertGreater(wiring, -1)
        self.assertGreater(writes, wiring)
        wiring_block = product[wiring:writes]
        mutated_block = wiring_block.replace(
            "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            "Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            1,
        )
        self.assertNotEqual(mutated_block, wiring_block, "negative control must mutate its fixture")
        mutated = product[:wiring] + mutated_block + product[writes:]
        self.assertFalse(winlogon_persistence_contract_is_valid(mutated))

    def test_harness_winlogon_persistence_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineWinlogonPersistenceInventory {",
            "Winlogon Shell/Userinit/Taskman",
            "$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {",
            "no logon configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing Winlogon persistence wiring was accepted.", harness)
        self.assertIn("$mutatedWinlogonPersistenceText = $productText.Replace($winlogonPersistenceWiringMarker, '')", harness)

    def test_lsa_persistence_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(lsa_persistence_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("LSA SSP/AP packages", doc)
        self.assertIn("Authentication Packages", doc)
        self.assertIn("Security Packages", doc)

    def test_lsa_persistence_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(lsa_persistence_contract_is_valid(mutated))

    def test_lsa_persistence_contract_rejects_metadata_only_reader_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        wiring = product.find("$lsaInventory = @(Get-OfflineLsaPersistenceInventory")
        wpbt = product.find("$wpbtPolicy = @{ Hive = 'SYSTEM'; Path = \"$controlSet\\Control\\Session Manager\"; Name = 'DisableWpbtExecution'")
        self.assertGreater(wiring, -1)
        self.assertGreater(wpbt, wiring)
        wiring_block = product[wiring:wpbt]
        mutated_block = wiring_block.replace(
            "Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            "Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues",
            1,
        )
        self.assertNotEqual(mutated_block, wiring_block, "negative control must mutate its fixture")
        mutated = product[:wiring] + mutated_block + product[wpbt:]
        self.assertFalse(lsa_persistence_contract_is_valid(mutated))

    def test_harness_lsa_persistence_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineLsaPersistenceInventory {",
            "LSA SSP/AP package lists",
            "$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {",
            "no LSA configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing LSA persistence wiring was accepted.", harness)
        self.assertIn("$mutatedLsaText = $productText.Replace($lsaWiringMarker, '')", harness)

    def test_print_monitor_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(print_monitor_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Print monitors", doc)
        self.assertIn("ControlSet\\Control\\Print\\Monitors", doc)

    def test_print_monitor_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(print_monitor_contract_is_valid(mutated))

    def test_harness_print_monitor_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflinePrintMonitorInventory {",
            "print monitors",
            "$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
            "no print configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing print-monitor wiring was accepted.", harness)
        self.assertIn("$mutatedPrintMonitorText = $productText.Replace($printMonitorWiringMarker, '')", harness)

    def test_time_provider_inventory_is_read_only_and_wired_before_wpbt_write(self):
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertTrue(time_provider_contract_is_valid(product))
        doc = (ROOT / "docs/offline-inventory-coverage.md").read_text(encoding="utf-8")
        self.assertIn("Time providers", doc)
        self.assertIn("W32Time\\TimeProviders", doc)

    def test_time_provider_contract_rejects_removed_wiring_negative_control(self):
        product = PRODUCT.read_text(encoding="utf-8")
        marker = "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {"
        mutated = product.replace(marker, "", 1)
        self.assertNotEqual(mutated, product, "negative control must mutate its fixture")
        self.assertFalse(time_provider_contract_is_valid(mutated))

    def test_harness_time_provider_contract_markers_match_product_source(self):
        product = PRODUCT.read_text(encoding="utf-8")
        harness = POWERSHELL_HARNESS.read_text(encoding="utf-8")
        markers = (
            "function Get-OfflineTimeProviderInventory {",
            "W32Time time providers",
            "$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {",
            "no time-provider configuration was changed or classified",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, product)
                self.assertIn(marker, harness)
        self.assertIn("Static source-contract negative control failed: missing time-provider wiring was accepted.", harness)
        self.assertIn("$mutatedTimeProviderText = $productText.Replace($timeProviderWiringMarker, '')", harness)


if __name__ == "__main__":
    unittest.main()
