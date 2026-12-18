"""Portable contracts for bounded, read-only offline provisioning-package inventory.

No Windows PowerShell, WIM, hive, package contents or endpoint is accessed here.
"""
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / 'WIM-Servicer-0.4.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def helper_body(source):
    start = source.find('function Get-OfflineProvisioningPackageInventory {')
    if start < 0:
        return ''
    end = source.find('\nfunction ', start + 1)
    return source[start:end] if end >= 0 else source[start:]


def inventory_contract_issues(source):
    body = helper_body(source)
    if not body:
        return ['offline provisioning inventory helper missing']
    issues = []
    for marker in (
        '[CmdletBinding()]',
        "@('Windows', 'Provisioning', 'Packages')",
        '[System.IO.FileAttributes]::ReparsePoint',
        "Status = 'SkippedReparsePoint'",
        '[ValidateRange(1, 4096)]',
        'Select-Object -First ($MaximumEntries + 1)',
        "Status = 'LimitReached'",
        "-ieq '.ppkg'",
        "Get-RedactedIdentifierValue -Value $child.Name -Kind 'Id'",
        "Attribution = 'unknown'",
        "ContentsRead = $false",
    ):
        if marker not in body:
            issues.append('missing contract: ' + marker)
    for forbidden in ('Get-Content', 'ReadAllBytes', 'Get-FileHashSha256Hex', 'Remove-Item',
                      'Get-ChildItem -Recurse', 'Invoke-Item', 'Start-Process', 'Name = $child.Name',
                      'Path = $child.FullName'):
        if forbidden in body:
            issues.append('forbidden operation/data: ' + forbidden)
    return issues


def wiring_contract_issues(source):
    main = source.split('# Main\n', 1)[-1]
    wiring = '$provisioningInventory = @(Get-OfflineProvisioningPackageInventory -ImageRoot $script:MountDirPath)'
    log = 'Provisioning-package inventory record: '
    writes = ('Mount-OfflineHive -HiveName $script:SystemHiveName', '$wpbtPolicy = @{', 'foreach ($policy in $catalog) {')
    issues = []
    if wiring not in main:
        issues.append('offline provisioning inventory is not wired')
    if log not in main:
        issues.append('offline provisioning inventory records are not logged')
    if 'no package contents were opened and no package was changed' not in main:
        issues.append('read-only inventory boundary is not disclosed')
    if wiring in main:
        for marker in writes:
            if marker not in main or main.index(wiring) >= main.index(marker):
                issues.append('inventory must precede ' + marker)
    return issues


class OfflineProvisioningInventoryContract(unittest.TestCase):
    def test_helper_is_bounded_reparse_safe_and_metadata_only(self):
        self.assertEqual(inventory_contract_issues(read(PRODUCT)), [])

    def test_reparse_guard_negative_control(self):
        source = read(PRODUCT)
        body = helper_body(source)
        damaged_body = body.replace('[System.IO.FileAttributes]::ReparsePoint', '[System.IO.FileAttributes]::Hidden')
        damaged = source.replace(body, damaged_body, 1)
        self.assertTrue(damaged_body != body)
        self.assertIn('missing contract: [System.IO.FileAttributes]::ReparsePoint', inventory_contract_issues(damaged))

    def test_limit_negative_control(self):
        source = read(PRODUCT)
        body = helper_body(source)
        damaged_body = body.replace('Select-Object -First ($MaximumEntries + 1)', 'Select-Object -First 999999')
        damaged = source.replace(body, damaged_body, 1)
        self.assertTrue(damaged_body != body)
        self.assertIn('missing contract: Select-Object -First ($MaximumEntries + 1)', inventory_contract_issues(damaged))

    def test_raw_name_or_deletion_negative_controls(self):
        source = read(PRODUCT)
        body = helper_body(source)
        for injected in ('Name = $child.Name', 'Remove-Item -LiteralPath $child.FullName'):
            with self.subTest(injected=injected):
                damaged = source.replace(body, body + '\n# ' + injected, 1)
                self.assertTrue(any('forbidden operation/data:' in issue for issue in inventory_contract_issues(damaged)))

    def test_inventory_is_wired_before_hive_and_policy_writes(self):
        self.assertEqual(wiring_contract_issues(read(PRODUCT)), [])

    def test_missing_wiring_negative_control(self):
        source = read(PRODUCT)
        marker = '$provisioningInventory = @(Get-OfflineProvisioningPackageInventory -ImageRoot $script:MountDirPath)'
        damaged = source.replace(marker, '# inventory wiring removed', 1)
        self.assertTrue(damaged != source)
        self.assertIn('offline provisioning inventory is not wired', wiring_contract_issues(damaged))

    def test_docs_disclose_metadata_only_and_unknown_attribution(self):
        matrix = read(ROOT / 'docs' / 'ws2-artifact-matrix.md')
        row = next((line for line in matrix.splitlines() if line.startswith('| 10 |')), '')
        for marker in ('Get-OfflineProvisioningPackageInventory', 'metadata-only', 'unknown', 'no deletion'):
            self.assertIn(marker, row)
        coverage = read(ROOT / 'docs' / 'offline-inventory-coverage.md')
        for marker in ('Provisioning packages', 'Windows\\Provisioning\\Packages', 'no package contents', 'reparse'):
            self.assertIn(marker, coverage)

    def test_authored_windows_fixture_and_parse_harness_are_present(self):
        pester = read(ROOT / 'tests' / 'WIM-Servicer.DotSource.Tests.ps1')
        for marker in ('Get-OfflineProvisioningPackageInventory -ImageRoot', 'PROVISIONING_INVENTORY_OK',
                       'SkippedReparsePoint', 'LimitReached', 'Get-FileHashSha256Hex'):
            self.assertIn(marker, pester)
        harness = read(ROOT / 'tests' / 'parse-powershell51.ps1')
        self.assertIn('$provisioningWiringMarker', harness)
        self.assertIn('$mutatedProvisioningText', harness)


if __name__ == '__main__':
    unittest.main()
