"""Portable contracts for the ProgramData-provisioning, token-broker and
event-channel offline inventories (read-only, bounded, redacted).

No Windows PowerShell, WIM, hive, token file, evtx content or endpoint is
accessed here.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / 'WIM-Servicer-0.4.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def fn_body(source, name):
    start = source.find('function %s {' % name)
    if start < 0:
        return ''
    end = source.find('\nfunction ', start + 1)
    return source[start:end] if end >= 0 else source[start:]


FORBIDDEN = (
    'Get-Content', 'ReadAllBytes', 'Get-FileHashSha256Hex', 'Remove-Item',
    'Get-ChildItem -Recurse', 'Invoke-Item', 'Start-Process',
    'Name = $child.Name', 'Path = $child.FullName', 'Register-ScheduledTask',
    'Set-ItemProperty', 'New-ItemProperty',
)


class TestOfflineSurfaceInventories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.main = cls.src.split('# Main\n', 1)[-1]

    # ---------------------------------------------------------- function shape
    def test_three_helpers_exist_with_bounds(self):
        for name in (
            'Get-OfflineProgramDataProvisioningInventory',
            'Get-OfflineTokenBrokerInventory',
            'Get-OfflineEventLogInventory',
        ):
            with self.subTest(name=name):
                body = fn_body(self.src, name)
                self.assertTrue(body, name + ' missing')
                self.assertIn('[CmdletBinding()]', body)
                self.assertIn("[Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot", body)
                self.assertIn('[ValidateRange(1,', body)
                self.assertIn('Select-Object -First', body)

    def test_helpers_are_read_only_and_metadata_only(self):
        for name in (
            'Get-OfflineProgramDataProvisioningInventory',
            'Get-OfflineTokenBrokerInventory',
            'Get-OfflineEventLogInventory',
        ):
            body = fn_body(self.src, name)
            for token in FORBIDDEN:
                with self.subTest(name=name, token=token):
                    self.assertNotIn(token, body)
        # Every row keeps the redaction/attribution contract.
        for name in (
            'Get-OfflineProgramDataProvisioningInventory',
            'Get-OfflineTokenBrokerInventory',
            'Get-OfflineEventLogInventory',
        ):
            body = fn_body(self.src, name)
            self.assertIn("Attribution = 'unknown'", body)
            self.assertIn('ContentsRead = $false', body)

    def test_reparse_guards_present(self):
        for name in (
            'Get-OfflineProgramDataProvisioningInventory',
            'Get-OfflineTokenBrokerInventory',
            'Get-OfflineEventLogInventory',
        ):
            body = fn_body(self.src, name)
            with self.subTest(name=name):
                self.assertIn('[System.IO.FileAttributes]::ReparsePoint', body)
                self.assertIn("Status = 'SkippedReparsePoint'", body)

    # ------------------------------------------------------------- redaction
    def test_provisioning_and_token_names_are_redacted(self):
        pd = fn_body(self.src, 'Get-OfflineProgramDataProvisioningInventory')
        self.assertIn("Get-RedactedIdentifierValue -Value $child.Name -Kind 'Id'", pd)
        self.assertNotIn("Locator = $child.FullName", pd)
        tb = fn_body(self.src, 'Get-OfflineTokenBrokerInventory')
        self.assertIn("Get-RedactedIdentifierValue -Value $profile.Name -Kind 'Id'", tb)
        for token in ('CryptUnprotectData', 'ProtectedData', 'ConvertTo-SecureString'):
            self.assertNotIn(token, tb)

    # -------------------------------------------------------- sourced patterns
    def test_tokenbroker_pattern_list(self):
        tb = fn_body(self.src, 'Get-OfflineTokenBrokerInventory')
        for pattern in (
            'AppData\\Local\\Microsoft\\TokenBroker\\Cache',
            'AppData\\Local\\Microsoft\\OneAuth',
            'AppData\\Local\\Microsoft\\IdentityCache',
            'Microsoft.AAD.BrokerPlugin_*',
            "systemprofile', 'AppData', 'Local', 'Microsoft', 'Windows', 'CloudAPCache",
            "'*.tbres'",
        ):
            with self.subTest(pattern=pattern):
                self.assertIn(pattern, tb)

    def test_eventlog_channel_list_is_sourced_five(self):
        el = fn_body(self.src, 'Get-OfflineEventLogInventory')
        expected = [
            'Microsoft-Windows-AAD%4Operational.evtx',
            'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx',
            'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Operational.evtx',
            'Microsoft-Windows-Provisioning-Diagnostics-Provider%4Admin.evtx',
            'Microsoft-Windows-ModernDeployment-Diagnostics-Provider%4Autopilot.evtx',
        ]
        self.assertIn('$channelNames = @(', el)
        for channel in expected:
            with self.subTest(channel=channel):
                self.assertIn(channel, el)
        # Presence-only contract: no parser/export machinery anywhere in the body.
        for token in ('Get-WinEvent', 'wevtutil', 'Export-Clixml', 'evtexport'):
            self.assertNotIn(token, el)
        self.assertIn("Status = 'MissingOrInaccessible'", el)
        self.assertIn('not proof the channel is disabled or empty', el)

    # ----------------------------------------------------------------- wiring
    def test_ws1_wiring_logs_records_read_only(self):
        for wiring, log_prefix in (
            ('$programDataProvisioningInventory = @(Get-OfflineProgramDataProvisioningInventory -ImageRoot $script:MountDirPath)',
             'ProgramData provisioning inventory record: '),
            ('$tokenBrokerInventory = @(Get-OfflineTokenBrokerInventory -ImageRoot $script:MountDirPath)',
             'Token-broker inventory record: '),
            ('$eventLogInventory = @(Get-OfflineEventLogInventory -ImageRoot $script:MountDirPath)',
             'Event-channel inventory record: '),
        ):
            with self.subTest(wiring=wiring):
                self.assertIn(wiring, self.main)
                self.assertIn(log_prefix, self.main)
        # All three WS1 blocks run before hive mounts and policy writes.
        first_wiring = self.main.find('$programDataProvisioningInventory = @(')
        first_mount = self.main.find('Mount-OfflineHive -HiveName $script:SystemHiveName')
        self.assertGreater(first_wiring, 0)
        self.assertGreater(first_mount, first_wiring)

    def test_ws2_bundle_and_classifier_are_wired(self):
        self.assertIn('ProgramDataProvisioning = @(Get-OfflineProgramDataProvisioningInventory -ImageRoot $ImageRoot)', self.src)
        self.assertIn('TokenBroker = @(Get-OfflineTokenBrokerInventory -ImageRoot $ImageRoot)', self.src)
        self.assertIn('EventLogs = @(Get-OfflineEventLogInventory -ImageRoot $ImageRoot)', self.src)
        for param in (
            '[object[]] $ProgramDataProvisioningInventory = @()',
            '[object[]] $TokenBrokerInventory = @()',
            '[object[]] $EventLogInventory = @()',
        ):
            self.assertIn(param, self.src)
        for token in (
            'programdata-provisioning-package-present',
            'tokenbroker-surface-present',
            'mdm-eventlog-channel-present',
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.src)
        # Both classifier call sites pass the new inventories.
        self.assertEqual(self.src.count('-TokenBrokerInventory @($inventory.TokenBroker)'), 1)
        self.assertEqual(self.src.count('-TokenBrokerInventory $(if ($null -ne $ws1TokenInv)'), 1)

    def test_docs_disclose_the_three_surfaces(self):
        coverage = (ROOT / 'docs' / 'offline-inventory-coverage.md').read_text(encoding='utf-8')
        matrix = (ROOT / 'docs' / 'ws2-artifact-matrix.md').read_text(encoding='utf-8')
        for doc, needles in (
            (coverage, ('ProgramData provisioning packages', 'WAM / token-broker surfaces', 'Event channels (`winevt\\Logs`)')),
            (matrix, ('Get-OfflineProgramDataProvisioningInventory', 'Get-OfflineTokenBrokerInventory', 'Get-OfflineEventLogInventory')),
        ):
            for needle in needles:
                with self.subTest(doc=doc[-30:], needle=needle):
                    self.assertIn(needle, doc)


if __name__ == '__main__':
    unittest.main(verbosity=2)
