"""Offline target metadata + Default-User NTUSER.DAT contract tests.

During a real WS1 apply (mount live) the servicer must read bounded offline
target metadata (build/UBR/edition/architecture) with explicit provenance and
inventory the Default-User profile hive read-only (load -> read -> unload in
finally), recording both in the evidence manifest. Nothing here claims runtime
state, authenticity, or profile mutation.
"""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ws2_source_contract as ws2_contract

ROOT = pathlib.Path(__file__).resolve().parent.parent
PRODUCT = ROOT / 'WIM-Servicer-1.0.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


class TestTargetMetadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.main_at = cls.src.find('# Main\n')

    def test_flag_and_hive_name_initialized_at_script_top(self):
        self.assertIn('$script:DefaultUserHiveLoaded = $false', self.src)
        self.assertIn("$script:DefaultUserHiveName = 'OWH_USR_' + $runId", self.src)
        # Manifest-safe summaries exist before any run path can reference them.
        self.assertIn("$script:TargetMetadata = [ordered]@{ status = 'not-read' }", self.src)
        self.assertIn("$script:DefaultUserProfileSummary = [ordered]@{ status = 'not-read' }", self.src)

    def test_mount_helper_accepts_the_default_user_hive_name(self):
        start = self.src.find('function Mount-OfflineHive')
        end = self.src.find('function Dismount-OfflineHive')
        self.assertGreater(start, 0)
        seg = self.src[start:end]
        self.assertIn('elseif ($HiveName -eq $script:DefaultUserHiveName) { $script:DefaultUserHiveLoaded = $true }', seg)
        self.assertIn("else { throw 'Unexpected hive name.' }", seg)

    def test_cleanup_unloads_a_still_loaded_default_user_hive(self):
        self.assertIn('Cleanup: unloading Default-User hive ...', self.src)
        self.assertIn('-and -not $script:DefaultUserHiveLoaded)', self.src)
        self.assertIn('-or $script:DefaultUserHiveLoaded))', self.src)

    def test_target_metadata_reads_researched_value_names(self):
        block_start = self.src.find('Offline target metadata (provenance: mounted image')
        self.assertGreater(block_start, self.main_at)
        block = self.src[block_start:block_start + 4000]
        for name in ('ProductName', 'EditionID', 'DisplayVersion', 'CurrentBuild',
                     'UBR', 'BuildLabEx', 'InstallationType'):
            with self.subTest(value=name):
                self.assertIn("'%s'" % name, block)
        self.assertIn('value presence/metadata only, not a runtime or authenticity claim', block)

    def test_architecture_read_from_ntdll_pe_header(self):
        block_start = self.src.find('Offline target metadata (provenance: mounted image')
        block = self.src[block_start:block_start + 4000]
        self.assertIn("Join-Path $script:MountDirPath 'Windows\\System32\\ntdll.dll'", block)
        self.assertIn('$peSignature -eq 0x00004550', block)
        self.assertIn("0x8664", block)
        self.assertIn("0xAA64", block)

    def test_default_user_hive_load_read_unload_lifecycle(self):
        load = self.src.find('Mount-OfflineHive -HiveName $script:DefaultUserHiveName -HiveFile $defaultUserHiveFile')
        self.assertGreater(load, self.main_at, 'Default-User hive never loaded')
        finally_at = self.src.find('Dismount-OfflineHive -HiveName $script:DefaultUserHiveName -Confirm:$false', load)
        self.assertGreater(finally_at, load, 'Default-User hive never unloaded')
        # The unload must sit in a finally so a read failure cannot leak the hive.
        finally_header = self.src.rfind('finally {', load, finally_at)
        self.assertGreater(finally_header, load)
        self.assertIn('read-only inventory of the first-logon template profile', self.src)
        self.assertIn('no Default-User NTUSER.DAT present in the mounted image', self.src)

    def test_default_user_block_runs_before_nested_phases_and_before_commit(self):
        du = self.src.find('Default-User profile hive: read-only first-logon template inventory')
        nested = self.src.find('Invoke-Ws1NestedWs2Phases -Context', self.main_at)
        commit = self.src.find("'/Commit', '/CheckIntegrity'", self.main_at)
        self.assertGreater(du, self.main_at)
        self.assertGreater(nested, du, 'nested phases must see the Default-User outcome')
        self.assertGreater(commit, nested, 'commit must follow the read')

    def test_manifest_records_both_sections(self):
        self.assertIn('target_metadata                 = $script:TargetMetadata', self.src)
        self.assertIn('default_user_profile             = $script:DefaultUserProfileSummary', self.src)

    def test_no_powershell7_only_constructs_in_new_regions(self):
        start = self.src.find('Offline target metadata (provenance: mounted image')
        end = self.src.find('# --- Nested WS2 phases + optional Tier B staging')
        self.assertGreater(end, start)
        self.assertEqual([], ws2_contract.find_banned(self.src[start:end]))


if __name__ == '__main__':
    unittest.main()
