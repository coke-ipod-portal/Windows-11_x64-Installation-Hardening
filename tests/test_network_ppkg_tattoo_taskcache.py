#!/usr/bin/env python3
"""27th increment: network residue + provisioning packages + policy tattoo +
enrollment task cache opt-ins (2026-12-17).

Research for the 27th directive closed four still-uncovered target classes
from the spec section 10 end-state matrix and the anti-MDM framing gaps
(network profile stores, baked-in provisioning packages, applied-policy
tattoo records, enrollment scheduled-task registry cache). This module pins
the 27th-increment contracts:

* -RemoveNetworkResidue (new default-off opt-in): target-guarded deletion of
  WLAN profile XML files under ProgramData\\Microsoft\\Wlansvc\\Profiles\\
  Interfaces (C-0061 SOURCED-THIRD-PARTY), per-interface WLansvc Profiles
  registry subtrees (C-0061), NetworkList profile subkeys (C-0062
  SOURCED-THIRD-PARTY) and rasphone.pbk phonebooks at both documented paths
  (C-0063 SOURCED-THIRD-PARTY; _hiddenPbk excluded). Machine proxy values
  are NEVER written (C-0066 SOURCED: do not manually edit WinHttpSettings;
  reset stays a runtime operator step).
* -RemoveProvisioningPackages (new default-off opt-in): extension-only
  (*.ppkg) deletion under Recovery\\Customizations and
  ProgramData\\Microsoft\\Provisioning (C-0052 SOURCED: the provisioning
  engine always applies packages persisted in both roots); every other file
  untouched and package contents never opened.
* -RemovePolicyTattoo (new default-off opt-in): the PolicyManager
  current\\device subtree only (C-0064/C-0065 SOURCED-THIRD-PARTY);
  providers/AdmxInstalled stay -RemoveEnrollmentResidue scope, AdmxDefault
  and SOFTWARE\\Policies are never targets here.
* -RemoveEnrollmentTaskCache (new default-off opt-in): TaskCache Tree
  EnterpriseMgmt/EnterpriseMgmtNonCritical subtrees plus Id-linked canonical
  Tasks GUID entries (TASKCACHE-STRUCT-001 SOURCED-THIRD-PARTY); task XML
  files stay -DisableEnrollmentTasks scope and execution stop never relies
  on this switch.

Negative controls: none of the four blocks may run dsregcmd, write the live
HKLM, call the network, delete non-ppkg files, delete PolicyManager parents
or SOFTWARE\\Policies, touch WinINET/WinHTTP proxy values, or traverse a
reparse point.
"""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'WIM-Servicer-2.0.0.ps1').read_text(encoding='utf-8')
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'
B1 = chr(92)            # one backslash
B2 = chr(92) * 2        # two backslashes (script literal convention)

NR_START = "# --- Opt-in network profile residue removal"
PP_START = "# --- Opt-in baked-in provisioning package removal"
PT_START = "# --- Opt-in applied-policy tattoo removal"
TC_START = "# --- Opt-in enrollment scheduled-task cache removal"
TK_START = "# --- Opt-in WAM/token-broker cache removal"
WS1_STREAM = "# WS1 is the outer stream"

SWITCHES = ('RemoveNetworkResidue', 'RemoveProvisioningPackages',
            'RemovePolicyTattoo', 'RemoveEnrollmentTaskCache')

EXPECTED_CLAIMS = {
    'C-0061': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0062': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0063': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0064': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0065': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0066': ('SOURCED', '2027-03-17'),
}


def _slice(start, end):
    i = SRC.find(start)
    assert i != -1, "missing slice start: %s" % start
    j = SRC.find(end, i + len(start))
    assert j != -1, "missing slice end after %s" % end
    return SRC[i:j]


def _nr_block():
    return _slice(NR_START, PP_START)


def _pp_block():
    return _slice(PP_START, PT_START)


def _pt_block():
    return _slice(PT_START, TC_START)


def _tc_block():
    # The 28th-increment token-cache block sits between the task-cache block
    # and the WS1 stream anchor; keep this slice scoped to the 27th block.
    return _slice(TC_START, TK_START)


def _deletes(block):
    return re.findall(r"@\\('DELETE'.*?'/f'\\)", block)


class ClaimsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with CLAIMS.open(newline='', encoding='utf-8') as fh:
            cls.rows = list(csv.reader(fh))
        cls.by_id = {r[0]: r for r in cls.rows[1:]}

    def test_claims_present_with_labels_and_recheck(self):
        for cid, (label, recheck) in EXPECTED_CLAIMS.items():
            self.assertIn(cid, self.by_id, cid)
            row = self.by_id[cid]
            self.assertEqual(row[2], label, cid)
            self.assertEqual(row[10], recheck, cid)
            self.assertTrue(row[4].startswith('https://'), cid)
            self.assertEqual(row[7], '2026-12-17', cid)

    def test_claims_carry_verbatim_supporting_excerpts(self):
        self.assertIn('Profiles' + B1 + 'Interfaces', self.by_id['C-0061'][8])
        self.assertIn('NetworkList' + B1 + 'Profiles', self.by_id['C-0062'][8])
        self.assertIn('rasphone.pbk', self.by_id['C-0063'][8])
        self.assertIn('PolicyManager', self.by_id['C-0064'][8])
        self.assertIn('current' + B1 + 'Device', self.by_id['C-0065'][8])
        self.assertIn('WinHttpSettings', self.by_id['C-0066'][8])
        self.assertIn('Do not manually edit', self.by_id['C-0066'][8])

    def test_servicer_references_every_new_claim(self):
        for cid in EXPECTED_CLAIMS:
            self.assertIn(cid, SRC, cid)


class ParamDeclarationContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        for name in SWITCHES:
            self.assertEqual(SRC.count('[switch] $%s,' % name), 1, name)
            self.assertEqual(SRC.count('$%s,' % name), 1, name)

    def test_help_messages_cite_claims_guards_and_opt_out(self):
        self.assertIn('-RemoveNetworkResidue:$false alongside -KitchenSink opts that one out', SRC)
        self.assertIn('-RemoveProvisioningPackages:$false alongside -KitchenSink opts that one out', SRC)
        self.assertIn('-RemovePolicyTattoo:$false alongside -KitchenSink opts that one out', SRC)
        self.assertIn('-RemoveEnrollmentTaskCache:$false alongside -KitchenSink opts that one out', SRC)
        self.assertIn('claim C-0061 SOURCED-THIRD-PARTY', SRC)
        self.assertIn('claim C-0052 SOURCED', SRC)
        self.assertIn('claims C-0064 SOURCED-THIRD-PARTY', SRC)
        self.assertIn('claim TASKCACHE-STRUCT-001 SOURCED-THIRD-PARTY', SRC)
        self.assertIn('do not manually edit the WinHttpSettings binary', SRC)
        self.assertIn('the Windows-managed _hiddenPbk folder is deliberately excluded', SRC)
        self.assertIn('Policies tenant-pushed keys are never auto-deleted', SRC)

    def test_kitchen_sink_and_allowed_params_wiring(self):
        for name in SWITCHES:
            self.assertIn("ContainsKey('%s')) { $%s = $true }" % (name, name), SRC)
            self.assertIn("'%s'" % name, SRC)
        self.assertIn('-RemoveIntuneManagementExtension, -RemoveNetworkResidue, -RemoveProvisioningPackages, -RemovePolicyTattoo, -RemoveEnrollmentTaskCache, -RemoveTokenCache, -ExportCompressedCopy)', SRC)
        self.assertIn('RemoveIntuneManagementExtension, RemoveNetworkResidue, RemoveProvisioningPackages, RemovePolicyTattoo, RemoveEnrollmentTaskCache, RemoveTokenCache, ExportCompressedCopy', SRC)
        self.assertIn('and -RemoveNetworkResidue, -RemoveProvisioningPackages, -RemovePolicyTattoo and -RemoveEnrollmentTaskCache (27th increment, network/ppkg/policy-tattoo/task-cache target-guarded)', SRC)

    def test_whatif_disclosures_run_before_commit_and_before_oobe_write(self):
        preview = SRC.find('Preview only: no log, backup, directory, mount or registry writes.')
        self.assertGreater(preview, 0)
        oobe_write = SRC.find('SetOobeUnattendAnswers', preview)
        self.assertGreater(oobe_write, preview)
        for token in ('Would remove network profile residue',
                      'Would remove baked-in provisioning packages',
                      'Would remove applied-policy tattoo records',
                      'Would remove enrollment scheduled-task registry cache',
                      'Would remove WAM/token-broker cache residue'):
            pos = SRC.find(token)
            self.assertGreater(pos, 0, token)
            self.assertLess(pos, preview, token)
            self.assertLess(pos, oobe_write, token)


class NetworkResidueBlockContract(unittest.TestCase):
    def test_documented_paths_and_hiddenpbk_exclusion(self):
        block = _nr_block()
        self.assertIn("'ProgramData" + B1 + "Microsoft" + B1 + "Wlansvc" + B1 + "Profiles" + B1 + "Interfaces'", block)
        self.assertIn("'Microsoft" + B1 + "WLansvc" + B1 + "Interfaces'", block)
        self.assertIn("'Microsoft" + B1 + "Windows NT" + B1 + "CurrentVersion" + B1 + "NetworkList" + B1 + "Profiles'", block)
        self.assertIn("'ProgramData" + B1 + "Microsoft" + B1 + "Network" + B1 + "Connections" + B1 + "Pbk" + B1 + "rasphone.pbk'", block)
        self.assertIn("Users" + B1 + "' + [string]$nrUserDir.Name + '" + B1 + "AppData", block)
        self.assertNotIn('_hiddenPbk', block)

    def test_phonebook_walk_expects_folders_then_a_file(self):
        # An earlier walk treated the first folder as missing, so no phonebook
        # was ever removed.
        self.assertIn("$nrPartItem.PSIsContainer -ne ($nrRemaining -gt 0)", _nr_block())

    def test_proxy_values_never_written(self):
        block = _nr_block()
        for token in ('WinHttpSettings', 'ProxyServer', 'ProxyOverride',
                      'ProxySettingsPerUser', 'DefaultConnectionSettings',
                      'netsh'):
            self.assertNotIn(token, block, token)

    def test_snapshot_before_gc_before_delete(self):
        block = _nr_block()
        snap = block.find('WriteAllText($nrSnapshotPath')
        gc = block.find('[System.GC]::Collect()')
        dele = block.find("reg.exe DELETE network residue registry subtree")
        rm = block.find('Remove-Item -LiteralPath $nrFile')
        self.assertTrue(0 <= snap < gc < dele, (snap, gc, dele))
        self.assertTrue(0 <= snap < gc < rm, (snap, gc, rm))

    def test_bounded_snapshot_and_readback_refuse_survivors(self):
        block = _nr_block()
        self.assertIn('visited-cap reached with keys remaining', block)
        self.assertIn('snapshot record cap reached', block)
        self.assertIn('file survived delete', block)
        self.assertIn('subtree survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn("result = 'Blocked'", block)

    def test_notapplicable_skip_and_reparse_guards(self):
        block = _nr_block()
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('Network residue: no profile store targets present (NotApplicable; no write)', block)
        self.assertIn('Network residue removal skipped: opt-in switch not selected', SRC)
        self.assertIn('path component is a reparse point; refusing to delete through a link', block)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'NETWORK-RESIDUE-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0061', 'C-0062', 'C-0063', 'C-0066')", SRC)


class ProvisioningPackagesBlockContract(unittest.TestCase):
    def test_extension_only_filter_and_both_roots(self):
        block = _pp_block()
        self.assertIn("'Recovery" + B1 + "Customizations'", block)
        self.assertIn("'ProgramData" + B1 + "Microsoft" + B1 + "Provisioning'", block)
        self.assertIn("ieq '.ppkg'", block)
        self.assertIn('Remove-Item -LiteralPath $ppFile', block)
        # only ppkg files are ever collected as targets
        self.assertNotIn('AutopilotConfigurationFile.json', block)
        self.assertNotIn('provisioning-paths.json', block)

    def test_hashed_snapshot_before_gc_before_delete(self):
        block = _pp_block()
        hashpos = block.find('Get-FileHash -LiteralPath $ppFile -Algorithm SHA256')
        snap = block.find('WriteAllText($ppSnapshotPath')
        gc = block.find('[System.GC]::Collect()')
        dele = block.find('Remove-Item -LiteralPath $ppFile')
        self.assertTrue(0 <= hashpos < snap < gc < dele, (hashpos, snap, gc, dele))

    def test_walk_caps_and_readback(self):
        block = _pp_block()
        self.assertIn('directory walk visited-cap reached', block)
        self.assertIn('file target cap reached', block)
        self.assertIn('subdirectory reparse point encountered', block)
        self.assertIn('file survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn("result = 'Blocked'", block)

    def test_notapplicable_and_skip(self):
        block = _pp_block()
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('no *.ppkg files present under either root (NotApplicable; no write)', block)
        self.assertIn('Provisioning package removal skipped: opt-in switch not selected', SRC)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'PROVISIONING-PACKAGES-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0052')", SRC)


class PolicyTattooBlockContract(unittest.TestCase):
    def test_exact_device_subtree_target(self):
        block = _pt_block()
        self.assertIn("$ptTargetSpec = @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft" + B1 + "PolicyManager" + B1 + "current" + B1 + "device' }", block)
        # scope guards: the only registry Key literal in the block is the
        # device subtree; other PolicyManager/Policies surfaces are never specs
        key_specs = re.findall(r"Key = '([^']+)'", block)
        self.assertEqual(key_specs, ['Microsoft' + B1 + 'PolicyManager' + B1 + 'current' + B1 + 'device'])
        for token in ('Microsoft' + B1 + 'PolicyManager' + B1 + 'AdmxInstalled',
                      'Microsoft' + B1 + 'PolicyManager' + B1 + 'AdmxDefault',
                      'Microsoft' + B1 + 'PolicyManager' + B1 + 'Providers',
                      'OMADM', 'Enrollments'):
            self.assertNotIn(token, block, token)

    def test_snapshot_before_gc_before_delete(self):
        block = _pt_block()
        snap = block.find('WriteAllText($ptSnapshotPath')
        gc = block.find('[System.GC]::Collect()')
        dele = block.find('reg.exe DELETE PolicyManager')
        self.assertTrue(0 <= snap < gc < dele, (snap, gc, dele))

    def test_readback_notapplicable_and_skip(self):
        block = _pt_block()
        self.assertIn('subtree survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('current' + B1 + 'device subtree not present (NotApplicable; no write)', block)
        self.assertIn('Policy tattoo removal skipped: opt-in switch not selected', SRC)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'POLICY-TATTOO-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0064', 'C-0065')", SRC)


class EnrollmentTaskCacheBlockContract(unittest.TestCase):
    def test_tree_roots_and_canonical_guid_pairing(self):
        block = _tc_block()
        self.assertIn("'Microsoft" + B1 + "Windows NT" + B1 + "CurrentVersion" + B1 + "Schedule" + B1 + "TaskCache" + B1 + "Tree" + B1 + "Microsoft" + B1 + "Windows'", block)
        self.assertIn("$tcSubName -eq 'EnterpriseMgmt' -or $tcSubName -eq 'EnterpriseMgmtNonCritical'", block)
        pattern = re.search(r"\$tcGuidPattern = '([^']+)'", block).group(1)
        guid = "1D1D1D1D-0000-4000-8000-000000000002"
        # Windows stores "{GUID}"; the Tasks key has the same name.
        self.assertRegex("{" + guid + "}", pattern)
        self.assertRegex(guid.lower(), pattern)
        for bad in ("{" + guid, guid + "}", guid + "\\..\\x", ""):
            self.assertNotRegex(bad, pattern)
        self.assertIn("Schedule" + B1 + "TaskCache" + B1 + "Tasks" + B1 + "' + $tcId", block)

    def test_ids_collected_before_any_delete(self):
        block = _tc_block()
        idwalk = block.find('$tcIdQueue')
        idcheck = block.find('$tcTaskKey = (')
        snap = block.find('WriteAllText($tcSnapshotPath')
        dele = block.find("reg.exe DELETE enrollment TaskCache target")
        self.assertTrue(0 <= idwalk < idcheck < snap < dele, (idwalk, idcheck, snap, dele))

    def test_xml_files_never_written_here(self):
        block = _tc_block()
        self.assertNotIn('.xml', block)
        self.assertNotIn('Settings' + B1 + 'Enabled', block)
        self.assertIn('task XML files untouched', block)
        self.assertIn('execution state still derives from -DisableEnrollmentTasks XML settings', block)

    def test_readback_notapplicable_and_skip(self):
        block = _tc_block()
        self.assertIn('subtree survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('no EnterpriseMgmt Tree or Tasks targets present (NotApplicable; no write)', block)
        self.assertIn('Enrollment task cache removal skipped: opt-in switch not selected', SRC)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'ENROLLMENT-TASK-CACHE-REMOVE'", SRC)
        self.assertIn("claims      = @('TASKCACHE-STRUCT-001')", SRC)


class AclProtectedDeleteContract(unittest.TestCase):
    """Remove-OfflineRegistrySubtree: reg.exe is refused on TaskCache keys."""

    @classmethod
    def setUpClass(cls):
        cls.helper = _slice("function Remove-OfflineRegistrySubtree {",
                            "function Get-OfflineServiceInventory {")

    def test_task_cache_targets_use_it(self):
        self.assertIn("Remove-OfflineRegistrySubtree -HiveName ([string]$tcTarget.Hive) "
                      "-KeyPath ([string]$tcTarget.Key)", _tc_block())

    def test_only_hives_loaded_by_this_run(self):
        self.assertIn("if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne "
                      "$script:SoftwareHiveName) { throw", self.helper)
        self.assertLess(self.helper.find("throw"), self.helper.find("::DeleteTree("))

    def test_respects_the_dacl(self):
        # Delete and read rights only, which Windows grants on TaskCache keys.
        self.assertIn("DeleteAndRead = 0x10000 | 0x8 | QueryValue", self.helper)
        for bypass in ("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
                       "SetAccessControl", "Set-Acl", "RegSetKeySecurity", "$script:RegExe"):
            self.assertNotIn(bypass, self.helper)

    def test_registry_links_are_refused_before_anything_is_deleted(self):
        self.assertIn("RegOpenKeyExW(LocalMachine, path, 8, access, out key)", self.helper)
        self.assertIn("is a registry link; it is never followed.", self.helper)
        delete = self.helper[self.helper.find("private static void Delete(string path)"):]
        self.assertLess(delete.find("Open(path, DeleteAndRead)"), delete.find("NtDeleteKey(key)"))

    def test_registry_keys_with_spaces_are_quoted_for_reg_exe(self):
        for hive_key in ("$joinTarget.Hive)\\$([string]$joinTarget.Key)",
                         "$nrTarget.Hive)\\$([string]$nrTarget.Key)"):
            self.assertIn('"`"HKLM\\$([string]' + hive_key + '`""', SRC)
        self.assertNotIn('"/Image:$($script:MountDirPath)"', SRC)

    def test_task_ids_tolerate_a_trailing_nul_and_block_other_shapes(self):
        block = _tc_block()
        self.assertIn("$tcIdData = ([string]$tcValue.Data).TrimEnd([char]0)", block)
        self.assertIn("unrecognized Id value; its Tasks entry cannot be linked", block)


class NegativeControls(unittest.TestCase):
    def test_no_dsregcmd_or_live_hive_writes_in_any_block(self):
        for block in (_nr_block(), _pp_block(), _pt_block(), _tc_block()):
            self.assertNotIn('dsregcmd', block)
            stripped = block.replace('$([string]$nrTarget.Hive)', '')
            stripped = stripped.replace('$([string]$ptTargetSpec.Hive)', '')
            stripped = stripped.replace('$([string]$tcTarget.Hive)', '')
            self.assertNotIn('HKLM' + B2 + 'SOFTWARE' + B2, stripped)
            self.assertNotIn('HKLM' + B1 + 'SOFTWARE' + B1, stripped)

    def test_no_live_endpoint_or_network_calls(self):
        for block in (_nr_block(), _pp_block(), _pt_block(), _tc_block()):
            self.assertNotIn('Invoke-WebRequest', block)
            self.assertNotIn('Get-WmiObject', block)
            self.assertNotIn('Remove-ItemProperty', block)
            self.assertNotIn('netsh', block)

    def test_evidence_dir_required_before_any_write(self):
        for block, label in ((_nr_block(), 'Network residue'),
                             (_pp_block(), 'Provisioning package'),
                             (_pt_block(), 'Policy tattoo'),
                             (_tc_block(), 'Enrollment task cache')):
            self.assertIn('%s removal requested but no evidence directory exists' % label, block)

    def test_doctored_reparse_guard_is_detected(self):
        block = _nr_block()
        guard = 'if (Test-LinkReparsePoint -Item $nrPartItem) {'
        self.assertGreaterEqual(block.count(guard), 1)
        doctored = block.replace(guard, 'if ($false) {')
        self.assertNotEqual(doctored, block)
        self.assertNotIn(guard, doctored)

    def test_doctored_ppkg_extension_filter_is_detected(self):
        block = _pp_block()
        doctored = block.replace("ieq '.ppkg'", "ieq '.log'", 1)
        self.assertNotEqual(doctored, block)
        self.assertIn("ieq '.log'", doctored)
        self.assertNotIn("ieq '.ppkg'", doctored)


if __name__ == '__main__':
    unittest.main()
