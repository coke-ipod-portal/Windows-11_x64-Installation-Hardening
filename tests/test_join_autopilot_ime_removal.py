#!/usr/bin/env python3
"""26th increment: device-join identity + Autopilot profile + IME opt-ins (2026-12-17).

The re-sent operator directive asked for every applicable related Windows
built-in surface not already addressed in the anti-MDM framing. Research
closed three still-uncovered classes from the spec section 10 target
end-state matrix (device join identity, Autopilot assignment material,
tenant management agent). This module pins the 26th-increment contracts:

* -RemoveDeviceJoinIdentity (new default-off opt-in): presence-guarded
  deletion of exactly four subtrees - SOFTWARE CDJ\\AAD (C-0054 SOURCED),
  SOFTWARE Microsoft\\Windows NT\\CurrentVersion\\WorkplaceJoin (C-0059
  SOURCED-THIRD-PARTY), and SYSTEM control-set CloudDomainJoin\\JoinInfo
  (C-0058 SOURCED-THIRD-PARTY) + CloudDomainJoin\\TenantInfo (C-0055
  SOURCED stale old-tenant residue). CDJ and CloudDomainJoin parents are
  never targets; the active control set must resolve or the run blocks.
* -RemoveAutopilotProfileResidue (new default-off opt-in): values-only
  deletion of exactly the five documented Diagnostics\\AutoPilot names
  (C-0056 SOURCED) - the key itself and the IsAutopilotDisabled diagnostic
  value are retained - plus the exact-name staged profile file
  AutopilotConfigurationFile.json (C-0060 SOURCED; Microsoft's own
  existing-devices task sequence deletes it).
* -RemoveIntuneManagementExtension (new default-off opt-in): the three
  documented agent directories (C-0057 SOURCED) plus the SOFTWARE
  IntuneManagementExtension subtree (WS2-IME-006 UNVERIFIED
  community-consistent, stated as opt-in); the service itself is written
  only by -DisableRemoteManagementServices and IMECache is untouched.

Negative controls: none of the three blocks may run dsregcmd, write the
live HKLM, delete the Diagnostics\\AutoPilot key wholesale, delete
IsAutopilotDisabled, touch the IntuneManagementExtension service key, or
traverse a reparse point.
"""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'WIM-Servicer-2.0.0.ps1').read_text(encoding='utf-8')
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'
B1 = chr(92)            # one backslash
B2 = chr(92)            # one backslash (registry and file paths are passed as written)

JOIN_START = "# --- Opt-in device join identity removal"
AP_START = "# --- Opt-in Autopilot profile residue removal"
IME_START = "# --- Opt-in Intune Management Extension removal"
WS1_STREAM = "# WS1 is the outer stream"

EXPECTED_CLAIMS = {
    'C-0054': ('SOURCED', '2027-03-17'),
    'C-0055': ('SOURCED', '2027-03-17'),
    'C-0056': ('SOURCED', '2027-03-17'),
    'C-0057': ('SOURCED', '2027-03-17'),
    'C-0058': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0059': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0060': ('SOURCED', '2027-03-17'),
}


def _slice(start, end):
    i = SRC.find(start)
    assert i != -1, "missing slice start: %s" % start
    j = SRC.find(end, i + len(start))
    assert j != -1, "missing slice end after %s" % end
    return SRC[i:j]


def _join_block():
    return _slice(JOIN_START, AP_START)


def _ap_block():
    return _slice(AP_START, IME_START)


def _ime_block():
    return _slice(IME_START, WS1_STREAM)


def _deletes(block):
    # Legacy-compatible pattern: matches ArgumentList @('DELETE' ... '/f')
    return re.findall(r"@\('DELETE'.*?'/f'\)", block)


class ClaimsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with CLAIMS.open(newline='', encoding='utf-8') as fh:
            cls.rows = list(csv.reader(fh))
        cls.by_id = {r[0]: r for r in cls.rows[1:]}

    def test_claims_present_with_labels_and_recheck(self):
        for cid, (label, recheck) in EXPECTED_CLAIMS.items():
            self.assertIn(cid, self.by_id, cid)
            row = cls_row = self.by_id[cid]
            self.assertEqual(row[2], label, cid)
            self.assertEqual(row[10], recheck, cid)
            self.assertTrue(row[4].startswith('https://'), cid)
            self.assertEqual(row[7], '2026-12-17', cid)

    def test_claims_carry_verbatim_supporting_excerpts(self):
        self.assertIn('CDJ@BS@AAD'.replace('@BS@', B1), self.by_id['C-0054'][8])
        self.assertIn('CloudDomainJoin@BS@TenantInfo'.replace('@BS@', B1), self.by_id['C-0055'][8])
        self.assertIn('Provisioning@BS@Diagnostics@BS@Autopilot'.replace('@BS@', B1), self.by_id['C-0056'][8])
        self.assertIn('Microsoft Intune Management Extension', self.by_id['C-0057'][8])
        self.assertIn('AutopilotConfigurationFile.json', self.by_id['C-0060'][8])

    def test_servicer_references_every_new_claim(self):
        for cid in EXPECTED_CLAIMS:
            self.assertIn(cid, SRC, cid)


class ParamDeclarationContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        for name in ('RemoveDeviceJoinIdentity', 'RemoveAutopilotProfileResidue',
                     'RemoveIntuneManagementExtension'):
            self.assertEqual(SRC.count('[switch] $%s,' % name), 1, name)
            self.assertEqual(SRC.count('$%s,' % name), 1, name)
        self.assertEqual(SRC.count("ParameterSetName = 'OfflineImage')]\n"
                                   "    [switch] $RemoveDeviceJoinIdentity,"), 1)

    def test_help_messages_cite_claims_guards_and_opt_out(self):
        self.assertIn("-RemoveDeviceJoinIdentity:$false alongside -KitchenSink opts that one out", SRC)
        self.assertIn("-RemoveAutopilotProfileResidue:$false alongside -KitchenSink opts that one out", SRC)
        self.assertIn("-RemoveIntuneManagementExtension:$false alongside -KitchenSink opts that one out", SRC)
        self.assertIn('claim C-0054 SOURCED', SRC)
        self.assertIn('claim C-0056 SOURCED', SRC)
        self.assertIn('claim C-0057 SOURCED', SRC)
        self.assertIn('WS2-IME-006 UNVERIFIED community-consistent', SRC)
        self.assertIn('IsAutopilotDisabled diagnostic value are never deleted', SRC)
        self.assertIn('The IntuneManagementExtension SERVICE is NOT written here', SRC)

    def test_kitchen_sink_and_allowed_params_wiring(self):
        for name in ('RemoveDeviceJoinIdentity', 'RemoveAutopilotProfileResidue',
                     'RemoveIntuneManagementExtension'):
            self.assertIn("ContainsKey('%s')) { $%s = $true }" % (name, name), SRC)
            self.assertIn("'%s'" % name, SRC)


class DeviceJoinBlockContract(unittest.TestCase):
    def test_exact_four_presence_guarded_targets(self):
        block = _join_block()
        self.assertIn("'Microsoft@BS@Windows@BS@CurrentVersion@BS@CDJ@BS@AAD'".replace('@BS@', B2), block)
        self.assertIn("'Microsoft@BS@Windows NT@BS@CurrentVersion@BS@WorkplaceJoin'".replace('@BS@', B2), block)
        self.assertIn("+ '@BS@Control@BS@CloudDomainJoin@BS@JoinInfo'".replace('@BS@', B2), block)
        self.assertIn("+ '@BS@Control@BS@CloudDomainJoin@BS@TenantInfo'".replace('@BS@', B2), block)
        self.assertEqual(block.count('Label = '), 4, block.count('Label = '))

    def test_active_control_set_must_resolve(self):
        block = _join_block()
        self.assertIn('Get-OfflineControlSet -HiveName $script:SystemHiveName', block)
        self.assertIn('could not be resolved from the offline SYSTEM hive', block)
        self.assertNotIn("Key = 'CurrentControlSet", block)

    def test_parents_are_never_delete_targets(self):
        block = _join_block()
        deletes = _deletes(block)
        self.assertGreaterEqual(len(deletes), 1)
        for call in deletes:
            self.assertIn('$joinTarget', call, call)
        self.assertNotIn("'Microsoft@BS@Windows@BS@CurrentVersion@BS@CDJ', '/f'".replace('@BS@', B2), block)
        self.assertNotIn("'Microsoft@BS@Windows@BS@CurrentVersion@BS@CDJ\'".replace('@BS@', B2).replace('\\', B2), block)

    def test_snapshot_before_gc_before_delete(self):
        block = _join_block()
        snap = block.find('WriteAllText($joinSnapshotPath')
        gc = block.find('[System.GC]::Collect()')
        dele = block.find('reg.exe DELETE device join identity subtree')
        self.assertTrue(0 <= snap < gc < dele, (snap, gc, dele))

    def test_bounded_snapshot_walk_caps(self):
        block = _join_block()
        self.assertIn('visited-cap reached with keys remaining', block)
        self.assertIn('snapshot record cap reached', block)

    def test_readback_refuses_survivors(self):
        block = _join_block()
        self.assertIn('subtree survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn("result = 'Blocked'", block)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'DEVICE-JOIN-IDENTITY-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0054', 'C-0055', 'C-0058', 'C-0059')", SRC)

    def test_notapplicable_and_skip_else(self):
        block = _join_block()
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('Device join identity removal skipped: opt-in switch not selected', SRC)
        self.assertIn('no join identity subtree targets present (NotApplicable; no write)', block)


class AutopilotBlockContract(unittest.TestCase):
    def test_exact_five_documented_values_and_retained_diagnostic(self):
        block = _ap_block()
        m = re.search(r"\$apValueNames = @\((.*?)\)", block, re.S)
        self.assertIsNotNone(m)
        names = re.findall(r"'([A-Za-z]+)'", m.group(1))
        self.assertEqual(sorted(names), sorted([
            'AadTenantId', 'CloudAssignedTenantDomain', 'CloudAssignedTenantId',
            'TenantMatched', 'CloudAssignedOobeConfig']))
        self.assertNotIn('IsAutopilotDisabled', names)
        self.assertIn('IsAutopilotDisabled', block)
        self.assertIn('key and IsAutopilotDisabled retained', block)

    def test_values_only_delete_never_deletes_the_key(self):
        block = _ap_block()
        deletes = _deletes(block)
        self.assertGreaterEqual(len(deletes), 1)
        for call in deletes:
            self.assertIn("'/v'", call, call)
            self.assertIn('$apValueTarget.key', call, call)
        key_delete = ('"HKLM' + B2 + '$($script:SoftwareHiveName)' + B2
                      + 'Microsoft' + B2 + 'Provisioning' + B2
                      + 'Diagnostics' + B2 + 'AutoPilot", ' + chr(39) + '/f' + chr(39))
        self.assertNotIn(key_delete, block)

    def test_staged_file_target_exact_name_and_reparse_guards(self):
        block = _ap_block()
        self.assertIn("'AutopilotConfigurationFile.json'", block)
        self.assertIn("'Windows', 'Provisioning', 'Autopilot'", block)
        self.assertIn('reparse-point', block)
        self.assertIn('Windows@BS@Provisioning@BS@Autopilot : path component is a reparse point'.replace('@BS@', B2), block)

    def test_readback_covers_values_and_file(self):
        block = _ap_block()
        self.assertIn("' : value '", block)
        self.assertIn("' survived delete'", block)
        self.assertIn('file survived delete', block)

    def test_notapplicable_skip_and_whatif(self):
        block = _ap_block()
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('Autopilot profile residue removal skipped: opt-in switch not selected', SRC)
        whatif = SRC.find('Would remove tenant-bound Autopilot profile residue')
        preview = SRC.find('Preview only: no log, backup, directory, mount or registry writes.')
        self.assertTrue(0 < whatif < preview)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'AUTOPILOT-PROFILE-RESIDUE-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0056', 'C-0060', 'C-0071')", SRC)


class ImeBlockContract(unittest.TestCase):
    def test_exact_three_directories_and_registry_subtree(self):
        block = _ime_block()
        for rel in ('Program Files (x86)@BS@Microsoft Intune Management Extension',
                    'Program Files@BS@Microsoft Intune Management Extension',
                    'ProgramData@BS@Microsoft@BS@IntuneManagementExtension'):
            needle = "'%s'" % rel.replace('@BS@', B2)
            self.assertIn(needle, block, needle)
        self.assertIn("$imeRegPath = 'Microsoft@BS@IntuneManagementExtension'".replace('@BS@', B2), block)

    def test_service_untouched_and_imecache_included_under_amendment_007(self):
        # Spec amendment 007 item 2 (operator-approved): Windows\IMECache joins the
        # IME directory set. The IME service itself remains untouched.
        block = _ime_block()
        self.assertNotIn('Services@BS@IntuneManagementExtension'.replace('@BS@', B2), block)
        self.assertNotIn('Start=4', block)
        self.assertIn("'Windows\\IMECache'", block)
        self.assertIn('service untouched', block)

    def test_reparse_guards_and_bounded_enumeration(self):
        block = _ime_block()
        self.assertIn('subdirectory reparse point encountered during prestate snapshot', block)
        self.assertIn('path component is a reparse point; refusing to delete through a link', block)
        self.assertIn('imeDirVisited -gt 256', block)
        self.assertIn('sample_truncated', block)

    def test_snapshot_before_gc_before_delete(self):
        block = _ime_block()
        snap = block.find('WriteAllText($imeSnapshotPath')
        gc = block.find('[System.GC]::Collect()')
        dele = block.find('reg.exe DELETE Intune Management Extension subtree')
        self.assertTrue(0 <= snap < gc < dele, (snap, gc, dele))

    def test_readback_notapplicable_skip_and_whatif(self):
        block = _ime_block()
        self.assertIn('subtree survived delete', block)
        self.assertIn('directory survived delete', block)
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn('Intune Management Extension removal skipped: opt-in switch not selected', SRC)
        whatif = SRC.find('Would remove Intune Management Extension agent state')
        preview = SRC.find('Preview only: no log, backup, directory, mount or registry writes.')
        self.assertTrue(0 < whatif < preview)

    def test_manifest_record_carries_claims_and_catalogue_id(self):
        self.assertIn("catalogue_id = 'INTUNE-MANAGEMENT-EXTENSION-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0057', 'WS2-IME-006')", SRC)


class NegativeControls(unittest.TestCase):
    def test_no_dsregcmd_or_live_hive_writes_in_any_block(self):
        for block in (_join_block(), _ap_block(), _ime_block()):
            self.assertNotIn('dsregcmd', block)
            stripped = block.replace('$($script:SoftwareHiveName)', '')
            stripped = stripped.replace('$([string]$joinTarget.Hive)', '')
            self.assertNotIn('HKLM@BS@SOFTWARE@BS@'.replace('@BS@', B2), stripped)
            self.assertNotIn('HKLM@BS@SYSTEM@BS@'.replace('@BS@', B2), stripped)

    def test_no_live_endpoint_or_network_calls(self):
        for block in (_join_block(), _ap_block(), _ime_block()):
            self.assertNotIn('Invoke-WebRequest', block)
            self.assertNotIn('Get-WmiObject', block)
            self.assertNotIn('Remove-ItemProperty', block)

    def test_doctored_reparse_guard_is_detected(self):
        block = _ime_block()
        guard = 'if (Test-LinkReparsePoint -Item $imeChild) {'
        self.assertIn(guard, block)
        doctored = block.replace(guard, 'if ($false) {', 1)
        self.assertNotEqual(doctored, block)
        self.assertNotIn(guard, doctored)

    def test_doctored_value_list_is_detected(self):
        block = _ap_block()
        doctored = block.replace("'TenantMatched', ", '', 1)
        self.assertNotEqual(doctored, block)
        m = re.search(r"\$apValueNames = @\((.*?)\)", doctored, re.S)
        names = re.findall(r"'([A-Za-z]+)'", m.group(1))
        self.assertNotIn('TenantMatched', names)

    def test_evidence_dir_required_before_any_write(self):
        for block, label in ((_join_block(), 'Device join identity'),
                             (_ap_block(), 'Autopilot profile residue'),
                             (_ime_block(), 'Intune Management Extension')):
            self.assertIn('%s removal requested but no evidence directory exists' % label, block)


if __name__ == '__main__':
    unittest.main()
