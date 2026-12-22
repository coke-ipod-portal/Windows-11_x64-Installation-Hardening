"""W3 first-logon window contract tests (opt-in, UNVERIFIED registration).

The governing prompt makes W3 a first-logon *opt-in*: -StageFirstLogonTask stages
a plain scheduled-task XML file into Windows\\System32\\Tasks plus a standalone
marker script under ProgramData\\WimServicer. The code never calls
Register-ScheduledTask (offline file placement only), records the
OFFLINE-TASK-REGISTRATION-UNVERIFIED label everywhere it claims staging, and the
default (opt-out) state writes nothing. Marker content carries no identifiers.
"""

import pathlib
import re
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ws2_source_contract as ws2_contract

ROOT = pathlib.Path(__file__).resolve().parent.parent
PRODUCT = ROOT / 'WIM-Servicer-2.0.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


class TestW3FirstLogonOptIn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.main_at = cls.src.find('# Main\n')
        cls.fn_start = cls.src.find('function New-WimServicerFirstBootPayload {')
        # The emission function runs up to the '# Main' dispatch (same extraction
        # as test_first_boot_payload: the payload here-string contains its own
        # 'function ' lines, so a plain next-function probe would truncate).
        cls.fn_end = cls.src.find('\n# Main\n', cls.fn_start)
        cls.fn_text = cls.src[cls.fn_start:cls.fn_end]

    def test_emission_exposes_the_w3_opt_in_switch(self):
        self.assertIn('[switch] $StageFirstLogonTask,', self.fn_text)

    def test_ws1_exposes_and_guard_the_w3_opt_in(self):
        param_at = self.src.find('# W3 opt-in: also stage the first-logon task XML')
        self.assertGreater(param_at, 0)
        self.assertIn('[switch] $StageFirstLogonTask,', self.src[param_at:param_at + 400])
        guard = self.src[self.src.find('function Assert-NotWs1Parameters'):
                         self.src.find('function Assert-NotWs1Parameters') + 2500]
        self.assertIn("'StageFirstLogonTask'", guard)

    def test_config_records_opt_in_state_and_unverified_label(self):
        self.assertIn('first_logon_task_enabled  = [bool]$StageFirstLogonTask', self.fn_text)
        self.assertIn('first_logon_task_unverified', self.fn_text)
        self.assertIn('OFFLINE-TASK-REGISTRATION-UNVERIFIED', self.fn_text)

    def test_task_xml_is_well_formed_and_runs_the_marker_script(self):
        match = re.search(r'\$w3TaskLines = @\((.*?)\n\s*\)', self.fn_text, re.S)
        self.assertIsNotNone(match, 'w3TaskLines block missing')
        lines = re.findall(r"'([^']*)'", match.group(1))
        self.assertGreater(len(lines), 30)
        xml_text = '\n'.join(lines)
        root = ET.fromstring(xml_text)  # raises if not well-formed
        self.assertTrue(root.tag.endswith('Task'))
        flat = xml_text
        self.assertIn('<LogonTrigger>', flat)
        self.assertIn('powershell.exe', flat)
        self.assertIn('FirstLogon-Marker.ps1', flat)
        self.assertIn('C:\\ProgramData\\WimServicer', flat)
        self.assertIn('<RunLevel>LeastPrivilege</RunLevel>', flat)

    def test_marker_script_carries_no_identifiers(self):
        match = re.search(r'\$w3MarkerText = "([^"]+)"', self.fn_text)
        self.assertIsNotNone(match, 'marker script text missing')
        marker = match.group(1)
        self.assertIn('wimservicer-firstlogon-marker/1', marker)
        self.assertIn('first_logon_utc', marker)
        # No username, SID, device or tenant identifier is recorded.
        for token in ('GetCurrent().Name', 'SID', 'UPN', 'DeviceId', 'MachineGuid',
                      'Tenant', '$env:USERNAME', 'whoami'):
            with self.subTest(token=token):
                self.assertNotIn(token, marker)

    def test_w3_actions_are_truthful_for_every_path(self):
        for action in ("$actions += 'w3-staged'", "$actions += 'w3-not-requested'",
                       "$actions += 'w3-blocked'"):
            with self.subTest(action=action):
                self.assertIn(action, self.fn_text)
        self.assertIn("$w3Result = 'NotApplicable'", self.fn_text)
        self.assertIn("$w3Result = 'StagedFirstBoot'", self.fn_text)
        self.assertIn("$w3Result = 'Blocked'", self.fn_text)

    def test_offline_registration_is_file_placement_only(self):
        # Never the live cmdlet: registration/execution stay UNVERIFIED.
        self.assertNotIn('Register-ScheduledTask', self.fn_text)
        self.assertNotIn('schtasks', self.fn_text.lower())

    def test_config_text_is_built_after_w3_staging(self):
        # The config must record the actual W3 outcome, not the intent, and every
        # read/hash/action comparison of $configText must follow its assignment.
        w3_assign = self.fn_text.find("$configObject['windows']['w3_first_logon'] = $w3Result")
        config_text = self.fn_text.find('$configText = ($configObject | ConvertTo-Json -Depth 8)')
        early_config_text = self.fn_text.find('$configText = ($configObject | ConvertTo-Json -Depth 8)',
                                              0, w3_assign)
        self.assertGreater(w3_assign, 0)
        self.assertGreater(config_text, w3_assign)
        self.assertEqual(-1, early_config_text, 'config text built before W3 outcome is known')
        for usage in (
            'GetBytes($configText)',
            'Get-Sha256StringHex -Text $configText',
            "$configAction = 'Create'",
        ):
            pos = self.fn_text.find(usage)
            if pos >= 0:
                self.assertGreater(
                    pos, config_text,
                    f'{usage} appears before $configText assignment (StrictMode crash)',
                )

    def test_orchestrator_passes_the_opt_in_to_emission(self):
        self.assertIn('StageFirstLogonTask = [bool]$Context.StageFirstLogonTask', self.src)

    def test_material_actions_excludes_non_mutating_markers(self):
        # Otherwise a second identical emission reports 'Staged' instead of
        # 'AlreadyStaged' (caught by Windows CI run 49657165274).
        match = re.search(r'\$materialActions\s*=\s*@\(\$actions\s*\|\s*Where-Object\s*\{([^}]+)\}\)', self.fn_text)
        self.assertIsNotNone(match, '$materialActions filter missing')
        expr = match.group(1)
        for non_mutating in ('setup-already-staged', 'w3-not-requested', 'w3-already-staged'):
            with self.subTest(marker=non_mutating):
                self.assertIn(f"'{non_mutating}'", expr)
        self.assertIn('StageFirstLogonTask         = [bool]$StageFirstLogonTask', self.src)
        # The stale risk-gate param must not be splatted into the emission call.
        emit = self.src[self.src.find('$emitParams = @{'):self.src.find('$emitParams = @{') + 500]
        self.assertNotIn('OfflineRecoverySourceAvailable', emit)

    def test_w3_block_has_no_powershell7_only_constructs(self):
        start = self.fn_text.find('if ($StageFirstLogonTask) {')
        end = self.fn_text.find("$configObject['windows']['w3_first_logon']")
        self.assertGreater(end, start)
        self.assertEqual([], ws2_contract.find_banned(self.fn_text[start:end]))


if __name__ == '__main__':
    unittest.main()
