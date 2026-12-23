"""WS1-as-outer-stream contract tests (governing prompt 4):

WS1 must invoke the applicable WS2 adapter for each phase while its mount is
live, each returning a truthful result (AppliedOffline, StagedFirstBoot,
Inventoried, Planned, NotApplicable, DeferredBlocked, Blocked) with a reason
and evidence - never silently skipped - and record the outcome in the evidence
manifest. Tier B staging runs from WS1 via -StageFirstBootPayload.

These tests only assert on the source structure (portable); runtime behavior is
the Windows Pester gate (CI) plus the human first-boot checklist.
"""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ws2_source_contract as ws2_contract

ROOT = pathlib.Path(__file__).resolve().parent.parent
PRODUCT = ROOT / 'WIM-Servicer-2.0.0.ps1'

PROMPT_RESULTS = ['AppliedOffline', 'StagedFirstBoot', 'Inventoried', 'Planned',
                  'Eligible', 'NotApplicable', 'DeferredBlocked', 'Blocked']


def read(path):
    return path.read_text(encoding='utf-8-sig')


class TestWs1NestedPhases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.main_at = cls.src.find('# Main\n')
        assert cls.main_at > 0

    def test_readme_tiered_mapping_documents_every_phase(self):
        """Spec section 15: README must document the nested tiered mapping -
        one row per WS2 phase with tier/mechanism/window/result code, all 8
        result codes, and windows W1-W3 (promoted from the optimizer's
        held-out docs task into the core suite, CI on every push)."""
        readme = read(ROOT / "README.md")
        start = readme.find("## Nested tiered mapping") if False else readme.find("## Nested tiered phase mapping")
        self.assertGreater(start, 0, "README tiered-mapping section missing")
        end = readme.find("\n## ", start + 1)
        section = readme[start:end if end > 0 else len(readme)]
        self.assertIn(
            "| WS2 phase | Tier | Offline mechanism | Window | Result code | What remains impossible |",
            section,
        )
        phases = ("Inventory", "Plan", "Risk gate", "Apply: policy/files",
                  "Apply: NVRAM/live APIs", "Re-enrollment reduction", "Verify", "Rollback")

        def missing_rows(text):
            return [p for p in phases
                    if not re.search(r"(?m)^\| " + re.escape(p) + r" \|", text)]

        self.assertEqual(missing_rows(section), [], "phase rows missing from README table")
        for code in PROMPT_RESULTS:
            self.assertIn("`" + code + "`", section, "result code undocumented: " + code)
        for window in ("W1", "W2", "W3"):
            self.assertIn(window, section, "first-boot window undocumented: " + window)
        # Negative control: an altered phase label must be flagged.
        mutated = section.replace("| Rollback |", "| Rewind |", 1)
        self.assertIn("Rollback", missing_rows(mutated))

    def test_ws1_staging_parameters_exist(self):
        self.assertIn('[switch] $StageFirstBootPayload,', self.src)
        self.assertIn("[ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]", self.src)
        self.assertIn("[string] $NvramMode = 'Off',", self.src)

    def test_ws2_refuses_the_new_ws1_only_parameters(self):
        start = self.src.find('function Assert-NotWs1Parameters')
        self.assertGreater(start, 0)
        seg = self.src[start:start + 2500]
        self.assertIn("'StageFirstBootPayload'", seg)
        self.assertIn("'NvramMode'", seg)

    def test_nested_function_defined_before_main_and_invoked_after(self):
        def_at = self.src.find('function Invoke-Ws1NestedWs2Phases {')
        call_at = self.src.find('Invoke-Ws1NestedWs2Phases -Context', self.main_at)
        self.assertGreater(def_at, 0, 'nested orchestrator missing')
        self.assertLess(def_at, self.main_at, 'orchestrator must be defined before dispatch')
        self.assertGreater(call_at, self.main_at, 'orchestrator never invoked from WS1')

    def test_every_phase_is_recorded_with_a_truthful_result(self):
        for phase in ('Inventory', 'Plan', 'RiskGate', 'Apply',
                      'Re-enrollment reduction', 'Verify', 'First-boot staging', 'Rollback'):
            with self.subTest(phase=phase):
                self.assertIn("-Phase '%s'" % phase, self.src,
                              'phase %s never recorded' % phase)

    def test_result_vocabulary_matches_the_prompt_contract(self):
        start = self.src.find('function Add-Ws1NestedPhaseRecord')
        self.assertGreater(start, 0)
        seg = self.src[start:start + 1200]
        match = re.search(r"ValidateSet\(([^)]*)\)\]\[string\] \$Result", seg)
        self.assertIsNotNone(match, 'Result ValidateSet missing')
        codes = re.findall(r"'([A-Za-z-]+)'", match.group(1))
        self.assertEqual(PROMPT_RESULTS, codes)

    def test_phase_records_carry_reason_and_evidence(self):
        start = self.src.find('function Add-Ws1NestedPhaseRecord')
        seg = self.src[start:start + 1200]
        for token in ('phase', 'result', 'reason', 'evidence'):
            self.assertIn(token, seg)

    def test_manifest_records_nested_phases(self):
        self.assertIn('nested_ws2_phases               = @($script:NestedWs2Phases)', self.src)
        self.assertIn('$script:NestedWs2Phases = New-Object System.Collections.ArrayList', self.src)

    def test_call_site_precedes_the_software_hive_dismount(self):
        call_at = self.src.find('Invoke-Ws1NestedWs2Phases -Context', self.main_at)
        dismount_at = self.src.find(
            'Dismount-OfflineHive -HiveName $script:SoftwareHiveName -Confirm:$false',
            self.main_at)
        self.assertGreater(call_at, 0)
        self.assertGreater(dismount_at, call_at,
                           'nested phases must run while the SOFTWARE hive/mount is live')

    def test_rollback_recorded_after_commit_and_discard_outcomes(self):
        rollback_at = self.src.find("-Phase 'Rollback'", self.main_at)
        commit_at = self.src.find("'/Commit', '/CheckIntegrity'", self.main_at)
        discard_at = self.src.find("'/Discard')", self.main_at)
        self.assertGreater(rollback_at, 0)
        self.assertGreater(commit_at, 0)
        self.assertGreater(discard_at, 0)
        self.assertGreater(rollback_at, commit_at, 'Rollback must follow the commit branch')
        self.assertGreater(rollback_at, discard_at, 'Rollback must follow the discard branch')

    def test_staging_refusals_are_truthful_not_silent(self):
        self.assertIn('operator did not request first-boot staging', self.src)
        self.assertIn('run discards image changes', self.src)
        self.assertIn('New-WimServicerFirstBootPayload @emitParams', self.src,
                      'Tier B staging must be invoked from the nested orchestrator')

    def test_nested_orchestrator_has_no_powershell7_only_constructs(self):
        start = self.src.find('function Add-Ws1NestedPhaseRecord')
        end = self.src.find('function Invoke-WS2OfflineRemediation {')
        self.assertGreater(end, start)
        segment = self.src[start:end]
        self.assertEqual([], ws2_contract.find_banned(segment))


if __name__ == '__main__':
    unittest.main()
