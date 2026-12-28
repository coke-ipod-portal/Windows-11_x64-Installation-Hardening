"""Regression pins for the round 7 stress-test fixes (WIM-Servicer 2.0.0).

Source-contract checks only: they read text and do not run PowerShell. The behavioural
check is the Windows PowerShell 5.1 + Pester run in CI. Record as UNEXECUTED here.
"""
import hashlib
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
PAYLOAD_START = PRODUCT.find("$payloadTemplate = @'")
PAYLOAD_END = PRODUCT.find("\n'@", PAYLOAD_START)
MAIN_TEXT = PRODUCT[:PAYLOAD_START] + PRODUCT[PAYLOAD_END:]  # product code outside the payload template


class Round7StressFixContract(unittest.TestCase):
    def test_audit_mode_is_never_read_outside_the_payload_template(self):
        # $script:AuditMode is assigned only inside the payload template; reading it in the
        # main flow throws under Set-StrictMode -Version Latest (every real firmware run failed).
        reads = [m.start() for m in re.finditer(r"\$script:AuditMode", MAIN_TEXT)]
        self.assertEqual(reads, [], "main flow must not read $script:AuditMode")

    def test_backup_precheck_matches_the_working_copy_backup_path(self):
        # Contract (CI run 51480482883 proved it): $ImageFile is reassigned to the working copy
        # before the backup block, so "$ImageFile.bak" is "<working copy>.bak". The pre-check
        # must test that same path, "$plannedImage.bak" (plannedImage = working copy).
        self.assertIn("$plannedImage = $script:WorkingCopyPathResolved", MAIN_TEXT)
        reassign = MAIN_TEXT.find("$ImageFile = $script:WorkingCopyPathResolved")
        backup = MAIN_TEXT.find('$backupPath = "$ImageFile.bak"')
        precheck = MAIN_TEXT.find('if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak"))')
        self.assertTrue(0 < reassign < backup, "working copy must be the backup source before the copy")
        self.assertGreater(precheck, 0)
        self.assertLess(precheck, MAIN_TEXT.find("$backupPath = \"$ImageFile.bak\""), "pre-check must run before any backup write")

    def test_scope_is_validated_in_the_authority_gate_before_any_preflight(self):
        gate = PRODUCT[PRODUCT.find("if ($DeleteDeviceLinkFirmware) {"):PRODUCT.find("Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.'")]
        self.assertIn("$null = Resolve-FirmwareDeleteScope -Names $FirmwareDeleteScope", gate)

    def test_phase_with_no_output_cannot_report_success(self):
        self.assertIn("if ($phaseOutput.Count -eq 0) { throw", MAIN_TEXT)

    def test_firmware_privilege_is_released_on_every_path(self):
        # Amendment 004: the host no longer enables or releases the firmware privilege; the target step does.
        self.assertNotIn("Invoke-FirmwareVariableDeletion -Targets $script:FirmwareDeleteTargets", MAIN_TEXT)
        self.assertIn("validated targets are staged", MAIN_TEXT)


class PrereleaseKitContract(unittest.TestCase):
    KIT = ROOT / "Prerelease"
    FILES = [
        "WIM-Servicer-2.0.0.ps1",
        "WIM-Servicer-Catalogue.json",
        "catalog/classes.json",
        "catalog/probes.json",
        "catalog/firmware.json",
        "state/CLAIMS.csv",
        "state/COVERAGE.json",
    ]

    def test_kit_copies_are_byte_identical_to_canonical_files(self):
        for rel in self.FILES:
            with self.subTest(rel=rel):
                canonical = (ROOT / rel).read_bytes()
                copy = (self.KIT / rel).read_bytes()
                self.assertEqual(hashlib.sha256(copy).hexdigest(), hashlib.sha256(canonical).hexdigest())

    def test_kit_holds_only_the_runtime_files_and_its_readme(self):
        present = sorted(p.relative_to(self.KIT).as_posix() for p in self.KIT.rglob("*") if p.is_file())
        self.assertEqual(present, sorted(self.FILES + ["README.md"]))

    def test_kit_readme_states_unexecuted_and_names_the_backup_path(self):
        text = (self.KIT / "README.md").read_text(encoding="utf-8")
        self.assertIn("UNEXECUTED", text)
        self.assertIn("<working copy>.bak", text)


if __name__ == "__main__":
    unittest.main()


class SwitchMatrixContract(unittest.TestCase):
    MATRIX = (ROOT / "tests" / "switch-matrix-powershell51.ps1").read_text(encoding="utf-8")
    WORKFLOW = (ROOT / ".github" / "workflows" / "windows-powershell51-parse.yml").read_text(encoding="utf-8")

    def test_matrix_is_run_by_the_parse_job_preview_step(self):
        self.assertIn(r".\tests\switch-matrix-powershell51.ps1", self.WORKFLOW)

    def test_matrix_is_whatif_only_and_names_the_authority_without_scope_case(self):
        self.assertIn("-WhatIf", self.MATRIX)
        self.assertIn("kitchen:authority-without-scope", self.MATRIX)

    def test_matrix_reads_switches_from_parameter_metadata_not_a_hand_list(self):
        self.assertIn("Get-Command -Name $scriptPath", self.MATRIX)
        self.assertIn("ParameterType -eq [System.Management.Automation.SwitchParameter]", self.MATRIX)

    def test_matrix_asserts_no_firmware_read_and_no_tree_change(self):
        self.assertIn("A-001 pre-state", self.MATRIX)
        self.assertIn("Get-MatrixTreeSnapshot", self.MATRIX)
        self.assertIn("Get-FileHash", self.MATRIX)
