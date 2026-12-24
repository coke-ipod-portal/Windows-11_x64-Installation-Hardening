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

    def test_backup_precheck_checks_the_path_the_copy_writes(self):
        # The copy is written to "$ImageFile.bak"; the pre-check must test the same path.
        self.assertIn('Test-Path -LiteralPath "$ImageFile.bak"', MAIN_TEXT)
        self.assertIn('[System.IO.File]::Copy($ImageFile, $backupPath, $false)', MAIN_TEXT)
        self.assertNotIn('Test-Path -LiteralPath "$plannedImage.bak"', MAIN_TEXT)

    def test_phase_with_no_output_cannot_report_success(self):
        self.assertIn("if ($phaseOutput.Count -eq 0) { throw", MAIN_TEXT)

    def test_firmware_privilege_is_released_on_every_path(self):
        self.assertIn("try { $null = Invoke-FirmwareVariableDeletion -Targets $script:FirmwareDeleteTargets }", MAIN_TEXT)
        self.assertIn("finally { Disable-NvramPrivilege }", MAIN_TEXT)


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
        self.assertIn("<source image>.bak", text)


if __name__ == "__main__":
    unittest.main()
