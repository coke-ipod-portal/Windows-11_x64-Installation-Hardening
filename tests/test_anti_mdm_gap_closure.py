#!/usr/bin/env python3
"""21st increment: anti-MDM gap closure contracts.

Covers the opt-in OOBE unattend-answer writer (claim C-0028), the opt-in
EnterpriseMgmt enrollment-task disable (claim C-0030), the read-only DISM
provisioned-Appx/capability inventories (claim C-0031), the inbox-app-removal
policy disposition (claim C-0029, dossier-only), and the supporting parameter,
KitchenSink, WhatIf-disclosure and manifest-record contracts.
"""
import csv
import re
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
SRC = SCRIPT.read_text(encoding="utf-8-sig")
CLAIMS = ROOT / "state" / "CLAIMS.csv"
PREVIEW = ROOT / "tests" / "preview-powershell51.ps1"

OOBE_FN = "function Add-OfflineOobeUnattendAnswers {"
ENROLL_FN = "function Disable-OfflineEnrollmentTask {"
PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."


def _slice(start_marker, end_marker):
    start = SRC.index(start_marker)
    end = SRC.index(end_marker, start + len(start_marker))
    return SRC[start:end]


class OobeUnattendParamContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        decls = re.findall(r"\[switch\] \$SetOobeUnattendAnswers,?", SRC)
        self.assertEqual(len(decls), 1, decls)
        self.assertNotRegex(
            SRC, r"\[switch\] \$SetOobeUnattendAnswers\s*=\s*\$true")
        # WS2 refusal list carries both new switches.
        self.assertIn(
            "'DisableRemoteManagementServices', 'SetOobeUnattendAnswers',"
            " 'DisableEnrollmentTasks', 'ExportCompressedCopy',"
            " 'EnableNoAutoReboot'", SRC)

    def test_kitchen_sink_expansion_and_opt_out_help(self):
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('SetOobeUnattendAnswers'))"
            " { $SetOobeUnattendAnswers = $true }", SRC)
        self.assertIn("an explicit -SetOobeUnattendAnswers:$false"
                      " alongside -KitchenSink opts that one out", SRC)

    def test_whatif_disclosure_before_preview_return(self):
        token = "Would write OOBE unattend answers"
        self.assertIn(token, SRC)
        self.assertLess(SRC.find(token), SRC.find(PREVIEW_TERMINAL),
                        "OOBE plan disclosure must be preview-reachable")
        self.assertGreater(SRC.find(token), SRC.find("if ($KitchenSink) {"))


class OobeUnattendAnswerSetContract(unittest.TestCase):
    def _function(self):
        return _slice(OOBE_FN, ENROLL_FN)

    def test_documented_answer_set_and_server_exclusion(self):
        body = self._function()
        for key in ("HideEULAPage", "HideOEMRegistrationScreen",
                    "HideOnlineAccountScreens", "HideWirelessSetupInOOBE"):
            self.assertIn(f"<{key}>true</{key}>", body)
            self.assertIn(f"{key} = 'true'", body)
        self.assertIn("<ProtectYourPC>3</ProtectYourPC>", body)
        self.assertIn("ProtectYourPC = '3'", body)
        # HideLocalAccountScreen is Server-only in the Microsoft docs; the
        # function must never write it (the comment above the function may
        # mention it, so scope the negative control to the function body).
        self.assertNotIn("HideLocalAccountScreen", body)

    def test_create_or_merge_safety_gates(self):
        body = self._function()
        # Existing values are never overwritten: only missing children are added.
        self.assertIn("existing values are never overwritten", body)
        self.assertIn("if ($added.Count -eq 0)", body)
        # Parse/root validation refusals before any write.
        self.assertIn("merge refused", body)
        self.assertIn("urn:schemas-microsoft-com:unattend", body)
        # Backup + hash readback.
        self.assertIn("unattend.xml.bak-", body)
        self.assertIn("readback hash-verified", body)


class EnrollmentTaskParamContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        decls = re.findall(r"\[switch\] \$DisableEnrollmentTasks,?", SRC)
        self.assertEqual(len(decls), 1, decls)
        self.assertNotRegex(
            SRC, r"\[switch\] \$DisableEnrollmentTasks\s*=\s*\$true")

    def test_kitchen_sink_expansion_and_opt_out_help(self):
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('DisableEnrollmentTasks'))"
            " { $DisableEnrollmentTasks = $true }", SRC)
        self.assertIn("an explicit -DisableEnrollmentTasks:$false"
                      " alongside -KitchenSink opts that one out", SRC)

    def test_whatif_disclosure_before_preview_return(self):
        token = "Would disable EnterpriseMgmt enrollment task XML files"
        self.assertIn(token, SRC)
        self.assertLess(SRC.find(token), SRC.find(PREVIEW_TERMINAL),
                        "enrollment-task plan disclosure must be preview-reachable")
        self.assertGreater(SRC.find(token), SRC.find("if ($KitchenSink) {"))


class EnrollmentTaskMechanicsContract(unittest.TestCase):
    def _function(self):
        return _slice(ENROLL_FN, "function ConvertTo-VerificationRows {")

    def test_single_enabled_flip_with_readback(self):
        body = self._function()
        self.assertIn("(?s)(<Settings>[\\s\\S]*?<Enabled>)(true|false)(</Enabled>)",
                      body)
        self.assertIn("expected exactly one", body)
        self.assertIn("$1false$3", body)
        self.assertIn("Task XML readback does not show Settings/Enabled=false",
                      body)
        self.assertIn("EnrollmentTask-", body)
        # Presence guard inside the function.
        self.assertIn("Enrollment task file is not present in this image.", body)

    def test_main_block_presence_guard_and_aggregate_gate(self):
        block = _slice("# --- Anti-MDM: EnterpriseMgmt enrollment-task disable",
                       "# --- Anti-MDM: disable remote-management services")
        self.assertIn("Windows\\System32\\Tasks\\Microsoft\\Windows\\EnterpriseMgmt",
                      block)
        self.assertIn("Get-ChildItem -LiteralPath $enrollTaskRoot -Recurse -File",
                      block)
        # 24th increment: the block loops both enrollment task roots with a
        # per-root dynamic reason string (EnterpriseMgmt + the Config Refresh
        # root EnterpriseMgmtNonCritical, claim C-0045). The old single-root
        # literal reason is replaced by label interpolation; assert the
        # construction tokens plus both roots explicitly.
        self.assertIn("$enrollTaskRoots", block)
        self.assertIn("EnterpriseMgmtNonCritical", block)
        self.assertIn("' task directory in this image (no enrollment tasks present).'",
                      block)
        self.assertIn("$enrollTaskRootLabel", block)
        self.assertIn("refusing to commit on an unverified task state", block)
        self.assertIn("$script:EnrollmentTaskResults", block)


class ReadOnlyInventoryContract(unittest.TestCase):
    def test_appx_and_capability_inventories_present(self):
        self.assertIn("/Get-ProvisionedAppxPackages", SRC)
        self.assertIn("/Get-Capabilities", SRC)
        self.assertIn("ProvisionedAppx record:", SRC)
        self.assertIn("Capability record:", SRC)

    def test_no_removal_commands_anywhere(self):
        # 23rd-increment operator directive (2026-12-17): Company Portal
        # provisioned-package removal is now implemented in-script, but only
        # inside the explicit -RemoveCompanyPortalAppx opt-in block. The
        # contract that survives: default runs stay inventory-only (the
        # removal call site exists exactly once and only after the opt-in
        # gate), and Appx/capability ADD or capability REMOVE never appear
        # at all (those remain dossier-only curated actions).
        gate = SRC.find("if ($RemoveCompanyPortalAppx) {")
        self.assertNotEqual(gate, -1, "opt-in gate block missing")
        # The only executable form is the quoted ArgumentList element passed to
        # Invoke-NativeCommand; help/WhatIf/status prose mentions stay allowed.
        quoted = "'/Remove-ProvisionedAppxPackage'"
        self.assertEqual(SRC.count(quoted), 1,
                         "exactly one quoted removal argument in the whole script")
        self.assertGreater(SRC.find(quoted), gate,
                           "removal invocation must sit inside the opt-in gate block")
        self.assertNotIn("/Remove-Capability", SRC)
        self.assertNotIn("/Add-ProvisionedAppxPackage", SRC)
        self.assertNotIn("/Add-Capability", SRC)


class ManifestRecordContract(unittest.TestCase):
    def test_oobe_and_enrollment_records_emitted(self):
        self.assertIn("catalogue_id = 'UNATTEND-OOBE-ANSWERS'", SRC)
        self.assertIn("catalogue_id = 'ENTERPRISEMGMT-TASK-DISABLE'", SRC)
        self.assertIn("claims      = @('C-0028')", SRC)
        self.assertIn("claims      = @('C-0030')", SRC)
        self.assertIn("$script:OobeAnswersResult", SRC)
        self.assertIn("$script:EnrollmentTaskResults", SRC)


class ClaimsSourcedContract(unittest.TestCase):
    EXPECTED = ("C-0028", "C-0029", "C-0030", "C-0031")

    def _rows(self):
        with CLAIMS.open(encoding="utf-8", newline="") as stream:
            rows = {r["id"]: r for r in csv.DictReader(stream)}
        return rows

    def test_gap_closure_claims_are_sourced_with_learn_urls(self):
        rows = self._rows()
        for cid in self.EXPECTED:
            self.assertIn(cid, rows, f"missing claim {cid}")
            row = rows[cid]
            self.assertEqual(row["label"], "SOURCED", cid)
            self.assertTrue(row["source_url"].startswith(
                "https://learn.microsoft.com/"), (cid, row["source_url"]))
            self.assertTrue(row["supporting_excerpt"].strip(), cid)
            # Freshness: recheck_by must be a valid ISO date in the future.
            recheck = date.fromisoformat(row["recheck_by"].strip())
            self.assertGreater(recheck, date(2026, 12, 15), cid)


class PreviewDisclosureContract(unittest.TestCase):
    def test_preview_harness_asserts_both_new_tokens(self):
        text = PREVIEW.read_text(encoding="utf-8")
        self.assertIn("'Would write OOBE unattend answers'", text)
        self.assertIn("'Would disable EnterpriseMgmt enrollment task XML files'",
                      text)


if __name__ == "__main__":
    unittest.main()


class ExportCompressedCopyContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        decls = re.findall(r"\[switch\] \$ExportCompressedCopy,?", SRC)
        self.assertEqual(len(decls), 1, decls)
        self.assertNotRegex(
            SRC, r"\[switch\] \$ExportCompressedCopy\s*=\s*\$true")

    def test_kitchen_sink_expansion_and_disclosure(self):
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('ExportCompressedCopy'))"
            " { $ExportCompressedCopy = $true }", SRC)
        self.assertIn("an explicit -ExportCompressedCopy:$false"
                      " alongside -KitchenSink opts that one out", SRC)
        token = "Would export the committed servicing result"
        self.assertIn(token, SRC)
        self.assertLess(SRC.find(token), SRC.find(PREVIEW_TERMINAL),
                        "export plan disclosure must be preview-reachable")
        self.assertGreater(SRC.find(token), SRC.find("if ($KitchenSink) {"))

    def test_write_site_is_additive_and_never_overwrites(self):
        block = _slice("# --- Opt-in compressed export",
                       "$elapsed = (Get-Date) - $script:StartTime")
        self.assertIn("/Compress:Max", block)
        # DISM /Export-Image takes /SourceImageFile; /ImageFile fails.
        self.assertIn("'/Export-Image', \"/SourceImageFile:", block)
        self.assertIn("/CheckIntegrity", block)
        self.assertIn("never overwriting an existing file", block)
        self.assertIn("the committed image is unaffected", block)
        self.assertIn("if ($ExportCompressedCopy -and -not $WhatIfPreference)",
                      block)
        # Export runs only on the commit path.
        self.assertIn("if (-not $script:Committed)", block)

    def test_preview_harness_asserts_export_token(self):
        text = PREVIEW.read_text(encoding="utf-8")
        self.assertIn("'Would export the committed servicing result'", text)
