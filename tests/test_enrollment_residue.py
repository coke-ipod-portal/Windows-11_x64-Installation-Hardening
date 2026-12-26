#!/usr/bin/env python3
"""24th increment: enrollment-residue writer + task-root/service extensions (2026-12-17).

The re-sent operator directive required additional cross-validated research
and implementation of every applicable anti-MDM surface not already
addressed. This module pins the 24th-increment contracts:

* -RemoveEnrollmentResidue (new default-off opt-in): canonical
  [8,4,4,4,12] GUID-scoped deletion across eight SOFTWARE-hive roots with
  housekeeping/non-GUID preservation by construction, evidence-directory
  refusal, bounded prestate snapshot, reg.exe DELETE per GUID key, all-roots
  zero-GUID readback that refuses the commit, and the Logger
  CurrentEnrollmentId value removed only on a same-run GUID match
  (claims C-0042 SOURCED, C-0043 SOURCED-THIRD-PARTY).
* -DisableEnrollmentTasks extended to the EnterpriseMgmtNonCritical root
  (Config Refresh refresh task; claim C-0045 SOURCED).
* -DisableMdmPlatformServices fourth target OMADMClient (claim C-0044, pinned
  in tests/test_mdm_platform_surface.py).
* KitchenSink/WhatIf/WS2-refusal/manifest/ws1Keys wiring for the new switch.

Negative controls: the GUID pattern must reject every housekeeping and
non-GUID name; no root-level (whole-key) DELETE call site may exist - every
reg.exe DELETE in the residue block must target either $residueTargetKey or
the explicitly matched /v CurrentEnrollmentId value.
"""
import csv
import re
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'WIM-Servicer-2.0.0.ps1').read_text(encoding='utf-8')
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'
README = ROOT / 'README.md'
PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."

BLOCK_START = "# --- Opt-in MDM enrollment-residue removal"
BLOCK_END = "# --- Opt-in MDM enrollment-certificate removal"


def _slice(start, end):
    i = SRC.find(start)
    assert i != -1, "missing slice start: %s" % start
    j = SRC.find(end, i)
    assert j != -1, "missing slice end after %s" % end
    return SRC[i:j]


class ParamDeclarationContract(unittest.TestCase):
    def test_declared_once_and_offlineimage_only(self):
        self.assertEqual(SRC.count("[switch] $RemoveEnrollmentResidue,"), 1)
        pos = SRC.find("[switch] $RemoveEnrollmentResidue,")
        header = SRC[max(0, pos - 2600):pos]
        self.assertIn("ParameterSetName = 'OfflineImage'", header)
        # Default off: the only `= $true` assignment lives in the KitchenSink
        # expansion (extras detector lives in test_kitchen_sink.py).
        assignments = [m.start() for m in re.finditer(
            r"\$RemoveEnrollmentResidue = \$true", SRC)]
        self.assertEqual(len(assignments), 1)
        kitchen = SRC.find("if ($KitchenSink) {")
        self.assertGreater(assignments[0], kitchen)

    def test_header_help_lists_the_switch(self):
        self.assertIn("-RemoveEnrollmentResidue, -RemoveMdmEnrollmentCertificates,",
                      SRC)
        self.assertIn("-RemoveLegacyMdmResidue, -RemoveDeviceJoinIdentity,",
                      SRC)
        self.assertIn("-RemoveAutopilotProfileResidue, -RemoveIntuneManagementExtension,",
                      SRC)
        self.assertIn("-RemoveEnrollmentTaskCache,\n    -RemoveTokenCache,\n    -ExportCompressedCopy)",
                      SRC)


class HelpContract(unittest.TestCase):
    def test_help_carries_claims_guards_and_opt_out(self):
        pos = SRC.find("[switch] $RemoveEnrollmentResidue,")
        header = SRC[max(0, pos - 3000):pos]
        for token in (
            "C-0042",
            "C-0043",
            "Context/Ownership/Status/ValidNodePaths",
            "[8,4,4,4,12]",
            "ExternallyManaged",
            "CurrentEnrollmentId",
            "Requires -EvidenceManifestPath or -LogPath",
            "an explicit -RemoveEnrollmentResidue:$false alongside "
            "-KitchenSink opts that one out",
            "Microsoft Learn diagnose-enrollment",
        ):
            self.assertIn(token, header, token)


class RootScopeContract(unittest.TestCase):
    ROOTS = [
        r"Microsoft\Enrollments",
        r"Microsoft\Enrollments\Status",
        r"Microsoft\EnterpriseResourceManager\Tracked",
        r"Microsoft\PolicyManager\AdmxInstalled",
        r"Microsoft\PolicyManager\Providers",
        r"Microsoft\Provisioning\OMADM\Accounts",
        r"Microsoft\Provisioning\OMADM\Logger",
        r"Microsoft\Provisioning\OMADM\Sessions",
    ]

    def _block(self):
        return _slice(BLOCK_START, BLOCK_END)

    def test_all_eight_roots_listed(self):
        block = self._block()
        root_array = block[block.find("$residueRoots = @("):
                           block.find(")", block.find("$residueRoots = @("))]
        for root in self.ROOTS:
            self.assertIn("'%s'" % root, root_array, root)
        self.assertEqual(root_array.count("',\n") + 1, 8)

    def test_guid_pattern_positive_and_negative_controls(self):
        block = self._block()
        m = re.search(r"\$residueGuidPattern = '([^']+)'", block)
        self.assertIsNotNone(m, "GUID pattern missing")
        pattern = m.group(1)
        compiled = re.compile(pattern)
        # Positive controls: canonical GUIDs, any case.
        self.assertTrue(compiled.match("163AF3D0-3A0D-4B6E-9E7F-0123456789AB"))
        self.assertTrue(compiled.match("0123abcd-4ef0-1234-5678-9abcdef01234"))
        # Negative controls: housekeeping subkeys, non-GUID residue names,
        # partial GUIDs, GUIDs with wrong segment lengths.
        for name in ("Context", "Ownership", "Status", "ValidNodePaths",
                     "ExternallyManaged", "ConfigRefresh", "CurrentEnrollmentId",
                     "Statuss", "163AF3D0-3A0D-4B6E-9E7F",
                     "163AF3D0-3A0D0-4B6E-9E7F-0123456789AB",
                     "prefix-163AF3D0-3A0D-4B6E-9E7F-0123456789AB"):
            self.assertFalse(compiled.match(name), name)

    def test_guid_guard_applied_at_scan_and_readback(self):
        block = self._block()
        self.assertGreaterEqual(block.count("-match $residueGuidPattern"), 2,
                                "GUID guard must run at scan and readback")


class SafetyMechanicsContract(unittest.TestCase):
    def _block(self):
        return _slice(BLOCK_START, BLOCK_END)

    def test_evidence_directory_refusal(self):
        block = self._block()
        self.assertIn(
            "Enrollment residue removal requested but no evidence directory exists",
            block)
        self.assertIn("Enrollment residue evidence directory does not exist",
                      block)

    def test_snapshot_before_delete_with_gc(self):
        block = self._block()
        snap = block.find("enrollment-residue-prestate-")
        self.assertNotEqual(snap, -1)
        gc = block.find("[System.GC]::Collect()")
        delete = block.find("$residueTargetKey\", '/f'")
        self.assertNotEqual(gc, -1)
        self.assertNotEqual(delete, -1)
        self.assertLess(snap, gc)
        self.assertLess(gc, delete)

    def test_every_delete_targets_guid_key_or_matched_value(self):
        block = self._block()
        deletes = re.findall(r"@\('DELETE'.*?'/f'\)", block)
        self.assertGreaterEqual(len(deletes), 2)
        for call in deletes:
            self.assertTrue("$residueTargetKey" in call or "'/v'" in call,
                            "unscoped DELETE call site: %s" % call)
        # Positive controls: the GUID-key delete and the /v value delete exist.
        self.assertTrue(any("$residueTargetKey" in c for c in deletes))
        self.assertTrue(any("'CurrentEnrollmentId'" in c and "'/v'" in c
                            for c in deletes))

    def test_no_root_level_key_delete_anywhere(self):
        block = self._block()
        for root in RootScopeContract.ROOTS:
            self.assertNotIn('"%s", \'/f\'' % root, block, root)
            self.assertNotIn("'%s', '/f'" % root, block, root)

    def test_readback_refusal(self):
        block = self._block()
        self.assertIn("Enrollment residue readback failed", block)
        self.assertIn("still present after reg.exe DELETE. Refusing to commit.",
                      block)

    def test_predelete_scan_and_snapshot_refusals(self):
        block = self._block()
        self.assertIn("Pre-delete scan blocked", block)
        self.assertIn("refusing to delete what cannot be fully enumerated",
                      block)
        self.assertIn("refusing to delete without a complete backup", block)

    def test_not_applicable_when_no_guid_anywhere(self):
        block = self._block()
        self.assertIn(
            "no canonical-GUID enrollment residue in any of the", block)
        self.assertIn("(NotApplicable; no write)", block)

    def test_logger_value_removed_only_on_same_run_guid_match(self):
        block = self._block()
        self.assertIn("if ($residueLoggerMatchesGuid)", block)
        self.assertIn("-ieq $residueTargetGuid", block)
        # The /v delete sits inside the match branch (after the guard, before
        # readback).
        guard = block.find("if ($residueLoggerMatchesGuid) {")
        valuedelete = block.find("'CurrentEnrollmentId', '/f'")
        readback = block.find("Enrollment residue readback failed")
        self.assertNotEqual(guard, -1)
        self.assertNotEqual(valuedelete, -1)
        self.assertGreater(valuedelete, guard)
        self.assertLess(valuedelete, readback)
        # The pre-delete capture reads the value before any enumeration of
        # targets is acted on.
        capture = block.find("$residueLoggerValue = ([string]$residueLoggerRecord.Data).TrimEnd([char]0)")
        self.assertNotEqual(capture, -1)
        self.assertLess(capture, block.find("reg.exe DELETE enrollment-residue"))


class EvidenceManifestContract(unittest.TestCase):
    def test_residue_manifest_record(self):
        self.assertIn("catalogue_id = 'ENROLLMENT-RESIDUE-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0042', 'C-0043')", SRC)
        self.assertIn(
            "passed      = ([string]$residueEv.result -eq 'AppliedOffline')",
            SRC)
        self.assertIn("$script:EnrollmentResidueEvidence", SRC)


class PreviewAndMetaSwitchContract(unittest.TestCase):
    TOKEN = "Would remove MDM enrollment residue"

    def test_whatif_disclosure_preview_reachable(self):
        pos = SRC.find(self.TOKEN)
        self.assertNotEqual(pos, -1, "WhatIf disclosure missing")
        kitchen = SRC.find("if ($KitchenSink) {")
        terminal = SRC.find(PREVIEW_TERMINAL)
        self.assertGreater(pos, kitchen)
        self.assertLess(pos, terminal)

    def test_kitchen_sink_expansion_help_and_status_log(self):
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('RemoveEnrollmentResidue')) "
            "{ $RemoveEnrollmentResidue = $true }", SRC)
        self.assertIn("an explicit -RemoveEnrollmentResidue:$false alongside "
                      "-KitchenSink opts that one out", SRC)
        self.assertIn("DisableEnrollmentUriHandler, RemoveEnrollmentResidue, "
                      "RemoveMdmEnrollmentCertificates, RemoveLegacyMdmResidue, "
                      "RemoveDeviceJoinIdentity, RemoveAutopilotProfileResidue, "
                      "RemoveIntuneManagementExtension, RemoveNetworkResidue, "
                      "RemoveProvisioningPackages, RemovePolicyTattoo, "
                      "RemoveEnrollmentTaskCache, RemoveTokenCache, ExportCompressedCopy", SRC)
        self.assertIn("-RemoveEnrollmentResidue, -RemoveMdmEnrollmentCertificates, "
                      "-RemoveLegacyMdmResidue, -RemoveDeviceJoinIdentity, "
                      "-RemoveAutopilotProfileResidue, -RemoveIntuneManagementExtension, "
                      "-RemoveNetworkResidue, -RemoveProvisioningPackages, "
                      "-RemovePolicyTattoo, -RemoveEnrollmentTaskCache, "
                      "-RemoveTokenCache, "
                      "-ExportCompressedCopy), "
                      "the default-off", SRC)
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('RemoveMdmEnrollmentCertificates')) "
            "{ $RemoveMdmEnrollmentCertificates = $true }", SRC)
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('RemoveLegacyMdmResidue')) "
            "{ $RemoveLegacyMdmResidue = $true }", SRC)
        self.assertIn("an explicit -RemoveMdmEnrollmentCertificates:$false alongside "
                      "-KitchenSink opts that one out", SRC)
        self.assertIn("an explicit -RemoveLegacyMdmResidue:$false alongside "
                      "-KitchenSink opts that one out", SRC)
        self.assertIn("if (-not $PSBoundParameters.ContainsKey('RemoveDeviceJoinIdentity')) "
                      "{ $RemoveDeviceJoinIdentity = $true }", SRC)
        self.assertIn("if (-not $PSBoundParameters.ContainsKey('RemoveAutopilotProfileResidue')) "
                      "{ $RemoveAutopilotProfileResidue = $true }", SRC)
        self.assertIn("if (-not $PSBoundParameters.ContainsKey('RemoveIntuneManagementExtension')) "
                      "{ $RemoveIntuneManagementExtension = $true }", SRC)
        self.assertIn("an explicit -RemoveDeviceJoinIdentity:$false alongside "
                      "-KitchenSink opts that one out", SRC)
        self.assertIn("an explicit -RemoveAutopilotProfileResidue:$false alongside "
                      "-KitchenSink opts that one out", SRC)
        self.assertIn("an explicit -RemoveIntuneManagementExtension:$false alongside "
                      "-KitchenSink opts that one out", SRC)

    def test_ws1_keys_and_ws2_refusal(self):
        self.assertIn("'DisableEnrollmentUriHandler', 'RemoveEnrollmentResidue', "
                      "'RemoveMdmEnrollmentCertificates', 'RemoveLegacyMdmResidue', "
                      "'RemoveDeviceJoinIdentity', 'RemoveAutopilotProfileResidue', "
                      "'RemoveIntuneManagementExtension', 'RemoveNetworkResidue', "
                      "'RemoveProvisioningPackages', 'RemovePolicyTattoo', "
                      "'RemoveEnrollmentTaskCache', 'RemoveTokenCache', 'WorkingCopyPath'", SRC)
        self.assertIn(
            "opt-ins -RemoveEnrollmentResidue (24th increment, GUID-scoped), "
            "-RemoveMdmEnrollmentCertificates and -RemoveLegacyMdmResidue "
            "(25th increment, issuer/target-guarded), "
            "-RemoveDeviceJoinIdentity, -RemoveAutopilotProfileResidue and "
            "-RemoveIntuneManagementExtension (26th increment, join/Autopilot/IME "
            "target-guarded)", SRC)

    def test_skipped_line_when_not_selected(self):
        self.assertIn(
            "Device join identity removal skipped: opt-in switch not selected",
            SRC)
        self.assertIn(
            "Autopilot profile residue removal skipped: opt-in switch not selected",
            SRC)
        self.assertIn(
            "Intune Management Extension removal skipped: opt-in switch not selected",
            SRC)
        self.assertIn(
            "Enrollment residue removal skipped: opt-in switch not selected",
            SRC)


class TaskRootExtensionContract(unittest.TestCase):
    def test_noncritical_root_and_claim(self):
        self.assertIn("C-0045", SRC)
        self.assertIn(
            r"Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmtNonCritical",
            SRC)
        # The help documents both roots and the Config Refresh task.
        pos = SRC.find("[switch] $DisableEnrollmentTasks,")
        header = SRC[max(0, pos - 3000):pos]
        self.assertIn("EnterpriseMgmtNonCritical", header)
        self.assertIn("C-0045", header)
        self.assertIn("Schedule created by dm client to refresh settings",
                      header)
        self.assertIn("deviceenroller.exe", header)


class ClaimsContract(unittest.TestCase):
    EXPECTED = {
        "C-0042": ("SOURCED", "learn.microsoft.com"),
        "C-0043": ("SOURCED-THIRD-PARTY", "github.com"),
        "C-0044": ("SOURCED-THIRD-PARTY", "patchmypc.com"),
        "C-0045": ("SOURCED", "techcommunity.microsoft.com"),
    }

    def _rows(self):
        with CLAIMS.open(encoding="utf-8", newline="") as stream:
            return {r["id"]: r for r in csv.DictReader(stream)}

    def test_claims_labels_sources_and_freshness(self):
        rows = self._rows()
        self.assertEqual(len(rows), 222, "claims row count")
        for cid, (label, host) in self.EXPECTED.items():
            self.assertIn(cid, rows, cid)
            row = rows[cid]
            self.assertEqual(row["label"], label, cid)
            self.assertIn(host, row["source_url"], cid)
            self.assertTrue(row["supporting_excerpt"].strip(), cid)
            self.assertTrue(row["limits"].strip(), cid)
            recheck = date.fromisoformat(row["recheck_by"].strip())
            self.assertGreater(recheck, date(2026, 12, 17), cid)

    def test_servicer_references_every_new_claim(self):
        for cid in self.EXPECTED:
            self.assertIn(cid, SRC, cid)


class ReadmeContract(unittest.TestCase):
    def test_readme_documents_the_switch(self):
        readme = README.read_text(encoding="utf-8")
        self.assertIn("-RemoveEnrollmentResidue", readme)


if __name__ == "__main__":
    unittest.main()
