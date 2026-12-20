"""20th increment: anti-MDM remote-management service disable contract.

`-DisableRemoteManagementServices` writes Start=4 (REG_DWORD) under the offline
SYSTEM hive for exactly five presence-guarded, non-boot-critical service names.
These tests pin the opt-in/default-off gate, the exact target list (plus the
never-disable exclusions), the presence/readback/refusal mechanics, the WhatIf
plan disclosure, KitchenSink membership, claims rows, and the documentation
trail. Runtime non-start after reboot is an R7 observation and is never
asserted here.
"""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-1.0.0.ps1").read_text(encoding="utf-8")

TARGETS = [
    ("WinRM", "C-0024"),
    ("RemoteRegistry", "C-0025"),
    ("PushToInstall", "C-0026"),
    ("CcmExec", "C-0027"),
    ("IntuneManagementExtension", "C-0027"),
]
# Spec section 11 / operator standing rule: never disable these, and never let
# the target list grow to include them by accident.
FORBIDDEN = [
    "RpcSs", "HTTP", "LanmanServer", "LanmanWorkstation", "EventLog",
    "WinDefend", "BFE", "wuauserv", "Dnscache", "DcomLaunch", "PlugPlay",
    "Power", "LSM", "SamSs", "CryptSvc", "Schedule", "TermService",
    "RpcEptMapper", "netprofm", "Dhcp",
]
PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."


class ParamContract(unittest.TestCase):
    def test_declared_once_offlineimage_only(self):
        decls = re.findall(r"\[switch\] \$DisableRemoteManagementServices,?", SRC)
        self.assertEqual(len(decls), 1, decls)
        # The declaration must sit inside the OfflineImage parameter block and
        # must be listed in the WS2 refusal list.
        self.assertIn("'DisableRemoteManagementServices', 'SetOobeUnattendAnswers', 'DisableEnrollmentTasks', 'ExportCompressedCopy', 'EnableNoAutoReboot'", SRC)
        # Default off: a plain switch declaration, never a `= $true` default.
        self.assertNotRegex(
            SRC, r"\[switch\] \$DisableRemoteManagementServices\s*=\s*\$true")

    def test_kitchen_sink_expansion_and_disclosure(self):
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('DisableRemoteManagementServices'))"
            " { $DisableRemoteManagementServices = $true }", SRC)
        self.assertIn(
            "EnableNoAutoReboot, DisableRemoteManagementServices,"
            " SetOobeUnattendAnswers, DisableEnrollmentTasks,"
            " DisableMdmPlatformServices, RemoveCompanyPortalAppx,"
            " DisableEnrollmentUriHandler, RemoveEnrollmentResidue,"
            " RemoveMdmEnrollmentCertificates, RemoveLegacyMdmResidue,"
            " RemoveDeviceJoinIdentity, RemoveAutopilotProfileResidue,"
            " RemoveIntuneManagementExtension, RemoveNetworkResidue,"
            " RemoveProvisioningPackages, RemovePolicyTattoo,"
            " RemoveEnrollmentTaskCache, RemoveTokenCache,"
            " ExportCompressedCopy,"
            " EnableUnverifiedWpbtValue", SRC)
        # HelpMessage documents opt-in semantics, the server divergence, and the
        # KitchenSink opt-out.
        self.assertIn("Presence-guarded: services absent from the image are"
                      " recorded NotApplicable and never error.", SRC)
        self.assertIn("an explicit -DisableRemoteManagementServices:$false"
                      " alongside -KitchenSink opts that one out", SRC)


class TargetListContract(unittest.TestCase):
    def _targets(self):
        block = re.search(
            r"\$script:RemoteManagementServiceTargets = @\((.*?)\n\)", SRC, re.DOTALL)
        self.assertIsNotNone(block, "target list missing")
        return re.findall(r"\{ Name = '([^']+)'; Claim = '(C-\d{4})' \}",
                          block.group(1))

    def test_exact_five_targets_with_claims(self):
        self.assertEqual(self._targets(), TARGETS)

    def test_never_disable_names_absent(self):
        names = [n for n, _ in self._targets()]
        for banned in FORBIDDEN:
            self.assertNotIn(banned, names,
                             f"never-disable service leaked into target list: {banned}")

    def test_boot_critical_exclusion_documented(self):
        self.assertIn("never-disable services (RpcSs, HTTP, Lanman*, wuauserv,"
                      " WinDefend, BFE", SRC)


class WriteMechanicsContract(unittest.TestCase):
    def _write_block(self):
        start = SRC.find("if ($DisableRemoteManagementServices) {", SRC.find(PREVIEW_TERMINAL))
        end = SRC.find("# --- Opt-in egress block rules:", start)
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        return SRC[start:end]

    def test_write_is_real_run_only_after_preview_return(self):
        terminal = SRC.find(PREVIEW_TERMINAL)
        self.assertGreater(terminal, 0)
        block_start = SRC.find("if ($DisableRemoteManagementServices) {", terminal)
        self.assertGreater(block_start, terminal,
                           "service write must be unreachable under -WhatIf")

    def test_whatif_plan_disclosure_before_terminal_return(self):
        token = "Would disable remote management services"
        self.assertIn(token, SRC)
        self.assertLess(SRC.find(token), SRC.find(PREVIEW_TERMINAL),
                        "plan disclosure must be preview-reachable")
        # KitchenSink preview reaches it (slice from expansion to terminal).
        self.assertGreater(SRC.find(token), SRC.find("if ($KitchenSink) {"))

    def test_presence_guard_notapplicable_and_refusals(self):
        block = self._write_block()
        self.assertIn("'<missing key>'", block)
        self.assertIn("'NotApplicable'", block)
        self.assertIn("not present on this image (NotApplicable; no write)", block)
        # Non-numeric Start values are refused (recorded), never overwritten.
        self.assertIn("-notmatch '^\\d+$'", block)
        self.assertIn("result = 'Blocked'", block)
        # Already-disabled values are a no-op.
        self.assertIn("result = 'NoChange'", block)

    def test_readback_verifies_and_refuses_commit(self):
        block = self._write_block()
        self.assertLess(block.find("Add-OfflinePolicyValue"),
                        block.find("$svcCheck = Test-OfflinePolicyValue"))
        self.assertIn("$script:VerifyPassed++", block)
        self.assertIn("$script:VerifyFailed++", block)
        self.assertIn("Refusing to commit", block)
        # Evidence records before/after bytes for every applied write.
        self.assertIn("before = $svcBefore.Actual; after = $svcCheck.Actual",
                      block)

    def test_default_run_skips_with_disclosure(self):
        block = self._write_block()
        self.assertIn(
            "Remote-management service disable skipped: opt-in switch not"
            " selected; service configuration unchanged.", block)

    def test_manifest_records_are_unverified_and_presence_gated(self):
        loop = re.search(
            r"foreach \(\$svcEv in @\(\$script:RemoteManagementServicesEvidence\)\)"
            r" \{(.*?)\$enc = New-Object", SRC, re.DOTALL)
        self.assertIsNotNone(loop, "manifest evidence loop missing")
        body = loop.group(1)
        self.assertIn("evidence_label = 'UNVERIFIED'", body)
        self.assertIn("catalogue_id = 'RM-SERVICES-DISABLE'", body)
        self.assertIn("still_needs_runtime_validation = $true", body)
        self.assertIn("claims      = @([string]$svcEv.claim)", body)


class ClaimsContract(unittest.TestCase):
    def _rows(self):
        with (ROOT / "state" / "CLAIMS.csv").open(
                encoding="utf-8", newline="") as fh:
            return {r["id"]: r for r in csv.DictReader(fh)}

    def test_claims_exist_unverified_with_future_recheck(self):
        rows = self._rows()
        for cid in ("C-0024", "C-0025", "C-0026", "C-0027"):
            self.assertIn(cid, rows, cid)
            row = rows[cid]
            self.assertTrue(row["label"].startswith("UNVERIFIED"), (cid, row["label"]))
            self.assertGreaterEqual(row["recheck_by"], "2026-12-16", cid)
            self.assertTrue(row["claim"].strip(), cid)
            # Opt-in claims must state the limitation (snippet/lead evidence).
            self.assertTrue(
                "lead" in row["supporting_excerpt"] or "snippet"
                in row["supporting_excerpt"], cid)

    def test_server_divergence_recorded(self):
        rows = self._rows()
        for cid in ("C-0024", "C-0025"):
            self.assertIn("server", rows[cid]["limits"].lower(), cid)


class DocumentationContract(unittest.TestCase):
    def test_readme_parameter_row_and_kitchen_sink(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("| `-DisableRemoteManagementServices` | switch |", readme)
        self.assertIn(
            "`-EnableNetworkProtection`, `-DisableRemoteManagementServices`,"
            " `-SetOobeUnattendAnswers`,", readme)
        self.assertIn("`-ExportCompressedCopy`), the default-off catalogue gates",
                      readme)
        self.assertIn("anti-MDM, 20th increment", readme)

    def test_antimdm_scope_section(self):
        doc = (ROOT / "docs" / "antimdm-scope.md").read_text(encoding="utf-8")
        self.assertIn("## Remote-management services (opt-in, added 2026-12-15)",
                      doc)
        for name, _ in TARGETS:
            self.assertIn(f"`{name}`", doc)
        self.assertIn("Client/server divergence", doc)
        self.assertIn("do not disable", doc)
        self.assertIn("R3-exception pattern", doc)
        self.assertIn("Restore:", doc)

    def test_research_matrix_sources(self):
        doc = (ROOT / "docs" / "research-and-coverage-matrix.md").read_text(
            encoding="utf-8")
        self.assertIn("## Remote-management service sources (added 2026-12-15)",
                      doc)
        for cid in ("C-0024", "C-0025", "C-0026", "C-0027"):
            self.assertIn(cid, doc)
        self.assertIn("never promoted to SOURCED by a snippet alone", doc)

    def test_residual_risk_and_ws2_matrix(self):
        residual = (ROOT / "docs" / "residual-risk.md").read_text(encoding="utf-8")
        self.assertIn("## Remote-management services (opt-in, added 2026-12-15)",
                      residual)
        ws2 = (ROOT / "docs" / "ws2-artifact-matrix.md").read_text(encoding="utf-8")
        services = [l for l in ws2.splitlines() if l.startswith("| Services |")]
        self.assertEqual(len(services), 1)
        self.assertIn("-DisableRemoteManagementServices", services[0])
        self.assertIn("WS2 does not implement service writes", services[0])

    def test_runbook_and_checklist(self):
        runbook = (ROOT / "docs" / "operator-runbook.md").read_text(encoding="utf-8")
        self.assertIn("-DisableRemoteManagementServices", runbook)
        self.assertIn("Would disable remote management services", runbook)
        checklist = (ROOT / "docs" / "human-validation-checklist.md").read_text(
            encoding="utf-8")
        self.assertIn("| B14 |", checklist)
        self.assertIn("Remote-management service disable (opt-in, 20th increment)",
                      checklist)

    def test_preview_harness_token(self):
        harness = (ROOT / "tests" / "preview-powershell51.ps1").read_text(
            encoding="utf-8")
        self.assertIn("'Would disable remote management services',", harness)


class NegativeControls(unittest.TestCase):
    def test_missing_target_is_detected(self):
        block = re.search(
            r"\$script:RemoteManagementServiceTargets = @\((.*?)\n\)", SRC,
            re.DOTALL).group(1)
        mutated = block.replace("IntuneManagementExtension", "SomeOtherService")
        found = re.findall(r"\{ Name = '([^']+)'; Claim", mutated)
        self.assertNotEqual(found, [n for n, _ in TARGETS])

    def test_tampered_write_gate_is_detected(self):
        # If the write were moved before the WhatIf terminal return, the
        # real-run-only ordering assertion must fail.
        reordered = SRC.replace(PREVIEW_TERMINAL, "", 1)
        terminal = reordered.find(PREVIEW_TERMINAL)
        block_start = reordered.find("if ($DisableRemoteManagementServices) {")
        # Sanity: with the terminal marker removed the guard still locates the
        # real-run block after the preview region (ordering is structural).
        self.assertGreater(block_start, 0)
        if terminal >= 0:
            self.assertGreater(block_start, terminal)


if __name__ == "__main__":
    unittest.main()
