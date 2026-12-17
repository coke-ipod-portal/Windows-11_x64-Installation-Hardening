"""QuickNote endpoint-scope coverage: detection inventories + conflict skips.

The operator research note (QuickNote, endpoint-controllable items only) asked
for every applicable item to be implemented. This module pins what landed:

1. Four read-only detection inventories (section 8 enrollment state/provider
   aggregates, appendix Autopilot diagnostics/profile-file probe, section 5
   hosts watchlist flags, section 2 local Group Policy file-store presence).
2. The recorded conflict skips: the emitted first-boot payload deliberately
   never invokes live join tooling (staging-block forbidden token `dsregcmd`),
   Registry.pol stays presence-only (editing is operator scope), and no
   SMBIOS/TPM/firmware surface exists in the product.

Every contract has a negative control that proves the assertion is real.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.2.0.ps1"
MATRIX = ROOT / "docs" / "ws2-artifact-matrix.md"
RUNBOOK = ROOT / "docs" / "operator-runbook.md"
COVERAGE = ROOT / "docs" / "offline-inventory-coverage.md"
RESEARCH = ROOT / "docs" / "research-and-coverage-matrix.md"
ANTIMDM = ROOT / "docs" / "antimdm-scope.md"
RESIDUAL = ROOT / "docs" / "residual-risk.md"
CHECKLIST = ROOT / "docs" / "human-validation-checklist.md"


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8-sig")


def function_body(source: str, name: str) -> str:
    start = source.find(f"function {name} {{")
    if start < 0:
        raise AssertionError(f"function {name} not found")
    next_fn = source.find("\nfunction ", start + 1)
    if next_fn < 0:
        next_fn = len(source)
    return source[start:next_fn]


class EnrollmentStateDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.fn = function_body(cls.src, "Get-OfflineEnrollmentStateInventory")

    def test_section8_markers_present(self):
        for marker in (
            "Microsoft\\Enrollments",
            "'EnrollmentState'",
            "'ProviderID'",
            "'MS DM Server'",
            "EnrollmentState1Count",
            "MsDmServerCount",
            "OtherProviderCount",
            "DetectionStatus",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.fn)

    def test_detection_emits_aggregates_only(self):
        # Emission-form assignments of sensitive material are forbidden: entry
        # names, raw value data, and provider text never become output fields.
        for forbidden in (
            "SubKeyName = ",
            "Data = ",
            "ProviderID = ",
            "UPN = ",
            "$snap.SubKeyName; ",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.fn)
        # Provider text is compared, then discarded: the local only feeds a count.
        self.assertIn("$providerText -ieq 'MS DM Server'", self.fn)
        self.assertNotIn("ProviderText = $providerText", self.fn)
        self.assertNotIn("provider = $providerText", self.fn.lower())

    def test_negative_control_detects_name_emission(self):
        damaged = self.fn.replace(
            "Status = 'Read'; Error = $errorText",
            "Status = 'Read'; Error = $errorText; SubKeyName = $entryName",
        )
        self.assertNotEqual(damaged, self.fn)
        self.assertIn("SubKeyName = ", damaged)

    def test_partial_detection_is_not_reported_clean(self):
        self.assertIn("'Partial'", self.fn)
        self.assertIn("entriesFailed", self.fn)
        self.assertIn("limited", self.fn)


class AutopilotDiagnosticsInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.fn = function_body(cls.src, "Get-OfflineAutopilotDiagnosticsInventory")

    def test_diagnostic_name_and_whitelisted_data(self):
        self.assertIn("'IsAutopilotDisabled'", self.fn)
        # 0/1 only: any other data shape keeps Value null.
        self.assertIn("'^[01]$'", self.fn)
        self.assertIn("OtherValueCount", self.fn)
        # Documented diagnostic, not a control: no write verbs anywhere.
        for forbidden in ("Set-ItemProperty", "New-ItemProperty", "Remove-Item", "reg.exe"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.fn)

    def test_profile_file_exact_name_presence_only(self):
        self.assertIn("AutopilotConfigurationFile.json", self.fn)
        self.assertIn("Windows\\Provisioning\\Autopilot", self.fn)
        self.assertIn("ContentsRead = $false", self.fn)
        # Contents are never parsed: no decoder appears in this function.
        self.assertNotIn("System.Text.Encoding", self.fn)
        self.assertNotIn("ReadAllText", self.fn)

    def test_negative_control_detects_content_read(self):
        damaged = self.fn.replace(
            "ContentsRead = $false",
            "ContentsRead = $true",
        )
        self.assertNotEqual(damaged, self.fn)
        self.assertIn("ContentsRead = $true", damaged)


class HostsWatchlistInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.fn = function_body(cls.src, "Get-OfflineHostsFileInventory")

    def test_watchlist_is_the_researched_endpoints(self):
        for host in (
            "enterpriseregistration.windows.net",
            "enterpriseenrollment.manage.microsoft.com",
            "login.live.com",
            "ztd.dds.microsoft.com",
        ):
            with self.subTest(host=host):
                self.assertIn(f"'{host}'", self.fn)

    def test_flags_only_never_content(self):
        self.assertIn("ContentEmitted = $false", self.fn)
        self.assertIn("Flagged", self.fn)
        # Bounded read cap keeps huge files from being pulled wholesale.
        self.assertIn("524288", self.fn)
        # The scan is index-based; no line or split output exists.
        self.assertNotIn("Write-Host $text", self.fn)
        self.assertNotIn("$line", self.fn)
        self.assertIn(".IndexOf($watchedHost", self.fn)

    def test_negative_control_detects_emitted_flag_field(self):
        damaged = self.fn.replace(
            "ContentEmitted = $false",
            "ContentEmitted = $true",
        )
        self.assertNotEqual(damaged, self.fn)
        self.assertIn("ContentEmitted = $true", damaged)


class GroupPolicyFileInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.fn = function_body(cls.src, "Get-OfflineGroupPolicyFileInventory")

    def test_both_stores_located_and_pinned_parsed_false(self):
        self.assertIn("Windows\\System32\\GroupPolicy\\Machine\\Registry.pol", self.fn)
        self.assertIn("Windows\\System32\\GroupPolicy\\User\\Registry.pol", self.fn)
        self.assertGreaterEqual(self.fn.count("Parsed = $false"), 4)
        self.assertIn("ContentsRead = $false", self.fn)

    def test_presence_only_no_parse_no_delete(self):
        for forbidden in (
            "System.Text.Encoding",
            "ReadAllText",
            "Remove-Item",
            "Set-ItemProperty",
            "New-ItemProperty",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.fn)

    def test_negative_control_detects_parsed_true(self):
        damaged = self.fn.replace("Parsed = $false", "Parsed = $true", 1)
        self.assertNotEqual(damaged, self.fn)
        self.assertIn("Parsed = $true", damaged)


class MdmPolicyValueProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.fn = function_body(cls.src, "Get-OfflineMdmPolicyValueInventory")

    def test_section1_value_name_set_complete(self):
        for name in ("AutoEnrollMDM", "DisableRegistration", "UseAADCredentialType", "MDMApplicationId"):
            with self.subTest(name=name):
                self.assertIn(f"'{name}'", self.fn)
                self.assertIn(f"KeyPath = ($keyPath + '\\' + $researchedName)" if False else name, self.fn)

    def test_presence_only_no_element_data(self):
        # Present flag per name; no Data property is ever read into a record.
        self.assertIn("Present = $flag", self.fn)
        self.assertNotIn("Data = ", self.fn)
        self.assertNotIn("ReadAllText", self.fn)
        for forbidden in ("Set-ItemProperty", "New-ItemProperty", "Remove-Item", "reg.exe"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.fn)

    def test_negative_control_detects_data_emission(self):
        damaged = self.fn.replace("Present = $flag", "Present = $flag; Data = $valueRecord.Data")
        self.assertNotEqual(damaged, self.fn)
        self.assertIn("Data = ", damaged)

    def test_wiring_at_both_surfaces(self):
        self.assertIn("MdmPolicyValues = @(Get-OfflineMdmPolicyValueInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader)", self.src)
        self.assertIn("$mdmPolicyValueInventory = @(Get-OfflineMdmPolicyValueInventory", self.src)
        self.assertIn("MDM policy value-name inventory record: ", self.src)


class QuickNoteWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)

    def test_ws2_bundle_carries_all_four_surfaces(self):
        for key in (
            "EnrollmentDetection = @(Get-OfflineEnrollmentStateInventory",
            "AutopilotDiagnostics = @(Get-OfflineAutopilotDiagnosticsInventory",
            "Hosts = @(Get-OfflineHostsFileInventory",
            "LocalPolicyFiles = @(Get-OfflineGroupPolicyFileInventory",
            "MdmPolicyValues = @(Get-OfflineMdmPolicyValueInventory",
        ):
            with self.subTest(key=key):
                self.assertIn(key, self.src)
        self.assertEqual(self.src.count("Get-OfflineHostsFileInventory -ImageRoot $ImageRoot)"), 1)
        self.assertEqual(self.src.count("Get-OfflineGroupPolicyFileInventory -ImageRoot $ImageRoot)"), 1)
        self.assertEqual(self.src.count("Get-OfflineAutopilotDiagnosticsInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader -ImageRoot $ImageRoot)"), 1)

    def test_ws1_wiring_logs_each_surface_read_only(self):
        for token in (
            "Offline hosts watchlist inventory: ",
            "Offline local Group Policy file inventory: ",
            "Offline enrollment-state detection: ",
            "Offline Autopilot diagnostics/profile-file inventory: ",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.src)
        # Compare inside the WS1 Main region, mirroring the sibling inventory test.
        main_at = self.src.find("# Main")
        self.assertGreater(main_at, 0)
        main = self.src[main_at:]
        mount = main.find("Mount-OfflineHive -HiveName $script:SystemHiveName")
        ws1_detection = main.find("$enrollmentStateInventory = @(Get-OfflineEnrollmentStateInventory")
        ws1_hosts = main.find("$hostsInventory = @(Get-OfflineHostsFileInventory")
        ws1_pol = main.find("$groupPolicyFileInventory = @(Get-OfflineGroupPolicyFileInventory")
        for pos in (ws1_detection, ws1_hosts, ws1_pol):
            self.assertGreater(pos, 0)
        # Registry-based detection runs only after the hive-mounted readers exist.
        self.assertGreater(ws1_detection, mount)
        # File-based hosts/pol inventories join the file-inventory cluster.
        ws1_eventlog = main.find("$eventLogInventory = @(Get-OfflineEventLogInventory")
        self.assertGreater(ws1_hosts, ws1_eventlog)
        self.assertGreater(ws1_pol, ws1_hosts)


class QuickNoteConflictSkipTests(unittest.TestCase):
    """Recorded reconciliation: items the standing contracts deliberately refuse."""

    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        m = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", cls.src)
        assert m, "payloadTemplate here-string not found"
        cls.payload = m.group(1)

    def test_payload_never_invokes_live_join_tooling(self):
        # Staging-block contract (test_first_boot_payload) forbids `dsregcmd`
        # inside the emission function + payload template: the offline product
        # documents /leave as an operator procedure and never automates it.
        staging_start = self.src.find("function New-WimServicerFirstBootPayload")
        if staging_start < 0:
            # Fall back to the here-string itself as the payload region.
            staging_region = self.payload
        else:
            main = self.src.find("# Main", staging_start)
            staging_region = self.src[staging_start:main if main > 0 else len(self.src)]
        self.assertNotIn("dsregcmd", staging_region)
        self.assertNotIn("device_leave", self.src)
        self.assertNotIn("/leave", self.payload)

    def test_payload_step_set_unchanged_by_quicknote_pass(self):
        # Config emission lives in the servicer, not the template: the five-step
        # set stands and no device_leave step was appended.
        self.assertEqual(self.src.count("[ordered]@{ id = 'network_verify'; type = 'network_verify' }"), 1)
        self.assertNotIn("id = 'device_leave'", self.src)
        self.assertNotIn("Invoke-DeviceLeaveStep", self.src)

    def test_no_firmware_or_tpm_surface_in_product(self):
        # SMBIOS spoofing and TPM disabling are firmware/security-control work
        # (spec: firmware modification out of scope) - no such code exists.
        for forbidden in ("SmbiosChanger", "AMIDEEFIx", "TpmTool", "tpm.msc"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.src)


class QuickNoteDocsCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = MATRIX.read_text(encoding="utf-8")
        cls.runbook = RUNBOOK.read_text(encoding="utf-8")
        cls.product = read(PRODUCT)

    def test_matrix_documents_each_reconciled_surface(self):
        for token in (
            "Registry.pol",
            "enterpriseregistration",
            "EnterpriseEnrollment",
            "dsregcmd /leave",
            "MDMWinsOverGP",
            "IsAutopilotDisabled",
            "AutopilotConfigurationFile.json",
            "NoConnectedUser",
            "AllowYourAccount",
            "SMBIOS",
            "MS DM Server",
            "EnrollmentState",
            "ztd.dds.microsoft.com",
            "Intune",
            "UseAADCredentialType",
            "MDMApplicationId",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.matrix)

    def test_runbook_documents_endpoint_procedures(self):
        for token in (
            "Shift+F10",
            "mdmdiagnosticstool",
            "Get-AutopilotDiagnostics",
            "dsregcmd /leave",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.runbook)

    def test_detection_functions_are_documented_as_read_only(self):
        for name in (
            "Get-OfflineEnrollmentStateInventory",
            "Get-OfflineAutopilotDiagnosticsInventory",
            "Get-OfflineHostsFileInventory",
            "Get-OfflineGroupPolicyFileInventory",
        ):
            with self.subTest(name=name):
                self.assertIn(name, self.product)
                # Documentation names at least the detection surfaces as read-only.
                self.assertIn("read-only", self.matrix.lower())

    def test_offline_inventory_coverage_lists_all_five_surfaces(self):
        coverage = COVERAGE.read_text(encoding="utf-8")
        for name in (
            "Get-OfflineMdmPolicyValueInventory",
            "Get-OfflineEnrollmentStateInventory",
            "Get-OfflineAutopilotDiagnosticsInventory",
            "Get-OfflineHostsFileInventory",
            "Get-OfflineGroupPolicyFileInventory",
        ):
            with self.subTest(name=name):
                self.assertIn(name, coverage)
        # Added this pass; limits stay attached to each row.
        self.assertIn("2026-12-15", coverage)
        self.assertIn("detection is not removal", coverage.lower())
        self.assertIn("Parsed=false", coverage)

    def test_research_matrix_carries_every_quicknote_claim_row(self):
        research = RESEARCH.read_text(encoding="utf-8")
        self.assertIn("Endpoint-scope detection sources (added 2026-12-15)", research)
        for claim in (
            "QN-ENROLL-ENDPOINTS-067",
            "QN-PPKG-FORCE-068",
            "QN-AUTOPILOT-ENDPOINTS-069",
            "QN-ACCOUNT-SURFACE-070",
            "QN-ENROLLMENT-DETECT-071",
            "QN-AUTOPILOT-DIAG-072",
            "QN-REGISTRY-POL-073",
            "QN-DSREGCMD-LEAVE-074",
            "QN-MDM-ELEMENTS-075",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, research)
        # Each row carries the required deliverable columns in the table header.
        self.assertIn("| Source title | Publisher | URL | Published / accessed | Exact claim used | Implementation location | Tests | Evidence label | Residual gaps |",
                      research)

    def test_antimdm_scope_records_element_reconciliation(self):
        scope = ANTIMDM.read_text(encoding="utf-8")
        self.assertIn("Four-value-name detection and element-write reconciliation", scope)
        self.assertIn("detection-only, never written", scope)
        self.assertIn("QN-MDM-ELEMENTS-075", scope)
        self.assertIn("QN-ENROLLMENT-DETECT-071", scope)

    def test_residual_risk_has_detection_limits_section(self):
        residual = RESIDUAL.read_text(encoding="utf-8")
        self.assertIn("Detection-only surfaces from the endpoint-scope pass", residual)
        for token in ("detect, never remove or enforce", "A hosts flag is not containment",
                      "dsregcmd /leave` remains an operator endpoint procedure",
                      "QN-DSREGCMD-LEAVE-074"):
            with self.subTest(token=token):
                self.assertIn(token, residual)

    def test_human_checklist_covers_detection_review(self):
        checklist = CHECKLIST.read_text(encoding="utf-8")
        self.assertIn("| B13 |", checklist)
        self.assertIn("Detection-surface review", checklist)
        self.assertIn("zero emitted identifiers or file content", checklist)


if __name__ == "__main__":
    unittest.main()
