"""Portable contracts for Windows Autopilot device preparation ("Autopilot v2") integration (R0/R3).

Source/structure checks only (no PowerShell execution, no hive reads). Runtime
behavior against a real image or live APv2 enrollment is UNEXECUTED here and
belongs to the human checklist.
"""
from pathlib import Path
import csv
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
CLAIMS = ROOT / "state" / "CLAIMS.csv"
ARTIFACT_MATRIX = ROOT / "docs" / "ws2-artifact-matrix.md"
ANTIMDM = ROOT / "docs" / "antimdm-scope.md"
RESIDUAL = ROOT / "docs" / "residual-risk.md"
RESEARCH = ROOT / "docs" / "research-and-coverage-matrix.md"


def read(path):
    return path.read_text(encoding="utf-8-sig")


def function_body(product, name):
    start = product.find("function %s {" % name)
    if start < 0:
        return None
    nxt = product.find("\nfunction ", start + 1)
    return product[start:nxt] if nxt > start else product[start:]


class TestAutopilotInventoryFunction(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.fn = function_body(self.product, "Get-OfflineAutopilotInventory")

    def test_function_exists_and_covers_researched_paths(self):
        self.assertIsNotNone(self.fn, "Get-OfflineAutopilotInventory must exist")
        for path in (
            r"Microsoft\Windows\Autopilot\EnrollmentStatusTracking",
            r"Microsoft\Provisioning\AutopilotSettings",
            r"Microsoft\Provisioning\Diagnostics\AutoPilot",
        ):
            with self.subTest(path=path):
                self.assertIn(path, self.fn)

    def test_inventory_is_presence_count_only_and_emits_no_names(self):
        # Records carry HiveName/KeyPath/EntryCount/Status/Error only; subkey
        # names (user SIDs under EnrollmentStatusTracking) must never be copied.
        self.assertNotIn("SubKeyName", self.fn)
        self.assertNotIn("Data", self.fn.split("ValueName")[0])  # no data copies before probe
        for forbidden in ("Set-ItemProperty", "New-ItemProperty", "Remove-Item", "reg.exe", "WriteAllText", "WriteAllBytes"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.fn)

    def test_apv2_hint_probe_checks_value_name_presence_only(self):
        self.assertIn("AutopilotDevicePrepHint", self.fn)
        self.assertIn("[string]$nameProp.Value -eq 'AutopilotDevicePrepHint'", self.fn)
        self.assertIn("Microsoft\Provisioning\AutopilotSettings#AutopilotDevicePrepHint", self.fn)
        # Value data is never copied into the emitted record: only the count/flag.
        self.assertIn("EntryCount = $hintPresent", self.fn)
        # Unreadable keys stay honest: null count and the reader's real status
        # (MissingOrInaccessible / ReadError) pass through unchanged.
        self.assertIn("$hintPresent = $null", self.fn)
        self.assertIn("$hintStatus = [string]$badValueRecord[0].Status", self.fn)
        self.assertIn("$count = $null", self.fn)

    def test_claim_ids_documented_in_function_comment(self):
        self.assertIn("APDP-LOCAL-ARTIFACTS-010", self.fn)
        self.assertIn("APDP-LOCAL-THIRD-PARTY-011", self.fn)


class TestAutopilotWiring(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)

    def test_ws1_main_builds_and_logs_inventory(self):
        self.assertIn("$autopilotInventory = @(Get-OfflineAutopilotInventory", self.product)
        self.assertIn("Offline Autopilot/device-preparation inventory", self.product)
        self.assertIn("Autopilot inventory record:", self.product)
        self.assertIn("Service-side registration, device association, and tenant assignment remain Tier C", self.product)

    def test_ws1_context_carries_count(self):
        self.assertIn("AutopilotInventoryCount     = @($autopilotInventory).Count", self.product)

    def test_ws2_hashed_inventory_includes_autopilot_section(self):
        self.assertIn(
            "Autopilot = @(Get-OfflineAutopilotInventory -HiveName $script:SoftwareHiveName -SubKeyReader $subKeyReader -KeyReader $keyReader)",
            self.product,
        )

    def test_shape_classifier_probes_new_surfaces(self):
        fn = function_body(self.product, "Get-OfflineImageShapeClassification")
        self.assertIsNotNone(fn)
        for label in (
            "autopilot-esp-tracking-present",
            "autopilot-diagnostics-present",
            "autopilot-tsm-present",
        ):
            with self.subTest(label=label):
                self.assertIn(label, fn)

    def test_shape_probe_uses_correct_autopilotsettings_path(self):
        # Regression: the old probe used Microsoft\Windows\Provisioning\
        # AutopilotSettings, which does not exist, so the probe was inert.
        fn = function_body(self.product, "Get-OfflineImageShapeClassification")
        self.assertIn(r"Key = 'Microsoft\Provisioning\AutopilotSettings'", fn)
        self.assertNotIn(r"Microsoft\Windows\Provisioning\AutopilotSettings", fn)

    def test_shape_classifier_still_reads_no_value_data(self):
        # The APv2 value probe lives in the inventory function, not the shape
        # classifier: the no-value-data contract there must stay intact.
        fn = function_body(self.product, "Get-OfflineImageShapeClassification")
        self.assertNotIn("Get-OfflineRegistryKeySnapshot", fn)
        self.assertNotIn("AutopilotDevicePrepHint", fn)


class TestDeviceLinkNvramCoverage(unittest.TestCase):
    """Microsoft's remove-association page lists exactly four variables; all
    four must be classified and probed so dump/delete/restore covers contents."""

    FOUR = (
        "DeviceLinkId",
        "DeviceLinkJwtCompressed",
        "DeviceLinkJwtLastWrite",
        "DeviceLinkCreationTimeUtc",
    )

    def setUp(self):
        self.product = read(PRODUCT)
        self.classify = function_body(self.product, "Get-NvramClassification")
        self.inv = function_body(self.product, "Invoke-NvramInventoryStep")

    def test_all_four_devicelink_variables_classified_readonly_v8(self):
        self.assertIsNotNone(self.classify)
        block_start = self.classify.find("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}")
        self.assertGreater(block_start, 0)
        block = self.classify[block_start:]
        for name in self.FOUR:
            with self.subTest(name=name):
                self.assertIn(name, block)
        self.assertIn("device-association", block)
        self.assertIn("AuthenticationMaterial", block)
        self.assertIn("DoNotCollect", block)
        self.assertIn("RequiresOrganizationAdministrator", block)

    def test_all_four_devicelink_variables_present_in_inventory_with_jwt_excluded(self):
        self.assertIsNotNone(self.inv)
        for name in self.FOUR:
            with self.subTest(name=name):
                self.assertIn(name, self.inv)
        self.assertIn("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", self.inv)
        self.assertIn("if ($cls.policy -eq 'DoNotCollect')", self.inv)

    def test_classification_uses_v8_firmware_catalogue_contract(self):
        self.assertIn("catalog/firmware.json", self.classify)
        self.assertIn("D719B2CB-3D3A-4596-A3BC-DAD00E67656F", self.classify)


class TestAutopilotClaimsAndDocs(unittest.TestCase):
    def setUp(self):
        with CLAIMS.open(newline="", encoding="utf-8") as f:
            self.claims = {r["id"]: r for r in csv.DictReader(f)}
        self.artifact = ARTIFACT_MATRIX.read_text(encoding="utf-8")
        self.antimdm = ANTIMDM.read_text(encoding="utf-8")
        self.residual = RESIDUAL.read_text(encoding="utf-8")
        self.research = RESEARCH.read_text(encoding="utf-8")

    def test_three_apdp_claims_present_and_time_sensitive(self):
        for cid, label in (
            ("APDP-ASSOC-PERSIST-009", "SOURCED"),
            ("APDP-LOCAL-ARTIFACTS-010", "SOURCED"),
            ("APDP-LOCAL-THIRD-PARTY-011", "SOURCED-THIRD-PARTY"),
        ):
            with self.subTest(cid=cid):
                self.assertIn(cid, self.claims)
                self.assertEqual(self.claims[cid]["label"], label)
                self.assertEqual(self.claims[cid]["recheck_by"], "2027-03-15")
                self.assertTrue(self.claims[cid]["source_url"].startswith("https://"))

    def test_artifact_matrix_has_devicelink_row_and_local_coverage(self):
        self.assertIn("Autopilot device preparation device association", self.artifact)
        self.assertIn("EnrollmentStatusTracking", self.artifact)
        self.assertIn("AutopilotDevicePrepHint", self.artifact)
        self.assertIn("Covered for inventory:", self.artifact)
        # The product never changes Device Link variables (SAFE-03).
        row = next(line for line in self.artifact.splitlines()
                   if line.startswith("| Autopilot device preparation device association"))
        self.assertIn("Uncovered for action", row)
        self.assertIn("-NvramMode VerifyLifecycle", row)

    def test_antimdm_scope_records_terminology_and_persistence(self):
        self.assertIn("Autopilot v2", self.antimdm)
        self.assertIn("INFERRED mapping", self.antimdm)
        self.assertIn("APDP-ASSOC-PERSIST-009", self.antimdm)

    def test_residual_risk_documents_reassociation_and_sourced_delete(self):
        self.assertIn("APDP-ASSOC-PERSIST-009", self.residual)
        self.assertIn("re-associated", self.residual)
        # Zero-length delete truth-up from the previous slice must be present.
        self.assertIn("NVRAM-DELETE-DOC-008", self.residual)
        self.assertNotIn(
            "Zero-length NVRAM deletion is `UNVERIFIED (community-consistent)`",
            self.residual,
        )

    def test_research_matrix_has_apdp_rows(self):
        self.assertIn("APDP-LOCAL-ARTIFACTS-010", self.research)
        self.assertIn("APDP-LOCAL-THIRD-PARTY-011", self.research)
        self.assertIn("AutopilotDevicePrepHint", self.research)


if __name__ == "__main__":
    unittest.main()
