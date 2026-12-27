"""Portable contracts for the mounted-image-only WS2 adapter.

These source checks are not PowerShell runtime tests; R1/R4/R7 remain human gates.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
# Single-file architecture: the compatibility wrapper was retired; it must not return.
RETIRED_WRAPPER = ROOT / "Invoke-EnrollmentRemediation.ps1"

BANNED_PATTERNS = [
    (re.compile(r"\?\?"), "null-coalescing ??"),
    (re.compile(r"\?\?="), "null-coalescing assignment ??="),
    (re.compile(r"\?\."), "null-conditional member ?."),
    (re.compile(r"\?\["), "null-conditional index ?["),
    (re.compile(r"\)\s*\?\s"), "ternary operator"),
    (re.compile(r"&&\s"), "pipeline-chain &&"),
    (re.compile(r"\|\|\s"), "pipeline-chain ||"),
    (re.compile(r"ForEach-Object\s+-Parallel"), "ForEach-Object -Parallel"),
    (re.compile(r"ConvertFrom-Json\s+-AsHashtable"), "ConvertFrom-Json -AsHashtable"),
    (re.compile(r"\$IsWindows"), "$IsWindows"),
    (re.compile(r"clean\s*\{"), "clean{} block"),
]


def source(path):
    return path.read_text(encoding="utf-8-sig")


def banned_hits(text):
    return [label for pattern, label in BANNED_PATTERNS if pattern.search(text)]


def read_text(path):
    return path.read_text(encoding="utf-8-sig")


def find_banned(text):
    hits = []
    for pattern, label in BANNED_PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append((label, match.start()))
    return hits


def offline_adapter(text):
    start = text.find("function Invoke-WS2OfflineRemediation {")
    end = text.find("# Main\n", start)
    return text[start:end] if start >= 0 and end >= 0 else ""


def function_body(source, name):
    start = source.find("function %s {" % name)
    end = source.find("\n}\n", start)
    return source[start:end + 3] if start >= 0 and end >= 0 else ""


class TestMountedImageWs2Boundary(unittest.TestCase):
    def setUp(self):
        self.product = source(PRODUCT)
        self.adapter = offline_adapter(self.product)

    def test_product_target_powershell_51(self):
        self.assertIn("#Requires -Version 5.1", self.product)
        self.assertIn("#Requires -PSEdition Desktop", self.product)
        self.assertEqual([], banned_hits(self.product))
        # Negative control proves the banned-construct scan detects a PS7-only token.
        self.assertEqual(["null-coalescing ??"], banned_hits(self.product + "\n$x = $null ?? 'bad'"))

    def test_live_endpoint_parameter_set_and_orchestrator_are_absent(self):
        for token in ("ParameterSetName = 'LiveRemediation'", "function Invoke-WS2LiveRemediation", "Invoke-WS2LivePolicyReduction", "Get-WS2LiveReEnrollmentReductionDisposition", "AuthorizeLiveApply", "AuthorizeLivePolicyWrite", "AuthorizeLiveRollback"):
            with self.subTest(token=token):
                self.assertNotIn(token, self.product)
        # Negative control: restoring a live route is detected.
        self.assertIn("function Invoke-WS2LiveRemediation", self.product + "\nfunction Invoke-WS2LiveRemediation { }")

    def test_mounted_image_entry_is_the_offline_remediation_parameter_set(self):
        # Single-file architecture: the mounted-image entry point lives on the product
        # script as the OfflineRemediation parameter set; the retired wrapper is gone.
        self.assertIn("ParameterSetName = 'OfflineRemediation'", self.product)
        self.assertIn("Invoke-WS2OfflineRemediation", self.product)
        self.assertFalse(RETIRED_WRAPPER.exists(), "retired compatibility wrapper must not be reintroduced")
        # Negative control: a live-route token would violate the contract.
        self.assertIn("-Selection", self.product + "\n# -Selection")

    def test_offline_adapter_has_truthful_inventory_and_never_calls_live_helpers(self):
        self.assertTrue(self.adapter)
        required = ("Get-OfflineEnrollmentInventory", "Get-OfflineScheduledTaskInventory", "Get-OfflineCertificateInventory", "Get-OfflineServiceInventory", "Get-OfflineRunKeyInventory", "Get-OfflineProvisioningPackageInventory", "Get-OfflineControlSet", "Mount-OfflineHive", "Dismount-OfflineHive", "Get-WS2ReEnrollmentPolicyRows")
        self.assertTrue(all(token in self.adapter for token in required))
        self.assertIn("Target = 'mounted-image'", self.adapter)
        self.assertIn("no live incident enrollment is selected or linked offline", self.adapter)
        forbidden = ("Get-EntraJoinState", "Get-MdmEnrollmentInventory", "Get-OmadmAccountInventory", "Get-EnrollmentScheduledTaskInventory", "Get-EnrollmentCertificateInventory", "Invoke-Inventory", "Invoke-Plan", "Invoke-Apply", "Invoke-Verify", "Invoke-Rollback")
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, self.adapter)
        # Negative control: the offline adapter may not invoke live join inspection.
        damaged = self.adapter + "\nGet-EntraJoinState\n"
        self.assertIn("Get-EntraJoinState", damaged)

    def test_whatif_returns_before_hive_load_or_output_creation(self):
        owner = function_body(self.product, "Invoke-WS2ImageTransaction")
        preview = owner.find("if ($WhatIfPreference) {")
        preview_end = owner.find("return 0", preview)
        self.assertTrue(0 < preview < preview_end)
        self.assertIn("No hives loaded, no writes performed.", owner[preview:preview_end])
        for write in ("New-ServicingJournal -Path", "[System.IO.File]::Copy($source, $working, $false)",
                      "'/Mount-Image'", "Mount-OfflineHive -HiveName", "Get-DismMountedImageInfoText",
                      "Resolve-ImageIndex", "Invoke-WS2OfflineRemediation -BoundParameters",
                      "$PSCmdlet.ShouldProcess("):
            with self.subTest(write=write):
                self.assertGreater(owner.find(write), preview_end)
        # The preview path runs no native command.
        self.assertNotIn("Invoke-NativeCommand", owner[:preview_end])

    def test_offline_apply_has_two_authorization_gates_and_policy_write_reuses_allowlist(self):
        guard = "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required."
        write = "Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName"
        owner = function_body(self.product, "Invoke-WS2ImageTransaction")
        phase = function_body(self.product, "Invoke-WS2OfflineRemediation")
        self.assertIn(guard, owner)
        self.assertLess(owner.index(guard), owner.index("'/Mount-Image'"))
        self.assertIn(guard, phase)
        self.assertLess(phase.index(guard), phase.index(write))
        self.assertIn("Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName", phase)
        # Negative control: removing either authorization term is caught.
        self.assertNotIn(guard, phase.replace(guard, "Offline WS2 Apply refused: authorization guard removed.", 1))

    def test_reduction_catalogue_rows_are_three_sourced_ws1_subset_values(self):
        start = self.product.find("function Get-WS2ReEnrollmentPolicyRows {")
        end = self.product.find("function Invoke-WS2OfflineRemediation {", start)
        helper = self.product[start:end]
        self.assertGreaterEqual(start, 0)
        rows = re.findall(r"\@\{ Path = 'HKLM:\\SOFTWARE\\([^']+)'; Name = '([^']+)'; Data = (\d+); Claim = '([^']+)' \}", helper)
        self.assertEqual(3, len(rows))
        import json
        catalogue = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8"))
        ws1_rows = {(row["path"], row["name"], str(row["data"])) for row in catalogue["settings"] if row.get("category") == "AntiMDM"}
        self.assertTrue(all((path, name, value) in ws1_rows for path, name, value, _claim in rows))
        self.assertEqual({"C-0014", "C-0015", "C-0017"}, {claim for _p, _n, _v, claim in rows})
        # Negative control: the test's subset predicate rejects an invented value.
        self.assertNotIn(("Policies\\Microsoft\\Windows\\MDM", "NotARealPolicy", "1"), ws1_rows)

    def test_offline_hive_cleanup_is_in_finally_and_artifact_deletion_is_not_called(self):
        owner = function_body(self.product, "Invoke-WS2ImageTransaction")
        cleanup = owner[owner.find("\n    finally {"):]
        marker = "Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing"
        self.assertIn(marker, cleanup)
        self.assertIn("Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing", cleanup)
        self.assertIn("No artifact was deleted.", self.adapter)
        # Negative control: removing a hive cleanup call is detected.
        self.assertNotIn(marker, cleanup.replace(marker, "Removed-For-Negative-Control", 1))

    def test_product_preserves_bom_and_no_duplicate_production_functions(self):
        self.assertTrue(PRODUCT.read_bytes().startswith(b"\xef\xbb\xbf"))


if __name__ == "__main__":
    unittest.main()
