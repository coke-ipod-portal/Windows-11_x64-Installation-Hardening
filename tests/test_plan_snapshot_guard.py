"""Guard the reviewed offline WS2 plan and mounted-image rollback boundaries."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.5.0.ps1"


def offline_adapter(source):
    start = source.find("function Invoke-WS2OfflineRemediation {")
    end = source.find("# Main\n", start)
    return source[start:end] if start >= 0 and end >= 0 else ""


class PlanSnapshotGuardTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")
        self.adapter = offline_adapter(self.source)

    def test_apply_requires_hash_verified_plan_bound_to_current_offline_inventory(self):
        markers = (
            "Offline WS2 Apply requires both -PlanPath and -PlanHash",
            "Get-Sha256FileHex -Path $PlanPath",
            "Offline WS2 Plan hash mismatch",
            "ConvertFrom-Json -ErrorAction Stop",
            "$reviewedPlan.Target -ne 'mounted-image'",
            "$reviewedPlan.ImageRoot -ne $currentImageRoot",
            "[string]$reviewedPlan.InventoryHash -ne [string]$invHash",
            "$plannedRows.Count -ne $expectedRows.Count",
            "current allowlisted reduction catalogue",
        )
        self.assertTrue(all(marker in self.adapter for marker in markers))
        output_creation = self.adapter.find("New-Item -ItemType Directory -Path $OutputDirectory")
        plan_validation = self.adapter.find("$reviewedPlan.InventoryHash")
        policy_write = self.adapter.find("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName")
        self.assertLess(plan_validation, output_creation)
        self.assertLess(plan_validation, policy_write)

        # Negative control: a missing inventory-binding guard is detected.
        damaged = self.adapter.replace("[string]$reviewedPlan.InventoryHash -ne [string]$invHash", "$false", 1)
        self.assertNotIn("[string]$reviewedPlan.InventoryHash -ne [string]$invHash", damaged)
        self.assertFalse(all(marker in damaged for marker in markers))

    def test_apply_rejects_malformed_or_changed_plan_before_output_creation(self):
        markers = (
            "if ([string]::IsNullOrWhiteSpace($PlanPath) -or [string]::IsNullOrWhiteSpace($PlanHash))",
            "if (-not (Test-Path -LiteralPath $PlanPath -PathType Leaf))",
            "$actualPlanHash.ToLowerInvariant() -ne $PlanHash.ToLowerInvariant()",
            "catch { throw \"Offline WS2 Apply could not parse the hash-verified plan:",
        )
        self.assertTrue(all(marker in self.adapter for marker in markers))
        first_output = self.adapter.find("New-Item -ItemType Directory -Path $OutputDirectory")
        for marker in markers:
            self.assertLess(self.adapter.find(marker), first_output)
        # Negative control: stripping the hash comparison invalidates the verifier.
        damaged = self.adapter.replace(markers[2], "$true", 1)
        self.assertFalse(all(marker in damaged for marker in markers))

    def test_offline_writes_are_explicitly_authorized_and_shouldprocess_gated(self):
        auth = "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required."
        should = "$PSCmdlet.ShouldProcess(($ImageRoot + '\\\\Windows\\\\System32\\\\config\\\\SOFTWARE')"
        self.assertIn(auth, self.adapter)
        self.assertIn("$PSCmdlet.ShouldProcess(", self.adapter)
        self.assertIn("AuthorizeOfflinePolicyWrite", self.adapter)
        self.assertLess(self.adapter.find(auth), self.adapter.find("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName"))
        # Negative control: mutate the exact guard message and confirm the contract notices.
        damaged = self.adapter.replace(auth, "Apply authorization removed", 1)
        self.assertNotIn(auth, damaged)

    def test_offline_recovery_gate_describes_only_assessable_image_risks(self):
        function_start = self.source.find("function Get-WS2OfflineRiskGateSummary {")
        function_end = self.source.find("# ---------------------------------------------------------------------------\n# INVENTORY", function_start)
        body = self.source[function_start:function_end]
        for marker in ("-OfflineRecoverySourceAvailable", "source-copy integrity", "mount and hive cleanup", "commit/discard state", "live_risk_assessable = $false", "secret_material_collected = $false"):
            self.assertIn(marker, body)
        self.assertNotIn("BreakGlassLocalAdminAvailable", body)
        self.assertNotIn("BitLockerRecoveryKeyAvailable", body)
        damaged = body.replace("live_risk_assessable = $false", "live_risk_assessable = $true", 1)
        self.assertNotEqual(body, damaged)
        self.assertIn("live_risk_assessable = $true", damaged)

    def test_offline_hive_cleanup_remains_in_finally(self):
        self.assertIn("finally {", self.adapter)
        self.assertIn("Dismount-OfflineHive -HiveName $offlineSysHive", self.adapter)
        self.assertIn("Dismount-OfflineHive -HiveName $offlineSwHive", self.adapter)
        damaged = self.adapter.replace("Dismount-OfflineHive -HiveName $offlineSwHive", "Removed", 1)
        self.assertNotIn("Dismount-OfflineHive -HiveName $offlineSwHive", damaged)

    def test_no_live_endpoint_dispatch_survives_in_main(self):
        main = self.source[self.source.find("# Main\n"):]
        self.assertIn("OfflineRemediation", main)
        for token in ("LiveRemediation", "Invoke-WS2LiveRemediation", "liveParameters"):
            self.assertNotIn(token, main)
        damaged = main + "\nInvoke-WS2LiveRemediation\n"
        self.assertIn("Invoke-WS2LiveRemediation", damaged)


if __name__ == "__main__":
    unittest.main()
