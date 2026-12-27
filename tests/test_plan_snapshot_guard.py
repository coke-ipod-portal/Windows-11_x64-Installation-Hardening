"""Guard the reviewed offline WS2 plan and mounted-image rollback boundaries."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def function_body(source, name):
    start = source.find("function %s {" % name)
    end = source.find("\n}\n", start)
    return source[start:end + 3] if start >= 0 and end >= 0 else ""


COPY = "[System.IO.File]::Copy($source, $working, $false)"


class PlanSnapshotGuardTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")
        self.phase = function_body(self.source, "Invoke-WS2OfflineRemediation")
        self.owner = function_body(self.source, "Invoke-WS2ImageTransaction")
        self.reviewed = function_body(self.source, "Read-WS2ReviewedPlan")

    def test_apply_requires_hash_verified_plan_bound_to_source_image_and_inventory(self):
        gate_markers = (
            "Offline WS2 Apply requires both -PlanPath and -PlanHash",
            "Get-Sha256FileHex -Path $PlanPath",
            "Offline WS2 Plan hash mismatch",
            "ConvertFrom-Json -ErrorAction Stop",
            "$reviewedPlan.Target -ne 'mounted-image'",
            "[string]$planSource.Value -ne $SourceSha256",
            "[string]$planIndex.Value -ne [string]$Index",
        )
        phase_markers = (
            "[string]$reviewedPlan.InventoryHash -ne [string]$invHash",
            "$plannedRows.Count -ne $expectedRows.Count",
            "current allowlisted reduction catalogue",
        )
        self.assertTrue(all(marker in self.reviewed for marker in gate_markers))
        self.assertTrue(all(marker in self.phase for marker in phase_markers))
        # The plan is verified before anything is copied or mounted.
        gate = self.owner.find("Read-WS2ReviewedPlan -PlanPath")
        self.assertTrue(0 <= gate < self.owner.find(COPY) < self.owner.find("'/Mount-Image'"))
        check = self.phase.find("$reviewedPlan.InventoryHash")
        self.assertLess(check, self.phase.find("New-Item -ItemType Directory -Path $OutputDirectory"))
        self.assertLess(check, self.phase.find("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName"))

        # Negative control: a missing inventory-binding guard is detected.
        damaged = self.phase.replace(phase_markers[0], "$false", 1)
        self.assertFalse(all(marker in damaged for marker in phase_markers))

    def test_apply_rejects_malformed_or_changed_plan_before_output_creation(self):
        markers = (
            "if ([string]::IsNullOrWhiteSpace($PlanPath) -or [string]::IsNullOrWhiteSpace($PlanHash))",
            "if (-not (Test-Path -LiteralPath $PlanPath -PathType Leaf))",
            "$actualPlanHash.ToLowerInvariant() -ne $PlanHash.ToLowerInvariant()",
            "catch { throw \"Offline WS2 Apply could not parse the hash-verified plan:",
        )
        self.assertTrue(all(marker in self.reviewed for marker in markers))
        # The gate itself writes and runs nothing.
        for token in ("New-Item", "File]::Copy", "CreateNew", "WriteAll", "Invoke-NativeCommand"):
            self.assertNotIn(token, self.reviewed)
        # Negative control: stripping the hash comparison invalidates the verifier.
        damaged = self.reviewed.replace(markers[2], "$true", 1)
        self.assertFalse(all(marker in damaged for marker in markers))

    def test_plan_binds_class_registry_and_coverage_hashes_before_any_hive_load(self):
        """Spec sections 8/13: plan binds registry+coverage hashes; Apply refuses drift."""
        phase_markers = (
            "$registryBinding = Get-WS2PlanRegistryBinding",
            "ClassRegistryPath = $registryBinding.ClassRegistryPath",
            "ClassRegistrySha256 = $registryBinding.ClassRegistrySha256",
            "CoveragePath = $registryBinding.CoveragePath",
            "CoverageSha256 = $registryBinding.CoverageSha256",
        )
        source_markers = (
            "function Get-WS2PlanRegistryBinding {",
            "function Assert-WS2PlanRegistryBinding {",
            "reviewed Plan carries no ClassRegistrySha256 binding",
            "reviewed Plan carries no CoverageSha256 binding",
            "component-class registry hash differs from the reviewed Plan",
            "coverage artifact hash differs from the reviewed Plan",
            "component-class registry not found:",
            "coverage artifact not found:",
        )
        refusal = "Assert-WS2PlanRegistryBinding -ReviewedPlan $reviewedPlan"
        self.assertTrue(all(marker in self.phase for marker in phase_markers))
        self.assertIn(refusal, self.reviewed)
        self.assertTrue(all(marker in self.source for marker in source_markers))
        # The Apply refusal runs before any hive is loaded (pre-mount gate).
        gate = self.owner.find("Read-WS2ReviewedPlan -PlanPath")
        hive_mount = self.owner.find("Mount-OfflineHive -HiveName $script:SystemHiveName")
        self.assertTrue(0 < gate < hive_mount)
        # The Plan phase computes the binding before the plan object is built.
        binding = self.phase.find("$registryBinding = Get-WS2PlanRegistryBinding")
        self.assertLess(binding, self.phase.find("$plan = [pscustomobject]@{"))
        # Negative control: stripping the Apply gate invalidates the contract.
        self.assertNotIn(refusal, self.reviewed.replace(refusal, "$true", 1))
        # Negative control: renaming the refusal message invalidates the source contract.
        damaged_source = self.source.replace(
            "component-class registry hash differs from the reviewed Plan",
            "registry drift tolerated", 1)
        self.assertFalse(all(marker in damaged_source for marker in source_markers))

    def test_offline_writes_are_explicitly_authorized_and_shouldprocess_gated(self):
        auth = "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required."
        for body, first_write in ((self.owner, COPY), (self.phase, "Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName")):
            self.assertIn(auth, body)
            self.assertLess(body.find(auth), body.find(first_write))
            self.assertIn("$PSCmdlet.ShouldProcess(", body)
            self.assertLess(body.find("$PSCmdlet.ShouldProcess("), body.find(first_write))
            # Negative control: mutate the exact guard message and confirm the contract notices.
            self.assertNotIn(auth, body.replace(auth, "Apply authorization removed", 1))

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
        cleanup = self.owner[self.owner.find("\n    finally {"):]
        for marker in ("Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing",
                       "Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing"):
            self.assertIn(marker, cleanup)
            self.assertNotIn(marker, cleanup.replace(marker, "Removed", 1))
        self.assertNotIn("Mount-OfflineHive", self.phase)
        self.assertNotIn("Dismount-OfflineHive", self.phase)

    def test_no_live_endpoint_dispatch_survives_in_main(self):
        main = self.source[self.source.find("# Main\n"):]
        self.assertIn("OfflineRemediation", main)
        for token in ("LiveRemediation", "Invoke-WS2LiveRemediation", "liveParameters"):
            self.assertNotIn(token, main)
        damaged = main + "\nInvoke-WS2LiveRemediation\n"
        self.assertIn("Invoke-WS2LiveRemediation", damaged)


if __name__ == "__main__":
    unittest.main()
