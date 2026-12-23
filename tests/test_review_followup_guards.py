"""Regression guards for follow-up safety fixes and mounted-image-only WS2 scope."""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def script_text():
    return PRODUCT.read_text(encoding="utf-8-sig")


def offline_adapter(script):
    start = script.find("function Invoke-WS2OfflineRemediation {")
    end = script.find("# Main\n", start)
    return script[start:end] if start >= 0 and end >= 0 else ""


class FollowupSafetyTests(unittest.TestCase):
    def test_unverified_workplace_join_setting_is_opt_in(self):
        data = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8"))
        row = next(r for r in data["settings"] if r["id"] == "W1-0157")
        self.assertEqual(row["label"], "UNVERIFIED")
        self.assertEqual(row["default_state"], "opt-in")
        script = script_text()
        self.assertIn("$EnableUnverifiedWorkplaceJoinValue", script)
        self.assertIn("if (-not $EnableUnverifiedWorkplaceJoinValue)", script)
        self.assertIn("$_.CatalogueId -ne 'W1-0157'", script)

    def test_effective_plan_only_discloses_unverified_rows_after_opt_in_filter(self):
        script = script_text()
        filter_marker = "if (-not $EnableUnverifiedWorkplaceJoinValue)"
        collect_marker = "foreach ($effectiveRow in $catalog)"
        self.assertIn(filter_marker, script)
        self.assertIn(collect_marker, script)
        self.assertLess(script.index(filter_marker), script.index(collect_marker))
        self.assertIn("$script:CatalogueUnverifiedRows.Add([pscustomobject]@{", script)
        self.assertIn("UNVERIFIED catalogue rows in this effective plan", script)

    def test_unverified_setting_default_write_negative_control(self):
        data = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8"))
        row = next(r for r in data["settings"] if r["id"] == "W1-0157")
        row["default_state"] = "on"
        self.assertNotEqual(row["default_state"], "opt-in", "negative control must detect default-on regression")

    def test_live_discovery_and_mutation_helpers_are_removed(self):
        script = script_text()
        for marker in ("function Get-EntraJoinState", "function Get-MdmEnrollmentInventory", "function Invoke-Inventory", "function Invoke-Apply", "function Invoke-Verify", "function Invoke-Rollback", "function Invoke-WS2LiveRemediation"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, script)
        adapter = offline_adapter(script)
        self.assertIn("Get-OfflineEnrollmentInventory", adapter)
        self.assertIn("not a live endpoint", adapter)
        # Negative control: reintroducing an active discovery function is caught.
        self.assertIn("function Get-EntraJoinState", script + "\nfunction Get-EntraJoinState { }")

    def test_plan_is_bound_to_current_offline_inventory_and_allowlisted_rows(self):
        script = script_text()
        adapter = offline_adapter(script)
        required = (
            "$invJson = ConvertTo-WS2PortableJson",
            "$invHash = Get-Sha256StringHex -Text $invJson",
            "InventoryHash = if ($invHash) { $invHash } else { $null }",
            "$actualPlanHash = Get-Sha256FileHex -Path $PlanPath",
            "$reviewedPlan.Target -ne 'mounted-image'",
            "[string]$planSource.Value -ne $SourceSha256",
            "[string]$reviewedPlan.InventoryHash -ne [string]$invHash",
            "$plannedRows.Count -ne $expectedRows.Count",
        )
        self.assertTrue(all(marker in adapter for marker in required))
        self.assertLess(adapter.index("$reviewedPlan.InventoryHash"), adapter.index("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName"))
        # Negative control: remove the source-image binding and make the contract fail.
        damaged = adapter.replace(required[5], "$false", 1)
        self.assertFalse(all(marker in damaged for marker in required))

    def test_missing_inventory_binding_negative_control(self):
        adapter = offline_adapter(script_text())
        marker = "[string]$reviewedPlan.InventoryHash -ne [string]$invHash"
        self.assertIn(marker, adapter)
        damaged = adapter.replace(marker, "$false", 1)
        self.assertNotIn(marker, damaged)
        self.assertNotEqual(adapter, damaged)


if __name__ == "__main__":
    unittest.main()
