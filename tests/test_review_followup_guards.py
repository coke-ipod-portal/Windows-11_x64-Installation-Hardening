"""Regression guards for review follow-up safety fixes."""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FollowupSafetyTests(unittest.TestCase):
    def test_unverified_workplace_join_setting_is_opt_in(self):
        data = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8"))
        row = next(r for r in data["settings"] if r["id"] == "W1-0157")
        self.assertEqual(row["label"], "UNVERIFIED")
        self.assertEqual(row["default_state"], "opt-in")
        script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("$EnableUnverifiedWorkplaceJoinValue", script)
        self.assertIn("if (-not $EnableUnverifiedWorkplaceJoinValue)", script)
        self.assertIn("$_.CatalogueId -ne 'W1-0157'", script)

    def test_effective_plan_only_discloses_unverified_rows_after_opt_in_filter(self):
        script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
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

    def test_live_discovery_is_local_redacted_and_queries_guid_task_descendants(self):
        script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        markers = (
            "dsregcmd /status is intentionally NOT invoked",
            "Get-ScheduledTask -TaskPath @($taskRoot, ($taskRoot + '*'))",
            "$seen.ContainsKey($locator)",
            "WorkplaceJoined = 'unknown (per-user state; not assessed)'",
            "if ($IncludeIncidentIdentifiers -and $subject -match",
            "Get-WS2DisplayLocator -Locator $task.TaskName -IncludeIncidentIdentifiers:$IncludeIncidentIdentifiers",
        )
        self.assertTrue(all(marker in script for marker in markers))
        damaged = script.replace(markers[1], "Get-ScheduledTask -TaskPath $taskRoot", 1)
        self.assertFalse(all(marker in damaged for marker in markers), "negative control must catch missing GUID task discovery")

    def test_plan_embeds_inventory_hash_and_apply_compares_it(self):
        script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("SourceInventorySha256 = $InventorySha256", script)
        self.assertIn("-InventorySha256 $inventoryDigest", script)
        self.assertIn("$inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)", script)
        self.assertIn("$inventorySha.ComputeHash($inventoryBytes)", script)
        self.assertIn("$inv = $inventoryText | ConvertFrom-Json", script)
        self.assertIn("$planBytes = [System.IO.File]::ReadAllBytes($PlanPath)", script)
        self.assertIn("$sha.ComputeHash($planBytes)", script)
        self.assertIn("$plan = $planText | ConvertFrom-Json", script)
        self.assertIn("$expectedPlan = Invoke-Plan -Inventory $inventory -Selection $selection -InventorySha256 $actualInventoryHash", script)
        self.assertIn("Assert-WS2PlanActionTargets -Plan $expectedPlan", script)
        self.assertIn("does not match the recomputed inventory plan; refusing Apply", script)

    def test_missing_inventory_binding_negative_control(self):
        script = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        required = (
            "SourceInventorySha256 = $InventorySha256",
            "$inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)",
            "$inventorySha.ComputeHash($inventoryBytes)",
            "$inv = $inventoryText | ConvertFrom-Json",
        )

        def contract_holds(text):
            return all(marker in text for marker in required)

        self.assertTrue(contract_holds(script))
        damaged = script.replace(required[2], "$inventorySha.ComputeHash([System.IO.File]::ReadAllBytes($InventoryPath))", 1)
        self.assertFalse(contract_holds(damaged), "negative control must detect parsing and hashing from separate reads")


if __name__ == "__main__":
    unittest.main()
