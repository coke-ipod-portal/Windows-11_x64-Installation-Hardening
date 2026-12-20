"""Regression guards for the review-driven hardening fixes.

These are portable source-contract checks; they do not execute PowerShell or
Windows APIs. Each guard asserts the safety-relevant marker in the canonical implementation;
compatibility shims are checked separately.
"""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.9.0.ps1"


def read(path):
    return path.read_text(encoding="utf-8-sig")


class ReviewFixGuards(unittest.TestCase):
    def test_offline_apply_requires_hash_verified_reviewed_plan(self):
        text = read(PRODUCT)
        for marker in ("Offline WS2 Apply requires both -PlanPath and -PlanHash", "$actualPlanHash", "Offline WS2 Plan hash mismatch", "$reviewedPlan.Target -ne 'mounted-image'", "$reviewedPlan.InventoryHash -ne [string]$invHash"):
            self.assertIn(marker, text)
        adapter = text[text.index("function Invoke-WS2OfflineRemediation {"):text.index("# Main\n")]
        self.assertLess(adapter.index("$reviewedPlan.InventoryHash"), adapter.index("New-Item -ItemType Directory -Path $OutputDirectory"))

    def test_live_regexe_apply_and_backup_surface_is_retired(self):
        text = read(PRODUCT)
        self.assertNotIn("function Backup-RegistryKey {", text)
        self.assertNotIn("function Invoke-Apply {", text)
        self.assertNotIn("function Invoke-WS2LiveRemediation {", text)
        self.assertIn("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName", text)

    def test_offline_tasks_are_inventory_only_and_not_re_registered(self):
        text = read(PRODUCT)
        adapter = text[text.index("function Invoke-WS2OfflineRemediation {"):text.index("# Main\n")]
        self.assertIn("Get-OfflineScheduledTaskInventory", adapter)
        self.assertNotIn("Register-ScheduledTask", text)
        self.assertNotIn("Start-ScheduledTask", text)
        self.assertNotIn("WriteAllText($xmlPath", text)

    def test_offline_rollback_is_discard_or_verified_copy_not_live_restore(self):
        text = read(PRODUCT)
        self.assertIn("WS2 offline Rollback: offline policy writes live only in the mounted image", text)
        self.assertIn("restore the verified working copy", text)
        self.assertNotIn("function Invoke-Rollback {", text)

    def test_discard_is_not_reported_as_an_applied_rollback(self):
        text = read(PRODUCT)
        self.assertIn("$rollbackStatus = if ($Discarded) { 'Discarded' }", text)
        self.assertNotIn("if ($Discarded) { 'Applied' }", text)
        self.assertIn("$script:CatalogueSelectedCount = $catalog.Count", text)
        self.assertIn("-ValuesSelected ([bool]($script:CatalogueSelectedCount -gt 0 -or $EnableUnverifiedWpbtValue))", text)
        self.assertIn("$expectedVerificationCount = $script:CatalogueSelectedCount", text)
        self.assertIn("if ($EnableUnverifiedWpbtValue) { $expectedVerificationCount++ }", text)
        self.assertIn("$script:VerifyPassed -ge $expectedVerificationCount", text)
        self.assertIn("$script:VerifyFailed -eq 0", text)
        self.assertIn("$script:OperationCompleted -and", text)
        self.assertIn("$_.CatalogueId -in @('W1-0080', 'W1-0081', 'W1-0146', 'W1-0157')", text)

    def test_appends_are_lf_only_and_bom_free(self):
        for path in (PRODUCT,):
            with self.subTest(source=path.name):
                text = read(path)
                self.assertIn("$Line + [char]10", text)
                self.assertNotIn("$Line + [Environment]::NewLine", text)

    def test_product_has_exactly_one_utf8_bom(self):
        """A duplicated UTF-8 BOM (EF BB BF twice) breaks the Windows
        PowerShell 5.1 parse in CI R1 while every startswith-BOM check
        still passes — guard the exact-once invariant."""
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(
            raw.count(b"\xef\xbb\xbf"), 1,
            "product must contain exactly one UTF-8 BOM")

    def test_non_windows_precondition_is_detected_before_identity_api(self):
        for path in (PRODUCT,):
            with self.subTest(source=path.name):
                text = read(path)
                self.assertIn("[System.Environment]::OSVersion.Platform", text)
                self.assertIn("[System.PlatformID]::Win32NT", text)

    def test_catalogue_loader_rejects_unsafe_targets(self):
        text = read(PRODUCT)
        self.assertIn("unsafe registry path", text)
        self.assertIn("targets unsupported hive", text)
        self.assertIn("non-integer REG_DWORD data", text)
        self.assertIn("non-string REG_SZ data", text)

    def test_adapter_schema_type_check_precedes_value_check(self):
        text = read(PRODUCT)
        type_check = text.index("Registry snapshot schema must be an integer")
        value_check = text.index("Unsupported registry snapshot schema")
        self.assertLess(type_check, value_check)
        self.assertNotIn("'Binary' { $value", text)
        self.assertNotIn("'MultiString' { $value", text)
        self.assertNotIn("'QWord' { $value", text)


    def test_catalogue_runtime_gate_counter_is_not_the_before_first_boot_counter(self):
        text = read(PRODUCT)
        self.assertIn("$script:CatalogueRowsWithRuntimeGate", text)
        self.assertIn("catalogue_rows_requiring_before_first_boot", text)
        self.assertNotIn("$script:CatalogueRowsRequiringRuntimeValidation", text)
        self.assertIn("if ($requiresFirstBoot) { $script:CatalogueRowsRequiringBeforeFirstBoot++ }", text)

    def test_runtime_gate_counter_is_recounted_after_skip_filters(self):
        # The manifest disclosure must describe the effective plan: recount the
        # runtime-gate counter from the filtered catalogue, after the -Skip*
        # filters, next to CatalogueSelectedCount (never trust pre-filter tallies).
        text = read(PRODUCT)
        recount = text.index("$script:CatalogueRowsWithRuntimeGate = $catalog.Count")
        store_filter = text.index("if ($SkipStoreAutoUpdate) {")
        selection = text.index("$script:CatalogueSelectedCount = $catalog.Count")
        self.assertGreater(recount, store_filter, "recount must follow the skip filters")
        self.assertGreater(selection, recount, "recount must sit beside the selection count")
        self.assertLess(recount, text.index("return $catalog", store_filter))

    def test_ws2_refuses_the_force_parameter_explicitly(self):
        # -Force is a WS1 compat-refusal switch (throws with guidance); WS2 must
        # refuse it with the same explicit WS1-directed message as other WS1 params.
        text = read(PRODUCT)
        start = text.index("function Assert-NotWs1Parameters")
        segment = text[start:start + 2500]
        self.assertIn("'Force'", segment)


    def test_status_log_delegates_to_the_lf_only_append_helper(self):
        text = read(PRODUCT)
        self.assertIn("Add-FileLine -Path $script:LogPathResolved -Line $line", text)
        self.assertNotIn("Add-Content -LiteralPath $script:LogPathResolved", text)


    def test_servicer_hash_delegates_to_the_shared_implementation(self):
        text = read(PRODUCT)
        self.assertIn("return (Get-FileHashSha256Hex -Path $Path)", text)
        # The duplicated stream/crypto block must not be reintroduced.
        start = text.index("function Get-ServicerFileHash {")
        end = text.index("function Test-WimContainer {", start)
        body = text[start:end]
        self.assertNotIn("[System.IO.File]::Open", body)
        self.assertNotIn("ComputeHash", body)

    def test_ws1_manifest_and_offline_reports_use_utf8_without_bom(self):
        text = read(PRODUCT)
        self.assertIn("New-Object System.Text.UTF8Encoding($false)", text)
        self.assertIn("Write-EvidenceManifest -ManifestPath", text)
        self.assertIn("ws2-offline-inventory.json", text)
        self.assertNotIn("WriteAllText($reportPath", text)

    def test_manifest_write_uses_a_complete_temp_file(self):
        text = read(PRODUCT)
        self.assertIn(".tmp-", text)
        self.assertIn("[System.IO.File]::Replace($tempPath, $ManifestPath, [NullString]::Value)", text)
        self.assertNotIn("[System.IO.File]::Replace($tempPath, $ManifestPath, $null)", text)
        self.assertIn("mid-write failure", text)

    def test_workflow_guard_rejects_with_only_steps(self):
        text = read(ROOT / "tests" / "test_workflow_structure.py")
        self.assertNotIn('"with:"', text)
        workflow = read(ROOT / ".github" / "workflows" / "windows-powershell51-parse.yml")
        self.assertNotIn("tools/turn_check.py --fast", workflow)

    def test_ci_status_table_tracks_current_run_and_preserves_historical_correction(self):
        readme = read(ROOT / "README.md")
        self.assertIn("current-branch Windows CI runs 50556743855 + 50556746643", readme)
        self.assertIn("head `18323f1`", readme)
        self.assertIn("commit `f7300e7` passed current-branch CI", readme)
        self.assertIn("Future changes still require their own check", readme)
        # Drift control: superseded run/commit evidence must leave the rung
        # table when the current-run pointers move (history lives in state/).
        for stale in (
            "b4a6bff", "50322166045", "50322187519",
            "49537740759", "49539069381", "ac84538", "6f72270",
            "49907475922", "49907491429", "54e2c8e",
            "d727657", "49906694216", "49906713984",
            "49924859910", "49924877161", "ecb27c0",
            "49937577034", "49937650422", "43055d4",
            "49938132505", "49938142227", "ba4eb0a",
            "85847b1", "49998507445", "49998514518",
            "41f771d", "50011306787", "50011312992",
            "9b392df", "50036728609", "50036739277",
            "be1ae5c", "50123488352", "50123501454",
            "0ca33c9", "50084335636", "50085231368",
            "826cad5", "50138944168", "50138956024",
            "46bd2ee", "50154624253", "50154704629",
            "a23da35", "50258745557", "50258749364",
            "6726b8b", "50254745933", "50254752231",
            "76ac40d", "50125454181", "50125466178",
            "7973e59", "50431419805", "50431455415",
            "11767a6", "50444191288", "50444194846",
            "68eb809", "50447279429", "50447283918",
            "2c9dace", "50452866824", "50452868929",
            "8cba620", "50456618803", "50456621834",
            "384a005", "50462549955", "50462552966",
            "3e2bc3e", "50467595765", "50467599315",
            "d15a725", "50489121717", "50489126036",
            "0ada590", "50498033703", "50498037787",
            "d355e96", "50499706236", "50499711967",
        ):
            self.assertNotIn(stale, readme, "superseded CI evidence still in README: " + stale)
        claims = read(ROOT / "state" / "CLAIMS.csv")
        self.assertIn("T112-CI-GREEN-CORRECTION", claims)
        self.assertIn("not on the current branch", claims)
        self.assertIn("T115-CURRENT-BRANCH-CI", claims)

    def test_ci_pointer_in_readme_matches_handoff(self):
        """The README rung table and the HANDOFF CI-at-head line must cite the
        same head SHA and run-ID pair (co-update guard; the recurring
        rung-table staleness class)."""
        readme = read(ROOT / "README.md")
        handoff = read(ROOT / "state" / "HANDOFF.md")
        h = re.search(r"CI at head: `(\w+)` runs `(\d+)` \+ `(\d+)`", handoff)
        r = re.search(r"current-branch Windows CI runs (\d+) \+ (\d+)", readme)
        rs = re.search(r"commit `(\w+)` passed current-branch CI", readme)
        self.assertIsNotNone(h, "HANDOFF CI-at-head line missing or malformed")
        self.assertIsNotNone(r, "README rung current-run pointer missing")
        self.assertIsNotNone(rs, "README R6 current-commit pointer missing")
        self.assertEqual((r.group(1), r.group(2)), (h.group(2), h.group(3)),
                         "README rung runs pair differs from HANDOFF CI-at-head pair")
        self.assertEqual(rs.group(1), h.group(1),
                         "README R6 commit differs from HANDOFF CI-at-head commit")
        # Negative control: a mutated README pointer must be flagged by the
        # same predicate.
        mutated = readme.replace(r.group(0), r.group(0).replace(r.group(1), "00000000000", 1), 1)
        m = re.search(r"current-branch Windows CI runs (\d+) \+ (\d+)", mutated)
        h2 = re.search(r"CI at head: `(\w+)` runs `(\d+)` \+ `(\d+)`", handoff)
        self.assertNotEqual((m.group(1), m.group(2)), (h2.group(2), h2.group(3)))

    def test_readme_test_count_matches_discovery(self):
        """README count-drift family (3 prior ledger occurrences, fp 0fbc8d2ef6f9).

        The README R0 'RUN - N tests pass' figure must equal real discovery. This
        promotes enforcement from the optimizer's held-out docs-readme-test-count
        task into the core suite that CI portable-tests runs on every push. The
        nested discovery sets CRSI_EVAL_NESTED=1 so this test and the optimizer
        end-to-end test skip their own subprocesses (no recursion).
        """
        if os.environ.get("CRSI_EVAL_NESTED") == "1":
            return
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        documented = re.search(r"RUN — (\d+) tests pass", readme)
        self.assertIsNotNone(documented, "README R0 row must document a test count")
        env = {**os.environ, "CRSI_EVAL_NESTED": "1"}
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
            cwd=ROOT, env=env, text=True, capture_output=True, timeout=300,
        )
        ran = re.search(r"Ran (\d+) tests?", proc.stderr + proc.stdout)
        self.assertIsNotNone(ran, "nested discovery must report a test count")
        self.assertEqual(
            int(documented.group(1)), int(ran.group(1)),
            f"README claims {documented.group(1)} tests; discovery ran {ran.group(1)}",
        )

    def test_active_state_references_use_the_current_branch(self):
        handoff = read(ROOT / "state" / "HANDOFF.md")
        blockers = read(ROOT / "state" / "BLOCKERS.md")
        self.assertIn("arena/5887f3e7-windows-11-x64-installation-ha", handoff)
        self.assertIn("arena/5887f3e7-windows-11-x64-installation-ha", blockers)
        # Negative controls: superseded branch names must leave active state.
        for stale in (
            "arena/d5451532-windows-11-x64-installation-ha",
            "arena/e7f94b1b-windows-11-x64-installation-ha",
            "arena/303c6ee7-windows-11-x64-installation-ha",
            "arena/9db1fc72-windows-11-x64-installation-ha",
            "arena/98045f4a-windows-11-x64-installation-ha",
            "arena/c8ee6ee3-windows-11-x64-installation-ha",
            "arena/5576eaa1-windows-11-x64-installation-ha",
        ):
            self.assertNotIn(stale, handoff)
            self.assertNotIn(stale, blockers)

    def test_state_digest_open_pr_matches_handoff(self):
        """The overwrite-each-turn STATE digest must claim the same OPEN PR as
        HANDOFF (stale-digest guard, mutation negative control inside)."""
        handoff = read(ROOT / "state" / "HANDOFF.md")
        state = read(ROOT / "state" / "STATE.md")
        match = re.search(r"## Current slice.*?(?=\n## |\Z)", state, re.S)
        self.assertIsNotNone(match, "STATE.md current-slice section missing")
        current = match.group(0)
        state_open = re.findall(r"PR #(\d+) OPEN", current)
        handoff_open = re.findall(r"PR #(\d+) OPEN", handoff)
        self.assertEqual(
            state_open, handoff_open,
            "STATE.md current digest and HANDOFF disagree about the OPEN PR "
            "(stale digest: refresh the state/STATE.md current-slice section)",
        )
        # Negative control: a digest claiming a different OPEN PR must be flagged.
        if handoff_open:
            mutated = current.replace("PR #%s OPEN" % handoff_open[0], "PR #999 OPEN", 1)
        else:
            mutated = current.replace("## Current slice", "## Current slice\n- PR #999 OPEN", 1)
        self.assertNotEqual(re.findall(r"PR #(\d+) OPEN", mutated), handoff_open)

    def test_handoff_readiness_claim_matches_queue(self):
        """Spec 21: 'no finishable non-blocked item remains' in HANDOFF must be
        true of QUEUE (mutation negative control: an injected active item must
        be flagged by the same predicate)."""
        handoff = read(ROOT / "state" / "HANDOFF.md")
        queue = json.loads(read(ROOT / "state" / "QUEUE.json"))
        items = queue if isinstance(queue, list) else queue.get("items", queue.get("queue", []))

        def finishable(rows):
            return [i.get("id", "?") for i in rows if i.get("status") != "blocked"]

        if "No finishable non-blocked item remains" in handoff:
            active = finishable(items)
            self.assertEqual(
                active, [],
                "HANDOFF claims no finishable item remains but QUEUE has: %s" % active,
            )
        # Negative control: the detector must flag an injected non-blocked item.
        self.assertEqual(finishable(items + [{"id": "injected", "status": "in_progress"}]),
                         ["injected"])

    def test_certificate_provenance_no_longer_points_at_missing_document(self):
        text = read(PRODUCT)
        self.assertNotIn("docs/certificate-inventory.md", text)
        self.assertIn("docs/offline-inventory-coverage.md", text)
        self.assertIn("LOCAL-G3-INVENTORY-SCOPE-021", text)


if __name__ == "__main__":
    unittest.main()
