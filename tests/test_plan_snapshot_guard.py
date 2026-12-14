"""Ensure WS2 verifies and consumes the same serialized authorization plan bytes."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PlanSnapshotGuardTests(unittest.TestCase):
    def test_apply_recomputes_and_compares_plan_actions_before_output_creation(self):
        for source_path in (ROOT / "WIM-Servicer-0.1.0.ps1",):
            with self.subTest(source=source_path.name):
                source = source_path.read_text(encoding="utf-8-sig")
                helper_start = source.find("function Get-WS2ValidatedApplyPlan {")
                helper_end = source.find("function Backup-RegistryKey {", helper_start)
                preflight = source.find("$script:ValidatedApplyPlan = Get-WS2ValidatedApplyPlan")
                output_resolution = source.find("# Resolve output / log paths.")
                required = (
                    "$planBytes = [System.IO.File]::ReadAllBytes($PlanPath)",
                    "$inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)",
                    "$expectedPlan = Invoke-Plan -Inventory $inventory -Selection $selection -InventorySha256 $actualInventoryHash",
                    "$expectedAction[$name]",
                    "does not match the recomputed inventory plan; refusing Apply",
                )
                self.assertGreaterEqual(helper_start, 0)
                helper = source[helper_start:helper_end]
                self.assertTrue(all(marker in helper for marker in required))
                self.assertGreaterEqual(preflight, 0)
                self.assertLess(preflight, output_resolution)
                self.assertIn("$plan = $script:ValidatedApplyPlan", source)
                target_guard_start = source.find("function Assert-WS2PlanActionTargets {")
                target_guard_end = source.find("function Get-WS2ValidatedApplyPlan {", target_guard_start)
                target_guard = source[target_guard_start:target_guard_end]
                for marker in (
                    "'MdmEnrollment'", "'MdmEnrollmentStatus'", "'OmadmAccount'",
                    "'Certificate'", "'PushedPolicyProvider'",
                    "'EnrollmentScheduledTask' {",
                    "scheduled-task rollback has not been validated; no task will be unregistered",
                    "'ManagementAgent' {",
                    "service rollback is not implemented; no management service will be stopped or disabled",
                    "Apply refused unsupported WS2 action/target pair",
                    "Assert-WS2PlanActionTargets -Plan $Plan",
                ):
                    self.assertIn(marker, source)
                self.assertGreaterEqual(target_guard_start, 0)
                self.assertGreaterEqual(target_guard_end, 0)

                def contract_holds(text):
                    h_start = text.find("function Get-WS2ValidatedApplyPlan {")
                    h_end = text.find("function Backup-RegistryKey {", h_start)
                    helper_text = text[h_start:h_end]
                    pre = text.find("$script:ValidatedApplyPlan = Get-WS2ValidatedApplyPlan")
                    resolve = text.find("# Resolve output / log paths.")
                    return all(marker in helper_text for marker in required) and 0 <= pre < resolve

                self.assertTrue(contract_holds(source))
                damaged = source.replace(required[2], "$expectedPlan = $plan", 1)
                self.assertFalse(contract_holds(damaged), "negative control must detect removal of canonical action recomputation")

    def test_preflight_errors_map_exit_codes_before_any_output_creation(self):
        for source_path in (ROOT / "WIM-Servicer-0.1.0.ps1",):
            with self.subTest(source=source_path.name):
                source = source_path.read_text(encoding="utf-8-sig")
                start = source.find("if ($Phase -eq 'Apply') {\n    try {\n        $script:ValidatedApplyPlan")
                end = source.find("# -WhatIf performs no log", start)
                block = source[start:end]
                required = (
                    "catch {",
                    "$preflightCode = $ExitCode.ApplyFailed",
                    "*Plan hash mismatch*",
                    "$preflightCode = $ExitCode.PlanHashMismatch",
                    "Write-Error -Message $preflightMessage -ErrorAction Continue",
                    "exit $preflightCode",
                )
                resolve = source.find("# Resolve output / log paths.")
                self.assertGreaterEqual(start, 0)
                self.assertTrue(all(marker in block for marker in required))
                self.assertLess(end, resolve)
                damaged = block.replace("*Plan hash mismatch*", "*removed marker*")
                self.assertFalse(all(marker in damaged for marker in required), "negative control must detect lost plan-hash exit mapping")

    def test_rollback_uses_only_recorded_hash_verified_backups(self):
        for source_path in (ROOT / "WIM-Servicer-0.1.0.ps1",):
            with self.subTest(source=source_path.name):
                source = source_path.read_text(encoding="utf-8-sig")
                start = source.find("function Invoke-Rollback {")
                end = source.find("function Get-WS2LivePolicyRows", start)
                body = source[start:end]
                required = (
                    "$applyResultsPath = Join-Path $OutputDirectory 'apply-results.json'",
                    "apply-results.json is missing and no policy-reduction.json exists; backup files will not be imported by directory scan",
                    "foreach ($result in @($applyResults.Results))",
                    "[System.IO.Path]::GetFullPath([string]$result.Backup)",
                    "$actualBackupHash -ne ([string]$result.BackupSha256).ToLowerInvariant()",
                    "$result.PSObject.Properties.Name -notcontains 'Locator'",
                    "Recorded backup SHA-256 mismatch; refusing restore.",
                )
                self.assertTrue(all(marker in body for marker in required))
                self.assertNotIn("Get-ChildItem -LiteralPath $backupDir -Filter 'reg-*.reg'", body)
                damaged = body.replace(required[4], "$false", 1)
                self.assertFalse(all(marker in damaged for marker in required), "negative control must catch removal of backup hash check")

    def test_rollback_rejects_mismatched_registry_target_and_preview_reads_nothing(self):
        source = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        markers = (
            "Rollback refused: registry backup contains an unrelated target.",
            "Rollback refused: registry backup contains an unsupported or deletion target.",
            "$target = $header.Groups[1].Value.Trim()",
            r"^[ \t]*\[",
            r"\][ \t]*\r?$",
            "Rollback refused: registry backup target does not match recorded native target.",
            "Rollback refused: registry backup target does not match the action locator.",
            "if ($WhatIfPreference) { Write-Host 'WS2 preview Rollback: no backup evidence was read or written.'; return",
        )
        self.assertTrue(all(marker in source for marker in markers))
        damaged = source.replace(markers[1], "target check removed", 1)
        self.assertFalse(all(marker in damaged for marker in markers), "negative control must catch missing registry target binding")

    def test_registry_backup_headers_accept_crlf_and_lf(self):
        source = (ROOT / 'WIM-Servicer-0.1.0.ps1').read_text(encoding='utf-8-sig')
        match = re.search(r"\$headers = \[regex\]::Matches\(\$content, '([^']+)'\)", source)
        self.assertIsNotNone(match)
        pattern = match.group(1)
        # Python and .NET both place multiline $ before LF, leaving CR in CRLF.
        for newline in ('\r\n', '\n'):
            with self.subTest(newline=repr(newline)):
                fixture = 'Windows Registry Editor Version 5.00' + newline + newline + '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example]' + newline
                self.assertEqual([m.group(1) for m in re.finditer(pattern, fixture)], ['HKEY_LOCAL_MACHINE\\SOFTWARE\\Example'])
        fixture = '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example]\r\n  [-HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Child]  \r\n'
        self.assertEqual([m.group(1) for m in re.finditer(pattern, fixture)],
                         ['HKEY_LOCAL_MACHINE\\SOFTWARE\\Example', '-HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Child'])
        broken = pattern.replace(r'\r?', '')
        self.assertEqual(list(re.finditer(broken, '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example]\r\n')), [])

    def test_unvalidated_task_and_service_actions_are_planned_as_retained(self):
        for source_path in (ROOT / "WIM-Servicer-0.1.0.ps1",):
            with self.subTest(source=source_path.name):
                source = source_path.read_text(encoding="utf-8-sig")
                guard = "if ($artifact.Category -eq 'EnrollmentScheduledTask' -or $artifact.Category -eq 'ManagementAgent') {"
                retain = "Decision = 'retain'"
                reason = "Apply is blocked until this artifact type has a validated, durable rollback path."
                remove_marker = "Action = $artifact.ProposedAction"

                def contract_holds(text):
                    start = text.find("function Invoke-Plan {")
                    end = text.find("function Assert-WS2PlanActionTargets {", start)
                    body = text[start:end]
                    return (guard in body and retain in body and reason in body and
                            body.find(guard) < body.find(remove_marker))

                self.assertTrue(contract_holds(source))
                damaged = source.replace(guard, "if ($false) {", 1)
                self.assertFalse(contract_holds(damaged), "negative control must catch removal of retained disposition")

    def test_unsupported_apply_action_is_not_reported_as_success(self):
        for source_path in (ROOT / "WIM-Servicer-0.1.0.ps1",):
            with self.subTest(source=source_path.name):
                source = source_path.read_text(encoding="utf-8-sig")
                required = (
                    "Outcome = 'unsupported-action'",
                    "$completedOutcome = [string]$completedAction.Outcome",
                    "outcome = $completedOutcome",
                    "-or $_.Outcome -eq 'unsupported-action'",
                )

                def contract_holds(text):
                    return all(marker in text for marker in required)

                self.assertTrue(contract_holds(source))
                damaged = source.replace(required[3], "-or $false", 1)
                self.assertFalse(contract_holds(damaged), "negative control must catch unsupported actions omitted from Apply failure tally")

    def test_apply_hashes_and_parses_identical_plan_snapshot(self):
        source = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8-sig")
        markers = (
            "$planBytes = [System.IO.File]::ReadAllBytes($PlanPath)",
            "$sha.ComputeHash($planBytes)",
            "$plan = $planText | ConvertFrom-Json",
            "[object] $Inventory,",
            "[object] $Plan,",
            "[object] $FreshInventory",
        )

        def valid(text):
            return all(marker in text for marker in markers)

        self.assertTrue(valid(source))
        damaged = source.replace(markers[1], "$planSha.ComputeHash([System.IO.File]::ReadAllBytes($PlanPath))", 1)
        self.assertFalse(valid(damaged), "negative control must detect separate reads for hash and plan parse")


if __name__ == "__main__":
    unittest.main()
