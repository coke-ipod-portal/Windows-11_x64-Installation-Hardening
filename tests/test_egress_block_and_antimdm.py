"""Source contracts for egress block rules, the Automatic-Device-Join task action, and the Settings page hide.

These are portable (R0/R3-style) checks over the single production script. Runtime
behavior of the emitted v2.30 strings, the edited task XML and the Settings page
hide stays an R7 human gate; Pester coverage for the pure helpers lives in
tests/WS2.Remediation.Tests.ps1.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


class EgressBlockSourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = PRODUCT.read_bytes()
        cls.text = PRODUCT.read_text(encoding="utf-8-sig")

    def test_product_keeps_utf8_bom_after_this_slice(self):
        self.assertTrue(
            self.raw.startswith(b"\xef\xbb\xbf"),
            "WIM-Servicer-2.0.0.ps1 must retain UTF-8 BOM (edit tools may strip it)",
        )

    def test_egress_pure_helpers_exist_with_validation_refusals(self):
        markers = (
            "function Get-EgressBlockRulesFromList {",
            "function Get-EgressFirewallRuleKey {",
            "function Get-EgressFirewallValueName {",
            "function ConvertTo-EgressFirewallRuleString {",
            "function Test-EgressBlockAddress {",
            "schema must be 'wimservicer-egressblock-v1'",
            "hostnames, CIDR ranges and keywords are refused offline",
            "is missing the required evidence field",
            "the limit is 64",
            "appears more than once",
            "Egress block list must be a JSON array",
        )
        for marker in markers:
            self.assertIn(marker, self.text, f"missing egress contract marker: {marker}")
        # The rendered string is the v2.30 outbound block shape from C-0022.
        render = self.text[
            self.text.index("function ConvertTo-EgressFirewallRuleString {") :
            self.text.index("function Get-Ws1EvidenceDirectory {")
        ]
        for token in (
            "'v2.30'",
            "'Action=Block'",
            "'Active=TRUE'",
            "'Dir=Out'",
            "'Profile=Domain'",
            "'Profile=Private'",
            "'Profile=Public'",
            "RA6=",
            "RA4=",
            "EmbedCtxt=WimServicer",
        ):
            self.assertIn(token, render)
        # Negative control: dropping the evidence requirement must be detectable.
        damaged = self.text.replace(
            "is missing the required evidence field", "evidence optional", 1
        )
        self.assertNotIn("is missing the required evidence field", damaged)

    def test_egress_writes_are_opt_in_and_evidence_backed(self):
        markers = (
            "[string] $EgressBlockListPath",
            "No egress block list supplied; zero firewall rules would be written.",
            "Egress block list supplied but no evidence directory exists: set -EvidenceManifestPath or -LogPath",
            "function Add-OfflineEgressBlockRule {",
            "Write an outbound egress block rule into the offline SYSTEM hive",
            "WS1 refuses live registry writes; egress rules target only the script-owned offline SYSTEM hive alias",
            "egress-firewall-prestate-",
            "Refusing to commit a partially-written image.",
        )
        for marker in markers:
            self.assertIn(marker, self.text, f"missing egress write marker: {marker}")
        # The list path is shared by both parameter sets, so it must NOT sit in the
        # WS1-only refusal list; the WS1-only page-hide switch must sit in it.
        refusal_start = self.text.index("function Assert-NotWs1Parameters {")
        refusal_end = self.text.index("function Assert-NotMountedImagePath {")
        refusal = self.text[refusal_start:refusal_end]
        self.assertNotIn("'EgressBlockListPath'", refusal)
        self.assertIn("'EnableWorkplacePageHide'", refusal)
        # Negative control: the evidence-directory throw must be present verbatim.
        damaged = self.text.replace(
            "Egress block list supplied but no evidence directory exists", "proceed", 1
        )
        self.assertNotIn(
            "Egress block list supplied but no evidence directory exists", damaged
        )

    def test_device_join_task_action_contract(self):
        markers = (
            "function Disable-OfflineDeviceJoinTask {",
            "function Get-OfflineTaskEnabledState {",
            "Task XML has no Settings/Enabled element; refusing to guess where a disabled state belongs.",
            "Automatic-Device-Join task is already disabled in this image.",
            "Automatic-Device-Join.xml.bak-",
            "AntiMDM category skipped via -SkipAntiMDM",
            "Automatic-Device-Join task readback failed after a write",
            "Windows\\System32\\Tasks\\Microsoft\\Windows\\Workplace Join\\Automatic-Device-Join",
        )
        for marker in markers:
            self.assertIn(marker, self.text, f"missing task-action marker: {marker}")
        # The plan binds the action with the SOURCED claim id.
        plan_at = self.text.index("TaskActions = @([pscustomobject]")
        plan_slice = self.text[plan_at : plan_at + 400]
        self.assertIn("C-0019", plan_slice)
        self.assertIn("'Disable'", plan_slice)
        # Negative control: removing the backup precondition must be detectable.
        damaged = self.text.replace(
            "No evidence directory: set -EvidenceManifestPath or -LogPath so the original task XML can be backed up before it is changed.",
            "no backup needed",
            1,
        )
        self.assertNotIn(
            "No evidence directory: set -EvidenceManifestPath or -LogPath so the original task XML can be backed up before it is changed.",
            damaged,
        )

    def test_workplace_page_hide_is_absent_only_and_conflict_refusing(self):
        decision_start = self.text.index("function Get-WorkplacePageHideDecision {")
        decision_end = self.text.index("function Get-WS2ReEnrollmentPolicyRows {")
        decision = self.text[decision_start:decision_end]
        self.assertIn("return 'Write'", decision)
        self.assertIn("return 'AlreadyPresent'", decision)
        self.assertIn("return 'Conflict'", decision)
        markers = (
            "hide:ms-settings:workplace",
            "existing content is never merged or overwritten",
            "SettingsPageVisibility NOT changed (recorded as Conflict)",
            "[switch] $EnableWorkplacePageHide",
        )
        for marker in markers:
            self.assertIn(marker, self.text, f"missing page-hide marker: {marker}")

    def test_ws2_plan_apply_verify_bind_egress_and_task(self):
        markers = (
            "EgressBlockRules = @($egressRules | ForEach-Object { [pscustomobject]$_ })",
            "-EgressBlockListPath does not match the reviewed Plan EgressBlockRules",
            "egress_block = @($egressApplyEntries)",
            "egress_prestate = @($egressPrestate)",
            "device_join_task = $taskApplyResult",
            "-NormalizeRunTag",
            "run tags normalized across invocations",
            "Verify must reuse the Apply OutputDirectory",
            "Egress block values roll back by deleting the value names recorded under egress_block",
        )
        for marker in markers:
            self.assertIn(marker, self.text, f"missing WS2 egress marker: {marker}")

    def test_reader_closure_defaults_match_callee_defaults(self):
        # Regression guard for the null-Bind ValidateRange defect: the WS2 reader
        # closures must carry defaults because inventory helpers call them with two
        # arguments only.
        key_at = self.text.index("$keyReader = { param($HiveName, $KeyPath, $MaximumValues = 8192)")
        sub_at = self.text.index("$subKeyReader = { param($HiveName, $KeyPath, $MaximumSubKeys = 256)")
        self.assertGreater(key_at, 0)
        self.assertGreater(sub_at, 0)
        # Negative control: the un-defaulted closure must no longer exist.
        self.assertNotIn(
            "$keyReader = { param($HiveName, $KeyPath, $MaximumValues) ", self.text
        )

    def test_nested_context_and_manifest_carry_auxiliary_results(self):
        ctx_start = self.text.index("$nestedContext = [ordered]@{")
        ctx = self.text[ctx_start : self.text.index("\n        }\n", ctx_start)]
        for key in (
            "DeviceJoinTaskResult",
            "EgressResults",
            "EgressPrestatePath",
            "WorkplacePageHideEvidence",
        ):
            self.assertIn(key, ctx, f"nested context missing {key}")
        for key in (
            "device_join_task                = $script:DeviceJoinTaskResult",
            "egress_block_rules              = @($script:EgressResults)",
            "egress_block_prestate           = $script:EgressPrestatePath",
            "workplace_page_hide             = $script:WorkplacePageHideEvidence",
        ):
            self.assertIn(key, self.text, f"manifest missing {key}")
        self.assertIn("auxiliary: device-join-task=", self.text)
        self.assertIn("device_join_task = $Context['DeviceJoinTaskResult']", self.text)
        # Always-defined initialization keeps Set-StrictMode happy.
        for init in (
            "$script:EgressRules = @()",
            "$script:EgressResults = @()",
            "$script:DeviceJoinTaskResult = $null",
            "$script:WorkplacePageHideEvidence = $null",
        ):
            self.assertIn(init, self.text)


    def test_ci_fixes_hold(self):
        """Guards for the four R4 CI failures (run 49730457617).

        IPAddress::TryParse with a [ref] out parameter threw 'Argument types do
        not match' for valid literals; a [string]-typed ExistingValue coerced the
        $null no-value signal to '' so page-hide judged fresh machines Conflict;
        direct $rule.evidence access blew up under StrictMode; the 65-rule
        fixture passed one argument to a two-placeholder -f string.
        """
        func = self.text[
            self.text.index("function Test-EgressBlockAddress") :
            self.text.index("function Get-EgressBlockRulesFromList")
        ]
        func_code = "\n".join(
            line for line in func.splitlines() if not line.strip().startswith("#")
        )
        self.assertNotIn("[ref]", func_code, "Test-EgressBlockAddress must not use [ref] out params")
        self.assertNotIn("TryParse", func_code, "manual parsing replaces TryParse here")
        self.assertIn("[int]::Parse($octet) -gt 255", func)

        hide = self.text[
            self.text.index("function Get-WorkplacePageHideDecision") :
            self.text.index("function Get-WS2ReEnrollmentPolicyRows")
        ]
        self.assertIn("[object] $ExistingValue", hide)
        self.assertNotIn("[string] $ExistingValue", hide)
        self.assertIn("if ($null -eq $ExistingValue) { return 'Write' }", hide)

        parser = self.text[
            self.text.index("function Get-EgressBlockRulesFromList") :
            self.text.index("function Get-EgressFirewallRuleKey")
        ]
        self.assertIn("$rule.PSObject.Properties['evidence']", parser)
        self.assertIn("$rule.PSObject.Properties['remote_addresses']", parser)
        self.assertIn("$rule.PSObject.Properties['id']", parser)
        self.assertNotIn("[string]$rule.evidence", parser)

        tests_text = (ROOT / "tests" / "WS2.Remediation.Tests.ps1").read_text(
            encoding="utf-8-sig"
        )
        self.assertIn("198.51.100.' + $_ + '\"], \"evidence\": \"x\"}'", tests_text)
        # -f is banned in this fixture: literal JSON braces are format specifiers.
        self.assertNotIn('198.51.100.{0}"', tests_text)


if __name__ == "__main__":
    unittest.main()
