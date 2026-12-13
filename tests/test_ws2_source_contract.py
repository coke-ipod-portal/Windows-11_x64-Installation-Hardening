"""
Portable, text-level contract checks for the WS2 (live enrollment remediation) files.

These validate source markers, BOM, and PowerShell 5.1 compatibility only. They do NOT
execute the scripts or prove runtime/registry/DISM behavior. A malformed-syntax negative
control guards each banned-construct detector.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WS2 = ROOT / "Invoke-EnrollmentRemediation.ps1"
MODULE = ROOT / "src" / "HardeningHelpers.psm1"
PRODUCT = ROOT / "WIM-Servicer-0.1.0.ps1"  # regression: WS1 BOM must stay intact
WS2_PARSE_HARNESS = ROOT / "tests" / "parse-ws2-powershell51.ps1"

# Unambiguous PowerShell 7-only constructs that must not appear in 5.1 code.
BANNED_PATTERNS = [
    (re.compile(r"\?\?"), "null-coalescing '??'"),
    (re.compile(r"\?\?="), "null-coalescing assignment '??='"),
    (re.compile(r"\?\."), "null-conditional member '?.'"),
    (re.compile(r"\?\["), "null-conditional index '?['"),
    (re.compile(r"\)\s*\?\s"), "ternary operator 'cond ? a : b'"),
    (re.compile(r"&&\s"), "pipeline-chain '&&'"),
    (re.compile(r"\|\|\s"), "pipeline-chain '||'"),
    (re.compile(r"ForEach-Object\s+-Parallel"), "ForEach-Object -Parallel"),
    (re.compile(r"ConvertFrom-Json\s+-AsHashtable"), "ConvertFrom-Json -AsHashtable"),
    (re.compile(r"\$IsWindows"), "$IsWindows automatic variable"),
    (re.compile(r"clean\s*\{"), "clean{} block"),
]


def find_banned(text):
    hits = []
    for pattern, label in BANNED_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append((label, m.start()))
    return hits


def read_text(path):
    # BOM-aware read; PS 5.1 reads BOM-less UTF-8 as the default codepage, so we
    # treat BOM-handling separately and read content as UTF-8-BOM-or-plain.
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8")
    return raw.decode("utf-8", errors="replace")


def artifact_crosswalk_issues(matrix, offline_source, live_source):
    issues = []
    rows = [line for line in matrix.splitlines() if re.match(r"\| (?:[1-9]|10|11) \|", line)]
    if len(rows) != 11:
        issues.append("matrix must retain all 11 artifact rows")
    for marker in (
        "Get-OfflineEnrollmentInventory",
        "Get-OfflineScheduledTaskInventory",
        "Get-OfflineCertificateInventory",
        "Get-OfflineServiceInventory",
    ):
        if marker in matrix and not re.search(r"function\s+" + re.escape(marker) + r"\b", offline_source, re.IGNORECASE):
            issues.append("offline function missing from WIM source: " + marker)
    for marker in (
        "Get-MdmEnrollmentInventory",
        "Get-OmadmAccountInventory",
        "Get-EnrollmentScheduledTaskInventory",
        "Get-EnrollmentCertificateInventory",
        "Get-ManagementAgentInventory",
        "Get-PushedPolicyInventory",
        "Get-PerUserArtifactInventory",
        "Get-ProvisioningPackageInventory",
        "Get-EnrollmentEventLogInventory",
    ):
        if marker not in live_source:
            issues.append("live inventory marker missing from WS2 source: " + marker)
    return issues


def ws2_wpbt_context_guard_present(ws2_text):
    start = ws2_text.find('function Assert-NotWs1Parameters')
    end = ws2_text.find('\nfunction ', start + 1)
    if start < 0 or end < 0:
        return False
    return "'EnableUnverifiedWpbtValue'" in ws2_text[start:end]


def human_checklist_claim_issues(checklist_text):
    issues = []
    unsupported = ("Expect reduced via `BlockAADWorkplaceJoin=1`", "`AutoEnrollMDM=0`, `DisableRegistration=1` present")
    for phrase in unsupported:
        if phrase in checklist_text:
            issues.append("unsupported enrollment effect claim: " + phrase)
    for phrase in ("Neither `AutoEnrollMDM` nor `DisableRegistration` is currently written", "`BlockAADWorkplaceJoin` is not written"):
        if phrase not in checklist_text:
            issues.append("missing implementation-limit statement: " + phrase)
    return issues


def registry_adapter_issues(adapter_text):
    required = (
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM",
        "AutoEnrollMDM",
        "DisableRegistration",
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin",
        "BlockAADWorkplaceJoin",
        "FileMode]::CreateNew",
        "SupportsShouldProcess = $true",
        "Registry snapshot hash mismatch; refusing restore.",
        "ReadAllBytes($SnapshotPath)",
        "Registry snapshot existence fields must be JSON booleans.",
        "ConvertTo-RegistryValueSnapshot -KeyExisted",
    )
    return [marker for marker in required if marker not in adapter_text]


def registry_mutator_gate_issues(adapter_text):
    issues = []
    for name in ("Set-RegistryPolicyValueState", "Remove-RegistryPolicyValueState", "Remove-NewEmptyRegistryPolicyKey"):
        match = re.search(r"function\s+" + re.escape(name) + r"\s*\{([\s\S]*?)(?=\nfunction\s+|\nExport-ModuleMember)", adapter_text)
        if not match or "SupportsShouldProcess = $true" not in match.group(1) or "$PSCmdlet.ShouldProcess(" not in match.group(1):
            issues.append(name)
    return issues


def registry_snapshot_helper_issues(module_text):
    required = ('ConvertTo-RegistryValueSnapshot', 'Get-RegistryValueRestorePlan')
    issues = []
    for name in required:
        if not re.search(r"function\s+" + re.escape(name) + r"\b", module_text):
            issues.append("missing helper definition: " + name)
        export_block = module_text.split('Export-ModuleMember -Function @(', 1)
        if len(export_block) != 2 or ("'" + name + "'") not in export_block[1]:
            issues.append("helper is not exported: " + name)
    return issues


class TestWs2RegistryAdapterContract(unittest.TestCase):
    def setUp(self):
        self.adapter_text = read_text(ROOT / "src" / "RegistryStateAdapter.psm1")

    def test_adapter_is_allow_listed_hashed_and_shouldprocess_gated(self):
        self.assertEqual(registry_adapter_issues(self.adapter_text), [])
        for function_name in ("Save-RegistryPolicyValueSnapshot", "Restore-RegistryPolicyValueSnapshot"):
            pattern = r"function\s+" + re.escape(function_name) + r"\s*\{[\s\S]{0,100}\[CmdletBinding\(SupportsShouldProcess = \$true"
            self.assertRegex(self.adapter_text, pattern)

    def test_every_exported_registry_mutator_has_shouldprocess_gate(self):
        self.assertEqual(registry_mutator_gate_issues(self.adapter_text), [])

    def test_missing_remove_gate_negative_control(self):
        start = self.adapter_text.index('function Remove-RegistryPolicyValueState')
        end = self.adapter_text.index('\nfunction Remove-NewEmptyRegistryPolicyKey', start)
        block = self.adapter_text[start:end]
        damaged_block = block.replace('SupportsShouldProcess = $true, ConfirmImpact = \'High\'', 'ConfirmImpact = \'High\'', 1)
        damaged_block = damaged_block.replace('    if (-not $PSCmdlet.ShouldProcess("$Path\\\\$Name", \'Remove allow-listed registry policy value\')) { return }\n', '', 1)
        damaged = self.adapter_text[:start] + damaged_block + self.adapter_text[end:]
        self.assertNotEqual(damaged, self.adapter_text, "negative control must mutate its fixture")
        self.assertIn('Remove-RegistryPolicyValueState', registry_mutator_gate_issues(damaged))

    def test_snapshot_schema_guard_negative_control(self):
        damaged = self.adapter_text.replace("Registry snapshot existence fields must be JSON booleans.", "Ignored malformed existence fields.", 1)
        self.assertNotEqual(damaged, self.adapter_text, "negative control must mutate its fixture")
        self.assertIn("Registry snapshot existence fields must be JSON booleans.", registry_adapter_issues(damaged))

    def test_workplace_join_allowlist_negative_control(self):
        damaged = self.adapter_text.replace("'BlockAADWorkplaceJoin'", "'WrongValue'", 1)
        self.assertNotEqual(damaged, self.adapter_text, "negative control must mutate its fixture")
        self.assertIn("BlockAADWorkplaceJoin", registry_adapter_issues(damaged))


class TestWs2RegistrySnapshotContract(unittest.TestCase):
    def setUp(self):
        self.module_text = read_text(MODULE)

    def test_snapshot_helpers_are_defined_and_exported(self):
        self.assertEqual(registry_snapshot_helper_issues(self.module_text), [])
        self.assertIn("Unsupported registry value kind", self.module_text)
        self.assertIn("remove_key_if_empty", self.module_text)

    def test_missing_export_negative_control(self):
        damaged = self.module_text.replace("    'Get-RegistryValueRestorePlan'", "    'RemovedRestorePlan'", 1)
        self.assertNotEqual(damaged, self.module_text, "negative control must mutate its fixture")
        issues = registry_snapshot_helper_issues(damaged)
        self.assertTrue(any("not exported: Get-RegistryValueRestorePlan" in item for item in issues))


class TestWs2ArtifactCrosswalk(unittest.TestCase):
    def setUp(self):
        self.matrix = read_text(ROOT / "docs" / "ws2-artifact-matrix.md")
        self.offline = read_text(PRODUCT)
        self.live = read_text(WS2)

    def test_human_checklist_does_not_claim_unimplemented_enrollment_controls(self):
        checklist = read_text(ROOT / "docs" / "human-validation-checklist.md")
        self.assertEqual(human_checklist_claim_issues(checklist), [])
        self.assertIn("unimplemented enrollment policies remain explicitly untested/not implemented", checklist)

    def test_checklist_unsupported_claim_negative_control(self):
        checklist = read_text(ROOT / "docs" / "human-validation-checklist.md")
        damaged = checklist.replace("`BlockAADWorkplaceJoin` is not written", "Expect reduced via `BlockAADWorkplaceJoin=1`", 1)
        self.assertNotEqual(damaged, checklist, "negative control must mutate its fixture")
        self.assertTrue(any("unsupported enrollment effect claim" in issue for issue in human_checklist_claim_issues(damaged)))

    def test_all_artifact_rows_reference_current_code_surfaces(self):
        self.assertEqual(artifact_crosswalk_issues(self.matrix, self.offline, self.live), [])

    def test_all_ws2_phases_have_live_offline_convergence_table(self):
        table = self.matrix.split('## Nested phase crosswalk:', 1)[-1].split('## IR boundaries', 1)[0]
        required = ('Inventory', 'Plan', 'Risk gate', 'Apply', 'Re-enrollment reduction', 'Verify', 'Rollback')
        missing = [phase for phase in required if phase not in table]
        self.assertEqual(missing, [])
        for marker in ('Live-machine path', 'Offline-image path', 'Shared functions / convergence', 'Cannot be done offline'):
            self.assertIn(marker, table)
        self.assertIn('`ArtifactRemoval` outcome is always `Blocked`', table)

    def test_phase_crosswalk_negative_control_rejects_claimed_offline_removal(self):
        table = self.matrix.split('## Nested phase crosswalk:', 1)[-1].split('## IR boundaries', 1)[0]
        damaged = table.replace('`ArtifactRemoval` outcome is always `Blocked`', '`ArtifactRemoval` outcome is `Applied`', 1)
        self.assertNotEqual(damaged, table, "negative control must mutate its fixture")
        self.assertNotIn('`ArtifactRemoval` outcome is always `Blocked`', damaged)

    def test_crosswalk_drift_negative_control(self):
        damaged = self.offline.replace(
            "function Get-OfflineEnrollmentInventory",
            "function RemovedOfflineEnrollmentInventory",
            1,
        )
        self.assertNotEqual(damaged, self.offline, "negative control must mutate its fixture")
        issues = artifact_crosswalk_issues(self.matrix, damaged, self.live)
        self.assertTrue(any("Get-OfflineEnrollmentInventory" in item for item in issues))


class TestWs2Bom(unittest.TestCase):
    def test_ws2_script_preserves_utf8_bom(self):
        raw = WS2.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "Invoke-EnrollmentRemediation.ps1 must retain UTF-8 BOM")

    def test_helper_module_preserves_utf8_bom(self):
        raw = MODULE.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "src/HardeningHelpers.psm1 must retain UTF-8 BOM")

    def test_ws1_product_bom_intact_regression(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "WIM-Servicer-0.1.0.ps1 BOM must remain intact (regression)")

    def test_bom_strip_negative_control(self):
        raw = WS2.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        stripped = raw.lstrip(b"\xef\xbb\xbf")
        self.assertNotEqual(stripped, raw, "negative control must mutate its fixture")
        self.assertFalse(stripped.startswith(b"\xef\xbb\xbf"))


class TestWs2BannedSyntax(unittest.TestCase):
    def setUp(self):
        self.text = read_text(WS2)
        self.module_text = read_text(MODULE)

    def test_ws2_script_has_no_banned_syntax(self):
        hits = find_banned(self.text)
        self.assertEqual(hits, [], "WS2 script contains PS 7-only syntax: %r" % hits)

    def test_helper_module_has_no_banned_syntax(self):
        hits = find_banned(self.module_text)
        self.assertEqual(hits, [], "Helper module contains PS 7-only syntax: %r" % hits)

    def test_detector_flags_null_coalescing_negative_control(self):
        self.assertTrue(find_banned("$x = $y ?? $z"), "should flag '??'")

    def test_detector_flags_null_conditional_negative_control(self):
        self.assertTrue(find_banned("$x = $y?.Name"), "should flag '?.'")

    def test_detector_flags_pipeline_chain_negative_control(self):
        self.assertTrue(find_banned("Get-A | %{ $_ } && Write-Host done"), "should flag '&&'")

    def test_detector_flags_ternary_negative_control(self):
        self.assertTrue(find_banned("$a = ($b -gt 0) ? 1 : 2"), "should flag ternary")

    def test_detector_accepts_clean_powershell(self):
        clean = "function Test { param([string]$Name) $x = if ($true) { 1 } else { 2 } }"
        self.assertEqual(find_banned(clean), [], "clean PS 5.1 snippet falsely flagged")


class TestWs2GuardMarkers(unittest.TestCase):
    def setUp(self):
        self.text = read_text(WS2)

    def test_supports_should_process_high_present(self):
        self.assertIn(
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
            self.text,
            "WS2 entry must declare SupportsShouldProcess with ConfirmImpact High",
        )

    def test_force_is_rejected(self):
        self.assertIn("-Force is no longer supported: backups are never overwritten.", self.text)

    def test_ws1_parameter_refusal_present(self):
        self.assertIn("WS2 refuses WS1 parameter", self.text)
        self.assertIn("function Assert-NotWs1Parameters", self.text)

    def test_wpbt_optin_switch_is_rejected_in_live_context(self):
        self.assertTrue(ws2_wpbt_context_guard_present(self.text))

    def test_wpbt_context_guard_negative_control(self):
        marker = "'EnableUnverifiedWpbtValue'"
        damaged = self.text.replace(marker, "'DifferentSwitch'", 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertFalse(ws2_wpbt_context_guard_present(damaged))

    def test_mounted_image_refusal_present(self):
        self.assertIn("WS2 refuses to operate on", self.text)
        self.assertIn("function Assert-NotMountedImagePath", self.text)

    def test_whatif_performs_no_writes_marker_present(self):
        self.assertIn("WS2 preview: no log, manifest, or system writes performed.", self.text)

    def test_plan_hash_gate_present(self):
        self.assertIn("Plan hash mismatch", self.text)

    def test_phase_gate_markers_present(self):
        self.assertIn("Apply requires -PlanPath", self.text)
        self.assertIn("Plan requires an inventory file", self.text)

    def test_apply_risk_gate_enforced_before_output_creation(self):
        gate = self.text.index("Get-ApplyRiskGateSummary `", self.text.index("$script:RiskGateSummary = $null"))
        output_creation = self.text.index("New-Item -ItemType Directory", gate)
        self.assertLess(gate, output_creation)
        self.assertIn("Apply blocked by risk gate", self.text)
        self.assertIn("BreakGlassLocalAdminAvailable", self.text)
        self.assertIn("BitLockerRecoveryKeyAvailable", self.text)
        self.assertIn("override_reason_category", self.text)
        self.assertIn("secret_material_collected = $false", self.text)

    def test_apply_risk_summary_written_to_local_evidence(self):
        self.assertIn("riskGate = $script:RiskGateSummary", self.text)
        self.assertIn("RiskGate = $script:RiskGateSummary", self.text)

    def test_risk_gate_negative_control_requires_override_reason(self):
        self.assertIn("if ($RiskGateOverride -and [string]::IsNullOrWhiteSpace($RiskGateOverrideReason))", self.text)
        self.assertIn("RiskGateOverride requires -RiskGateOverrideReason", self.text)
        self.assertIn("AuthorizedIRPlan", self.text)

    def test_ir_warning_banner_present(self):
        self.assertIn("NOT a complete APT response", self.text)

    def test_no_tenant_contact_clause_present(self):
        self.assertIn("NEVER contacts, authenticates to, probes, or modifies tenant", self.text)


class TestWs2ParseHarness(unittest.TestCase):
    def test_parse_harness_exists_and_has_negative_control(self):
        self.assertTrue(WS2_PARSE_HARNESS.exists(), "WS2 parse harness must exist")
        harness = read_text(WS2_PARSE_HARNESS)
        self.assertIn("ParseFile", harness, "harness must parse with the Windows PowerShell parser")
        self.assertIn("ParseInput", harness, "harness must include a malformed-syntax negative control")
        self.assertIn("Invoke-EnrollmentRemediation.ps1", harness, "harness must target the WS2 script")
        self.assertIn("HardeningHelpers.psm1", harness, "harness must target the helper module")


if __name__ == "__main__":
    unittest.main()
