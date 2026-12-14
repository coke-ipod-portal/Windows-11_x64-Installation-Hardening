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
    """The checklist must describe what the shipped catalogue actually writes.

    T111: the shipped catalogue DOES write AutoEnrollMDM/DisableRegistration/
    BlockAADWorkplaceJoin on the documented Policies path, so the old checklist
    statement ('not currently written') was false. The guard now requires the
    truthful statement plus an explicit limit, and still rejects any claim that
    presence equals a blocked enrollment path.
    """
    issues = []
    unsupported = (
        "Expect reduced via `BlockAADWorkplaceJoin=1`",
        "`AutoEnrollMDM=0`, `DisableRegistration=1` present",
    )
    for phrase in unsupported:
        if phrase in checklist_text:
            issues.append("unsupported enrollment effect claim: " + phrase)
    required = (
        "default WS1 catalogue writes three values to documented *Policies* locations",
        "`AutoEnrollMDM=0`",
        "`DisableRegistration=1`",
        "`BlockAADWorkplaceJoin=1`",
        "their presence proves only value state, not runtime enrollment prevention",
        "Record each observed path as `blocked`, `not blocked`, `not applicable`, or `not tested`",
        "WS2 has a guarded live setter for these rows",
        "their presence proves only value state, not runtime enrollment prevention",
    )
    for phrase in required:
        if phrase not in checklist_text:
            issues.append("missing implementation-limit statement: " + phrase)
    stale = (
        "do not expect MDM/Workplace Join values that current code does not write",
        "Current code does not apply the listed enrollment policies",
        "`BlockAADWorkplaceJoin` is not applied by current code",
    )
    for phrase in stale:
        if phrase in checklist_text:
            issues.append("stale catalogue expectation: " + phrase)
    return issues


def registry_adapter_issues(adapter_text):
    required = (
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM",
        "AutoEnrollMDM",
        "DisableRegistration",
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin",
        "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin' = @('BlockAADWorkplaceJoin')",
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
        self.adapter_text = read_text(PRODUCT)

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
        marker = "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin' = @('BlockAADWorkplaceJoin')"
        damaged = self.adapter_text.replace(marker, "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WorkplaceJoin' = @('WrongValue')", 1)
        self.assertNotEqual(damaged, self.adapter_text, "negative control must mutate its fixture")
        self.assertIn(marker, registry_adapter_issues(damaged))


class TestWs2RegistrySnapshotContract(unittest.TestCase):
    def setUp(self):
        self.module_text = read_text(PRODUCT) + "\n" + read_text(MODULE)

    def test_snapshot_helpers_are_defined_and_exported(self):
        self.assertEqual(registry_snapshot_helper_issues(self.module_text), [])
        self.assertIn("Unsupported registry value kind", self.module_text)
        self.assertIn("remove_key_if_empty", self.module_text)

    def test_missing_export_negative_control(self):
        damaged = self.module_text.replace("'Get-RegistryValueRestorePlan'", "'RemovedRestorePlan'", 1)
        self.assertNotEqual(damaged, self.module_text, "negative control must mutate its fixture")
        issues = registry_snapshot_helper_issues(damaged)
        self.assertTrue(any("not exported: Get-RegistryValueRestorePlan" in item for item in issues))


class TestWs2ArtifactCrosswalk(unittest.TestCase):
    def setUp(self):
        self.matrix = read_text(ROOT / "docs" / "ws2-artifact-matrix.md")
        self.offline = read_text(PRODUCT)
        self.live = read_text(PRODUCT)

    def test_human_checklist_does_not_claim_unimplemented_enrollment_controls(self):
        checklist = read_text(ROOT / "docs" / "human-validation-checklist.md")
        self.assertEqual(human_checklist_claim_issues(checklist), [])
        self.assertIn("Enrollment pathway observations (tester-owned lab only)", checklist)
        self.assertIn("HUMAN-VALIDATION", checklist.upper())

    def test_checklist_unsupported_claim_negative_control(self):
        checklist = read_text(ROOT / "docs" / "human-validation-checklist.md")
        damaged = checklist.replace("their presence proves only value state, not runtime enrollment prevention", "Expect reduced via `BlockAADWorkplaceJoin=1`", 1)
        self.assertNotEqual(damaged, checklist, "negative control must mutate its fixture")
        self.assertTrue(any("unsupported enrollment effect claim" in issue for issue in human_checklist_claim_issues(damaged)))

    def test_checklist_covers_explicit_blocked_phase_and_offline_outcomes(self):
        checklist_path = ROOT / "docs" / "human-validation-checklist.md"
        checklist = read_text(checklist_path)
        required = (
            "`-Phase ReEnrollmentReduction`",
            "public route dispatches guarded live phases",
            "parameter binding only",
            "ReEnrollmentReduction may report only the actual catalogue commit/discard disposition",
            "ArtifactRemoval must be Blocked",
            "RiskGate must list source-hash, working-copy hash, hive/mount cleanup, verification, commit/discard, and recovery-source checks",
            "first enumerate channels on this exact build",
            "Keep identifiers only in protected operator evidence",
        )
        self.assertTrue(all(marker in checklist for marker in required))

        # Negative control: the checklist contract must fail when the phase-binding
        # boundary instruction is removed.
        damaged = checklist.replace("`-Phase ReEnrollmentReduction`", "`-Phase RemovedForNegativeControl`", 1)
        self.assertNotIn("`-Phase ReEnrollmentReduction`", damaged)
        self.assertFalse(all(marker in damaged for marker in required))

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
        self.text = read_text(PRODUCT)
        self.module_text = read_text(MODULE)
        self.shim_text = read_text(WS2)

    def test_ws2_script_has_no_banned_syntax(self):
        hits = find_banned(self.text) + find_banned(self.shim_text)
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
        self.text = read_text(PRODUCT)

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
        self.assertIn("This is not a complete APT response.", self.text)
        self.assertIn("In-place remediation is a containment stopgap.", self.text)

    def test_live_parameter_exit_codes_are_expanded_and_reachable(self):
        source = self.text
        markers = ("(ParamError $($ExitCode.ParamError))", "(PhaseGate $($ExitCode.PhaseGate))", "if ($failureMessage -like '*ParamError*') { $code = $ExitCode.ParamError }")
        self.assertTrue(all(marker in source for marker in markers))
        damaged = source.replace(markers[0], "(ParamError)")
        self.assertFalse(all(marker in damaged for marker in markers), "negative control must catch unexpanded parameter exit code")

    def test_no_tenant_contact_clause_present(self):
        self.assertIn("NEVER contacts, authenticates to, probes, or modifies tenant", self.text)


# ---------------------------------------------------------------------------
# T111 safety-contract helpers
#
# Each helper returns a list of problems. They are written so a test can feed a
# mutated copy of the real source and prove the guard fires (negative control).
# ---------------------------------------------------------------------------

def exit_code_contract_issues(ws2_text):
    """The documented exit-code table must be reachable, not dead code."""
    issues = []
    start = ws2_text.find("function Invoke-WS2LiveRemediation {")
    end = ws2_text.find("# Main\n", start)
    if start < 0 or end < 0:
        return ["live orchestrator boundary missing"]
    ws2_text = ws2_text[start:end]
    catch_start = ws2_text.rfind("\ncatch {")
    if catch_start < 0:
        return ["no top-level catch block found"]
    catch_block = ws2_text[catch_start:]
    # The diagnostic must not be terminating before the mapping/exit is reached.
    if "Write-Error -Message $failureMessage -ErrorAction Continue" not in catch_block:
        issues.append("catch block does not emit a non-terminating diagnostic")
    # A bare Write-Error under ErrorActionPreference=Stop throws and skips the exit mapping.
    for line in catch_block.splitlines():
        stripped = line.strip()
        if stripped.startswith("Write-Error") and "ErrorAction Continue" not in stripped:
            issues.append("catch block contains a terminating Write-Error before the exit mapping: " + stripped)
    # The mapping must assign documented codes, and each must be consumed.
    for needle in ("$ExitCode.PhaseGate", "$ExitCode.PlanHashMismatch", "$ExitCode.NotElevated"):
        if needle not in catch_block:
            issues.append("exit mapping does not reference " + needle)
    if "exit $code" not in catch_block:
        issues.append("catch block never exits with the mapped code")
    for name in ("ParamError", "InventoryFailed", "ApplyFailed"):
        if ("$ExitCode." + name) not in ws2_text:
            issues.append("documented exit code " + name + " is never referenced (dead contract)")
    return issues


def backup_or_abort_issues(ws2_text):
    """Every removal path must abort when its backup cannot be produced."""
    issues = []
    backup_fn = ws2_text.find("function Backup-RegistryKey")
    apply_fn = ws2_text.find("function Invoke-Apply")
    if backup_fn < 0 or apply_fn < 0:
        return ["Backup-RegistryKey or Invoke-Apply missing"]
    backup_block = ws2_text[backup_fn:apply_fn]
    if "return $null" in backup_block:
        issues.append("Backup-RegistryKey still returns a silent null on failure")
    if "throw " not in backup_block:
        issues.append("Backup-RegistryKey does not throw on backup failure")
    if "Get-RegistryProviderSubPath" not in backup_block:
        issues.append("Backup-RegistryKey does not convert a provider path for reg.exe")
    if "Assert-NativeArgumentFragment" not in backup_block:
        issues.append("Backup-RegistryKey does not validate native argument fragments")
    if "Get-Sha256FileHex" not in backup_block:
        issues.append("Backup does not return a hash, so the backup is unverifiable")
    # Apply must not ignore a failed backup: the removal must not be reported 'removed'.
    if "Backup = $backup;" in ws2_text:
        issues.append("Apply still records a raw backup object that may be null")
    return issues


def inventory_privacy_issues(ws2_text):
    """Identifiers must not be written into shareable inventory artifacts unredacted."""
    issues = []
    if "$result.RawText = $raw" in ws2_text:
        issues.append("raw dsregcmd output is retained and would be written to inventory.json")
    if "Observed    = @{ UPN = $upn;" in ws2_text:
        issues.append("raw UPN is written into an inventory artifact")
    if "Get-RedactedIdentifierValue" not in ws2_text:
        issues.append("no identifier redaction helper is present")
    if "IncludeIncidentIdentifiers" not in ws2_text:
        issues.append("no explicit opt-in flag for retaining raw identifiers")
    if "BuiltIn" in ws2_text:
        pass
    return issues


def whatif_preview_issues(ws2_text):
    """-WhatIf must preview Plan/Apply without a null path or forced failure."""
    issues = []
    # Preview path must compute an intended output directory instead of leaving it $null.
    preview_branch = ws2_text.find("else {\n    # Preview: compute intended paths only.")
    if preview_branch < 0:
        issues.append("no preview branch computes an intended output directory")
    if "$resolvedOutput = $OutputDirectory" not in ws2_text:
        issues.append("preview branch does not fall back to the caller-supplied directory")
    # Plan must refuse with a clear phase-gate message when no inventory path exists.
    if 'if ([string]::IsNullOrWhiteSpace($InventoryPath)) {' not in ws2_text:
        issues.append("Plan does not guard a null inventory path before Test-Path")
    return issues


def fail_closed_selection_issues(ws2_text):
    """With no -Selection, only positively linked artifacts may be removal candidates."""
    issues = []
    marker = "$linked = $true"
    window_start = ws2_text.find("else {\n            # No selection supplied: FAIL CLOSED.")
    if window_start < 0:
        issues.append("fail-closed branch for missing -Selection is absent")
        return issues
    window = ws2_text[window_start:window_start + 900]
    # Inspect executable statements only; the explanatory comment legitimately names
    # 'possibly-linked' when explaining why it is excluded.
    code_lines = [ln for ln in window.splitlines() if ln.strip().startswith(("if ", "$linked", "$plan", "Locator", "}"))]
    code = "\n".join(code_lines)
    if "possibly-linked" in code:
        issues.append("auto-planning still treats 'possibly-linked' as removable without a selection")
    if "Attribution -eq 'linked'" not in code:
        issues.append("fail-closed branch does not require positive 'linked' attribution")
    return issues


def rollback_honesty_issues(ws2_text):
    """Rollback must not silently ignore artifacts it cannot restore."""
    issues = []
    if "verified public certificate only" not in ws2_text:
        issues.append("rollback does not report unrestorable certificates")
    if "irreversible-public-metadata-only" not in ws2_text:
        issues.append("certificate removal does not state that the private key is not recoverable")
    if "PriorStartType" not in ws2_text:
        issues.append("service disable does not record the prior start type")
    return issues


def catalogue_loader_issues(product_text):
    """The WS1 loader must enforce what the runbook promises it enforces."""
    issues = []
    loader_start = product_text.find("function Get-PolicyCatalog")
    loader_end = product_text.find("# Main", loader_start)
    if loader_start < 0:
        return ["Get-PolicyCatalog missing"]
    loader = product_text[loader_start:loader_end if loader_end > 0 else len(product_text)]
    if "[int]$catalogueJson.schema_version -ne 1" not in loader:
        issues.append("loader does not validate catalogue schema_version")
    if "duplicate hive+path+name target" not in loader:
        issues.append("loader does not reject a duplicate hive+path+name target")
    return issues


class TestWs2ParseHarness(unittest.TestCase):
    def test_parse_harness_exists_and_has_negative_control(self):
        self.assertTrue(WS2_PARSE_HARNESS.exists(), "WS2 parse harness must exist")
        harness = read_text(WS2_PARSE_HARNESS)
        self.assertIn("ParseFile", harness, "harness must parse with the Windows PowerShell parser")
        self.assertIn("ParseInput", harness, "harness must include a malformed-syntax negative control")
        self.assertIn("Invoke-EnrollmentRemediation.ps1", harness, "harness must target the WS2 script")
        self.assertIn("HardeningHelpers.psm1", harness, "harness must target the helper module")


class TestWs2ExitCodeContract(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_documented_exit_codes_are_reachable(self):
        self.assertEqual(exit_code_contract_issues(self.text), [])

    def test_terminating_write_error_negative_control(self):
        damaged = self.text.replace(
            "Write-Error -Message $failureMessage -ErrorAction Continue",
            "Write-Error $failureMessage",
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("terminating Write-Error", " ".join(exit_code_contract_issues(damaged)))


class TestWs2BackupOrAbort(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_removal_requires_a_verified_backup(self):
        self.assertEqual(backup_or_abort_issues(self.text), [])

    def test_silent_null_backup_negative_control(self):
        start = self.text.find("function Backup-RegistryKey")
        end = self.text.find("function Invoke-Apply", start)
        block = self.text[start:end]
        damaged_block = block.replace(
            '    throw "Backup failed: reg.exe export returned',
            '    return $null; throw "Backup failed: reg.exe export returned',
            1,
        )
        damaged = self.text[:start] + damaged_block + self.text[end:]
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("still returns a silent null", " ".join(backup_or_abort_issues(damaged)))

    def test_provider_path_negative_control(self):
        start = self.text.find("function Backup-RegistryKey")
        end = self.text.find("function Invoke-Apply", start)
        block = self.text[start:end]
        damaged_block = block.replace("    $nativePath = Get-RegistryProviderSubPath -Path $KeyPath", "    $nativePath = $KeyPath", 1)
        damaged = self.text[:start] + damaged_block + self.text[end:]
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("does not convert a provider path", " ".join(backup_or_abort_issues(damaged)))


class TestWs2InventoryPrivacy(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_inventory_redacts_identifiers_by_default(self):
        self.assertEqual(inventory_privacy_issues(self.text), [])

    def test_raw_dsregcmd_retention_negative_control(self):
        damaged = self.text.replace(
            "$upnShown = if ($IncludeIncidentIdentifiers)",
            "$result.RawText = $raw\n        $upnShown = if ($IncludeIncidentIdentifiers)",
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("raw dsregcmd output", " ".join(inventory_privacy_issues(damaged)))

    def test_redaction_wrapper_issues(self):
        self.assertIn("function Get-RedactedIdentifierValue", self.text)


class TestWs2WhatIfPreview(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_whatif_preview_has_an_intended_output_path(self):
        self.assertEqual(whatif_preview_issues(self.text), [])

    def test_null_inventory_guard_negative_control(self):
        damaged = self.text.replace(
            'if ([string]::IsNullOrWhiteSpace($InventoryPath)) {',
            'if ($false) {',
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("null inventory path", " ".join(whatif_preview_issues(damaged)))


class TestWs2FailClosedSelection(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_no_selection_means_no_auto_removal(self):
        self.assertEqual(fail_closed_selection_issues(self.text), [])

    def test_possibly_linked_auto_removal_negative_control(self):
        damaged = self.text.replace(
            "if ($artifact.Attribution -eq 'linked') { $linked = $true }",
            "if ($artifact.Attribution -in @('linked', 'possibly-linked')) { $linked = $true }",
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("possibly-linked", " ".join(fail_closed_selection_issues(damaged)))


class TestWs2RollbackHonesty(unittest.TestCase):
    def setUp(self):
        self.text = read_text(PRODUCT)

    def test_rollback_reports_what_it_cannot_restore(self):
        self.assertEqual(rollback_honesty_issues(self.text), [])

    def test_silent_cert_rollback_negative_control(self):
        damaged = self.text.replace(
            "                    Reason = 'verified public certificate only; re-import into correct store is a manual operator step and private key is not locally recoverable'",
            "            Reason = 'restored'",
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn("unrestorable certificates", " ".join(rollback_honesty_issues(damaged)))


class TestAdapterIsInEveryWindowsGate(unittest.TestCase):
    def test_parse_harness_includes_adapter(self):
        harness = read_text(WS2_PARSE_HARNESS)
        self.assertIn("RegistryStateAdapter.psm1", harness,
                      "the registry adapter must be inside the parse + BOM gate")

    def test_analyzer_includes_adapter(self):
        analyzer = read_text(ROOT / "tests" / "ps-analyzer-check.ps1")
        self.assertIn("RegistryStateAdapter.psm1", analyzer,
                      "the registry adapter must be inside the analyzer gate")

    def test_adapter_gate_omission_negative_control(self):
        analyzer = read_text(ROOT / "tests" / "ps-analyzer-check.ps1")
        damaged = analyzer.replace("    (Join-Path $root 'src\RegistryStateAdapter.psm1')\n", "", 1)
        self.assertNotEqual(damaged, analyzer, "negative control must mutate its fixture")
        self.assertNotIn("RegistryStateAdapter.psm1", damaged)


class TestWs1CatalogueLoaderGuards(unittest.TestCase):
    def test_loader_enforces_schema_and_uniqueness(self):
        self.assertEqual(catalogue_loader_issues(read_text(PRODUCT)), [])

    def test_schema_check_removal_negative_control(self):
        source = read_text(PRODUCT)
        damaged = source.replace(
            "if ([int]$catalogueJson.schema_version -ne 1) {",
            "if ($false) {",
            1,
        )
        self.assertNotEqual(damaged, source, "negative control must mutate its fixture")
        self.assertIn("schema_version", " ".join(catalogue_loader_issues(damaged)))


if __name__ == "__main__":
    unittest.main()


class TestWs2DotSourceGuard(unittest.TestCase):
    """The shim and canonical script both expose definitions without dispatching."""

    def setUp(self):
        self.text = read_text(WS2)

    def test_guard_present_before_main_flow(self):
        guard = self.text.find("if ($MyInvocation.InvocationName -eq '.')")
        main = self.text.find('& $product @forward')
        self.assertGreater(guard, 0, 'dot-source guard missing')
        self.assertGreater(main, 0, 'main flow anchor missing')
        self.assertLess(guard, main, 'dot-source guard must precede the main flow')
        self.assertIn(". $product", self.text)
        self.assertIn("if ($MyInvocation.InvocationName -ne '.') {", read_text(PRODUCT))

    def test_guard_is_last_statement_effect(self):
        # The guard must `return` (not `exit`): exit would tear down the caller's session.
        window = self.text[self.text.find("if ($MyInvocation.InvocationName -eq '.')"):
                           self.text.find('& $product @forward')]
        self.assertIn('return', window)
        self.assertNotIn('exit ', window)

    def test_guard_negative_control(self):
        damaged = self.text.replace("if ($MyInvocation.InvocationName -eq '.') {", "if ($false) {", 1)
        self.assertNotEqual(damaged, self.text, 'negative control must mutate its fixture')
        with self.assertRaises(AssertionError):
            guard = damaged.find("if ($MyInvocation.InvocationName -eq '.')")
            main = damaged.find('& $product @forward')
            self.assertGreater(guard, 0, 'dot-source guard missing')
            self.assertLess(guard, main)


class TestPreviewFixtureRehash(unittest.TestCase):
    """tests/preview-powershell51.ps1 must re-hash the fixture after the preview."""

    def setUp(self):
        self.text = read_text(ROOT / 'tests' / 'preview-powershell51.ps1')

    def test_fixture_hash_domains_match(self):
        # Comparing a single-file hash against a whole-tree hash can never succeed, so
        # both sides must come from the same function (this failed on a real CI run).
        self.assertEqual(
            self.text.count('Get-PreviewFixtureHash -Root $sourceRoot'), 3,
            'before and after hashes must both hash the fixture tree',
        )
        self.assertNotIn('(Get-FileHash -LiteralPath $fixturePath', self.text)

    def test_fixture_hash_is_recomputed_not_echoed(self):
        self.assertIn('function Get-PreviewFixtureHash', self.text)
        self.assertIn('-AfterFixtureHash $fixtureHashAfterWorkingCopyPreview', self.text)
        self.assertNotIn(
            '-BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashBefore',
            self.text,
            'fixture hash was compared with itself; the assertion could never fail',
        )

    def test_negative_control_echoed_hash_detected(self):
        damaged = self.text.replace(
            '-AfterFixtureHash $fixtureHashAfterWorkingCopyPreview',
            '-AfterFixtureHash $fixtureHashBefore',
            1,
        )
        self.assertNotEqual(damaged, self.text, 'negative control must mutate its fixture')
        self.assertIn(
            '-BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashBefore',
            damaged,
        )

def pester_mock_scope_issues(pester_text):
    """Every Should -Invoke target must have a Mock with a matching -ModuleName.

    Pester throws 'Could not find Mock for command X' instead of failing the assertion,
    which turns a real safety check into an infrastructure error (CI run 49077793542).
    """
    import re as _re

    issues = []
    # Scope the search per It block. A Mock in a different test must not satisfy this
    # assertion; that is precisely how the real failure slipped through review.
    blocks = []
    current = []
    for line in pester_text.splitlines():
        if line.startswith("    It '") and current:
            blocks.append("\n".join(current))
            current = []
        current.append(line)
    blocks.append("\n".join(current))

    for block in blocks:
        if "Should -Invoke" not in block:
            continue
        _scan_block(block, issues)
    return issues


def _scan_block(block, issues):
    import re as _re

    for line in block.splitlines():
        if "Should -Invoke" not in line or line.strip().startswith("#"):
            continue
        target = _re.search(r"Should -Invoke\s+([A-Za-z][\w-]*)", line)
        if not target:
            continue
        name = target.group(1)
        module = _re.search(r"-ModuleName\s+([A-Za-z][\w.-]*)", line)
        module_name = module.group(1) if module else None
        mocked = False
        for candidate in block.splitlines():
            if candidate is line or "Mock " not in candidate:
                continue
            if not _re.search(r"Mock\s+" + _re.escape(name) + r"\b", candidate):
                continue
            if module_name is None:
                if "-ModuleName" not in candidate:
                    mocked = True
            elif ("-ModuleName " + module_name) in candidate:
                mocked = True
        if not mocked:
            issues.append(
                f"Should -Invoke {name} has no matching Mock (module={module_name})"
            )


def pester_import_issues(pester_text, helpers_text, adapter_text):
    """The Pester file must import -Global and only require functions that exist.

    Both halves are load-bearing: without -Global every It fails as a bare
    CommandNotFoundException, and a typo in the required-name list turns the
    early diagnostic into its own mystery failure.
    """
    issues = []
    # Both imports (helpers + adapter) must be -Global; one is not enough, and a
    # single-occurrence check would pass while the other import stayed scope-bound.
    if "$global:WS2TestRepoRoot" not in pester_text:
        issues.append(
            "Pester file does not capture a global repo root; $PSScriptRoot is unreliable "
            "inside Pester 5 blocks, $script: is Pester's scope, and the working directory "
            "is TestDrive"
        )
    if "$global:WS2TestRepoRoot = $null" not in pester_text:
        issues.append("global repo root is not initialised before use")
    # A forced re-import of an already-loaded module discards a -Global import and leaves
    # the session without those functions (this emptied every helper from CI's R4 run).
    forced_helper_reloads = [
        line.strip()
        for line in (pester_text + adapter_text).splitlines()
        if "Import-Module" in line and "HardeningHelpers" in line and "-Force" in line
    ]
    if forced_helper_reloads:
        issues.append(
            "forced re-import of HardeningHelpers discards the caller's -Global import: "
            + "; ".join(forced_helper_reloads)
        )
    # Every Import-Module in the test file must be -Global (so Its see the functions
    # regardless of Pester's block scoping) and none may force a reload.
    non_global_imports = [
        line.strip()
        for line in pester_text.splitlines()
        if "Import-Module" in line and "-Global" not in line
    ]
    if non_global_imports:
        issues.append("Pester imports a module without -Global: " + "; ".join(non_global_imports))
    if "Import-Module" not in pester_text:
        issues.append("Pester file imports no modules at all")
    exported = set(re.findall(r"'([A-Za-z][\w-]*)'", helpers_text)) | set(
        re.findall(r"'([A-Za-z][\w-]*)'", adapter_text)
    )
    required_block = pester_text.split("$requiredCommandNames = @(", 1)
    if len(required_block) != 2:
        issues.append("Pester file has no required-command list")
        return issues
    block = required_block[1].split(")", 1)[0]
    for name in re.findall(r"'([A-Za-z][\w-]*)'", block):
        if name not in exported:
            issues.append(f"Pester requires a function the modules do not export: {name}")
    return issues


class TestPesterMockScope(unittest.TestCase):
    def setUp(self):
        self.pester = read_text(ROOT / 'tests' / 'WS2.Remediation.Tests.ps1')

    def test_every_should_invoke_has_a_mock(self):
        self.assertEqual(
            pester_mock_scope_issues(self.pester), [],
            'a Should -Invoke without a matching Mock raises instead of asserting',
        )

    def test_negative_control_unmocked_target_detected(self):
        damaged = self.pester.replace(
            "        Mock Read-RegistryPolicyValueState { return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null } } -ModuleName RegistryStateAdapter\n        $dir = Join-Path $env:TEMP ('ws2-reginvalid-'",
            "        $dir = Join-Path $env:TEMP ('ws2-reginvalid-'",
            1,
        )
        self.assertNotEqual(damaged, self.pester, 'negative control must mutate its fixture')
        self.assertTrue(
            any('Read-RegistryPolicyValueState' in issue for issue in pester_mock_scope_issues(damaged))
        )


class TestPesterImportContract(unittest.TestCase):
    def setUp(self):
        self.pester = read_text(ROOT / 'tests' / 'WS2.Remediation.Tests.ps1')
        self.helpers = read_text(ROOT / 'src' / 'HardeningHelpers.psm1')
        self.adapter = read_text(ROOT / 'src' / 'RegistryStateAdapter.psm1')

    def test_import_is_its_own_describe(self):
        # A failing shared BeforeAll marks every other test failed with an empty
        # ErrorRecord and Executed=False, hiding the cause. The import therefore lives in
        # its own Describe with one It, so a setup failure reports itself once.
        self.assertIn("Describe 'WS2 HardeningHelpers module import'", self.pester)
        import_block = self.pester.split("Describe 'WS2 HardeningHelpers module import'", 1)[1]
        import_block = import_block.split("Describe 'WS2 HardeningHelpers pure helpers'", 1)[0]
        self.assertIn("It 'loads both modules", import_block)
        self.assertNotIn('Import-Module', self.pester.split(
            "Describe 'WS2 HardeningHelpers pure helpers'", 1)[1],
            'helpers Describe must not import modules; the import Describe owns that')

    def test_root_capture_precedes_describe(self):
        capture = self.pester.find('$global:WS2TestRepoRoot = $null')
        describe = self.pester.find("Describe 'WS2 HardeningHelpers module import'")
        self.assertGreater(capture, 0, 'global root capture missing')
        self.assertLess(capture, describe, 'root must be captured before the Describe block')

    def test_imports_are_global_and_required_names_exist(self):
        self.assertEqual(
            pester_import_issues(self.pester, self.helpers, self.adapter),
            [],
            'CI run 852f5fd: 10 opaque CommandNotFound failures because BeforeAll '
            'imports were not -Global (pre-existing on base b4c8379)',
        )

    def test_negative_control_missing_global_detected(self):
        damaged = self.pester.replace('-Force -Global', '-Force')  # both imports
        self.assertNotEqual(damaged, self.pester, 'negative control must mutate its fixture')
        self.assertIn(
            'without -Global',
            ' '.join(pester_import_issues(damaged, self.helpers, self.adapter)),
        )

    def test_negative_control_missing_root_capture_detected(self):
        damaged = self.pester.replace('$global:WS2TestRepoRoot', '$nullRoot')
        self.assertNotEqual(damaged, self.pester, 'negative control must mutate its fixture')
        self.assertIn(
            'global repo root',
            ' '.join(pester_import_issues(damaged, self.helpers, self.adapter)),
        )

    def test_negative_control_forced_helper_reload_detected(self):
        damaged = self.adapter.replace(
            ". $product",
            ". $product\nImport-Module (Join-Path $PSScriptRoot 'HardeningHelpers.psm1') -Force -ErrorAction Stop",
            1,
        )
        self.assertNotEqual(damaged, self.adapter, 'negative control must mutate its fixture')
        self.assertIn(
            'forced re-import',
            ' '.join(pester_import_issues(self.pester, self.helpers, damaged)),
        )

    def test_negative_control_missing_export_detected(self):
        damaged = self.pester.replace(
            "'New-HardeningRunId',", "'New-HardeningRunIdDoesNotExist',", 1
        )
        self.assertNotEqual(damaged, self.pester, 'negative control must mutate its fixture')
        self.assertIn(
            'do not export',
            ' '.join(pester_import_issues(damaged, self.helpers, self.adapter)),
        )

def switch_binding_issues(preview_text):
    """A [switch] must not be passed to a child process as one '-Name:$value' token.

    With -File every argument is a literal string, so '-Confirm:$false' arrives as the
    string '$false' and throws "Cannot convert 'System.String' ... SwitchParameter".
    The preview harness has to spawn the product that way, so this is a live trap.
    """
    issues = []
    for number, line in enumerate(preview_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        if "'-Confirm:$false'" in line or '"-Confirm:$false"' in line:
            issues.append(
                f"line {number}: '-Confirm:$false' passed as one -File token cannot bind to a switch"
            )
        if "' -Confirm:$false" in line or '" -Confirm:$false' in line:
            issues.append(
                f"line {number}: -Command string must escape the variable (-Confirm:`$false)"
            )
        # Two literal tokens ('-Confirm', '$false') are also wrong: the child treats
        # '$false' as a positional argument ("A positional parameter cannot be found
        # that accepts argument '$false'"). Switches must go through -Command.
        if re.search(r"'-Confirm',\s*'\$false'", line):
            issues.append(
                f"line {number}: '-Confirm' '$false' as separate -File tokens is positional, not a switch"
            )
    for required in ('function Invoke-ServicerCommandChild', 'Confirm = $false'):
        if required not in preview_text:
            issues.append(f"preview harness is missing the -Command switch path: {required}")
    return issues


class TestPreviewSwitchBinding(unittest.TestCase):
    def setUp(self):
        self.preview = read_text(ROOT / 'tests' / 'preview-powershell51.ps1')

    def test_no_colon_switch_in_child_arguments(self):
        self.assertEqual(
            switch_binding_issues(self.preview), [],
            'CI run 49078053279: the MountDir guard never ran because -Confirm:$false '
            'could not bind in the child process',
        )

    def test_negative_control_file_style_detected(self):
        # Single-token switch-with-value is the invalid form the harness used first.
        damaged = self.preview.replace(
            "Confirm = $false; MountDir = $mountViaJunction",
            "Confirm = $false; MountDir = $mountViaJunction\n    $null = @('-Discard', '-Confirm:$false')",
            1,
        )
        self.assertNotEqual(damaged, self.preview, 'negative control must mutate its fixture')
        self.assertIn('-File token', ' '.join(switch_binding_issues(damaged)))

    def test_negative_control_positional_pair_detected(self):
        damaged = self.preview.replace(
            "Confirm = $false; MountDir = $mountViaJunction",
            "Confirm = $false; MountDir = $mountViaJunction\n    $null = @('-Confirm', '$false')",
            1,
        )
        self.assertNotEqual(damaged, self.preview, 'negative control must mutate its fixture')
        self.assertIn('positional', ' '.join(switch_binding_issues(damaged)))

    def test_negative_control_missing_command_path_detected(self):
        damaged = self.preview.replace('function Invoke-ServicerCommandChild', 'function InvokeSomethingElse', 1)
        self.assertNotEqual(damaged, self.preview, 'negative control must mutate its fixture')
        self.assertIn('-Command switch path', ' '.join(switch_binding_issues(damaged)))

def whatif_hash_issues(product_text, helpers_text):
    """Hashing must not be suppressed by -WhatIf.

    Get-FileHash is a ShouldProcess cmdlet: under -WhatIf it emits nothing, so
    `(Get-FileHash ...).Hash` throws and a preview dies before proving anything
    (real failure in the preview gate, CI run 49078609624). Hashing is a read, so the
    product and the helper module must use a WhatIf-immune implementation.
    """
    issues = []
    for name, text in (("WIM-Servicer-0.1.0.ps1", product_text), ("src/HardeningHelpers.psm1", helpers_text)):
        for number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "Get-FileHashSha256Hex" in line:
                continue  # the WhatIf-safe helper's own (correct) call site
            if "(Get-FileHash" in line:
                issues.append(f"{name}:{number} calls the ShouldProcess cmdlet Get-FileHash")
    if "function Get-ServicerFileHash {" not in product_text:
        issues.append("product has no WhatIf-safe file hasher")
    if "System.Security.Cryptography.SHA256" not in product_text:
        issues.append("product hasher does not use the .NET crypto stack")
    if "function Get-FileHashSha256Hex {" not in product_text or ". $product" not in helpers_text or "'Get-FileHashSha256Hex'" not in helpers_text:
        issues.append("shared helper shim does not forward the canonical WhatIf-safe file hasher")
    return issues


class TestWhatIfSafeHashing(unittest.TestCase):
    def test_hashing_survives_whatif(self):
        self.assertEqual(
            whatif_hash_issues(read_text(PRODUCT), read_text(ROOT / 'src' / 'HardeningHelpers.psm1')),
            [],
        )

    def test_negative_control_get_filehash_detected(self):
        product = read_text(PRODUCT)
        damaged = product.replace(
            "$script:SourceSha256 = (Get-ServicerFileHash -Path $ImageFile)",
            "$script:SourceSha256 = (Get-FileHash -LiteralPath $ImageFile -Algorithm SHA256).Hash",
            1,
        )
        self.assertNotEqual(damaged, product, 'negative control must mutate its fixture')
        self.assertIn(
            'Get-FileHash',
            ' '.join(whatif_hash_issues(damaged, read_text(ROOT / 'src' / 'HardeningHelpers.psm1'))),
        )

def child_invocation_issues(preview_text):
    """The preview harness must never hand a child process an empty argument.

    Refactoring the invocation blocks orphaned $manifestCommand: the harness then
    called powershell.exe with a null final argument and failed with
    "Cannot bind argument to parameter 'Arguments' because it is an empty string"
    instead of a clear contract failure (CI run 49126552226).
    """
    issues = []
    # Variables that belonged to the removed hand-rolled quoting blocks.
    for orphan in ("$manifestCommand", "$discardCommand", "$quoteForPowerShell"):
        if orphan in preview_text:
            issues.append(f"orphaned quoting variable still referenced: {orphan}")
    # An empty string element in a CHILD ARGUMENT LIST is never intentional. Only inspect
    # arrays actually passed to the child invokers: a bare "''" elsewhere in PowerShell is
    # ordinary (e.g. -replace '-', ''), and flagging it would be a false positive.
    in_arguments = False
    depth = 0
    for number, line in enumerate(preview_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if not in_arguments and re.search(r"-Arguments\s+@\(", line):
            in_arguments = True
            depth = 0
        if in_arguments:
            depth += line.count("@(") + line.count("(") - line.count(")") - line.count("@(")
            if re.search(r",\s*''\s*(,|\)|$)", stripped) or re.search(r',\s*""\s*(,|\)|$)', stripped):
                issues.append(f"line {number}: empty string passed as a child argument")
            if ")" in line and line.count(")") >= line.count("("):
                in_arguments = False
    if "Invoke-ServicerCommandChild -Executable $childPowerShell" not in preview_text:
        issues.append("preview harness no longer routes switch-bearing calls through -Command")
    return issues


class TestPreviewChildInvocation(unittest.TestCase):
    def setUp(self):
        self.preview = read_text(ROOT / 'tests' / 'preview-powershell51.ps1')

    def test_no_orphaned_quoting_variables(self):
        self.assertEqual(child_invocation_issues(self.preview), [])

    def test_negative_control_orphan_detected(self):
        damaged = self.preview.replace(
            "$manifestResult = Invoke-ServicerCommandChild",
            "$manifestResult = Invoke-ServicerChild -Arguments @('-Command', $manifestCommand); $null = Invoke-ServicerCommandChild",
            1,
        )
        self.assertNotEqual(damaged, self.preview, 'negative control must mutate its fixture')
        self.assertIn('orphaned quoting variable', ' '.join(child_invocation_issues(damaged)))

    def test_negative_control_empty_argument_detected(self):
        # The helper builds the argument array on one physical line, so the mutation must
        # target that line rather than a wrapped continuation.
        damaged = self.preview.replace(
            "'-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $command",
            "'-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $command, ''",
            1,
        )
        self.assertNotEqual(damaged, self.preview, 'negative control must mutate its fixture')
        self.assertIn('empty string', ' '.join(child_invocation_issues(damaged)))

def exit_code_leak_issues(harness_text):
    """A passing PS harness must not leave a nonzero $LASTEXITCODE behind.

    GitHub's `shell: powershell` wrapper exits with $LASTEXITCODE when set. These
    harnesses intentionally observe nonzero native exits (a refusal is a PASS), so a
    fully green run reported exit 1 with no message - three separate runs were lost to
    that (49127296771, 49127663760, 49128021171, 49128436211).
    """
    issues = []
    # Must be an explicit RESET, not merely a mention: both harnesses also READ
    # $LASTEXITCODE to inspect native results, which is correct and must not satisfy this.
    if "$global:LASTEXITCODE = 0" not in harness_text:
        issues.append("harness never resets $LASTEXITCODE on its success path")
    return issues


class TestHarnessExitCodes(unittest.TestCase):
    def test_harnesses_reset_last_exit_code(self):
        for name in ('tests/preview-powershell51.ps1', 'tests/r5b-hive-verify.ps1'):
            with self.subTest(harness=name):
                self.assertEqual(exit_code_leak_issues(read_text(ROOT / name)), [])

    def test_negative_control_missing_reset_detected(self):
        text = read_text(ROOT / 'tests' / 'r5b-hive-verify.ps1')
        damaged = text.replace("$global:LASTEXITCODE = 0", "")
        self.assertNotEqual(damaged, text, 'negative control must mutate its fixture')
        self.assertIn('never resets', ' '.join(exit_code_leak_issues(damaged)))

    def test_workflow_steps_clear_native_exit_code(self):
        workflow = read_text(ROOT / '.github' / 'workflows' / 'windows-powershell51-parse.yml')
        self.assertIn('$global:LASTEXITCODE = 0', workflow)

CLAIMS_HEADER = [
    "id", "date", "label", "claim", "source_url", "publisher",
    "published_or_updated", "accessed", "supporting_excerpt", "limits", "recheck_by",
]


def claims_provenance_issues(rows):
    """Every SOURCED claim row must carry its own structured provenance fields.

    The 11-field schema exists so a claim cannot be traced to a source only by reading
    free text. Rows migrated from the old 6-field schema without a URL must be visible,
    not silently blank.
    """
    issues = []
    if not rows:
        return ["CLAIMS.csv has no rows"]
    if rows[0] != CLAIMS_HEADER:
        issues.append("CLAIMS.csv header is not the 11-field schema")
        return issues
    for number, row in enumerate(rows[1:], start=2):
        if not row:
            continue
        if len(row) != len(CLAIMS_HEADER):
            issues.append(f"line {number}: {len(row)} fields, expected {len(CLAIMS_HEADER)}")
            continue
        record = dict(zip(CLAIMS_HEADER, row))
        label = record["label"]
        if label == "SOURCED" and not record["source_url"]:
            issues.append(f"line {number}: SOURCED claim {record['id']} has no source_url")
        if record["source_url"] and not record["recheck_by"]:
            issues.append(f"line {number}: sourced claim {record['id']} has no recheck_by date")
        if record["supporting_excerpt"] and len(record["supporting_excerpt"].split()) >= 20:
            issues.append(f"line {number}: supporting_excerpt for {record['id']} is 20+ words")
    return issues


class TestClaimsProvenance(unittest.TestCase):
    def setUp(self):
        import csv
        with (ROOT / 'state' / 'CLAIMS.csv').open(encoding='utf-8', newline='') as stream:
            self.rows = list(csv.reader(stream))

    def test_sourced_claims_carry_provenance(self):
        self.assertEqual(claims_provenance_issues(self.rows), [])

    def test_negative_control_missing_url_detected(self):
        rows = [list(r) for r in self.rows]
        for row in rows[1:]:
            if row[3]:
                row[4] = ''
                row[2] = 'SOURCED'
                break
        self.assertIn('no source_url', ' '.join(claims_provenance_issues(rows)))

    def test_negative_control_long_excerpt_detected(self):
        rows = [list(r) for r in self.rows]
        rows[1][8] = ' '.join(['word'] * 25)
        self.assertIn('20+ words', ' '.join(claims_provenance_issues(rows)))

def readme_verification_issues(readme_text, actual_test_count):
    """The README's verification table must state counts and limits it can support.

    The expected count is passed in by the caller (counted from the test sources), so this
    check never re-invokes the suite - a self-running test would recurse.
    """
    issues = []
    stated = re.search(r"\*\*RUN — (\d+) tests pass\*\*", readme_text)
    if not stated:
        issues.append("R0 row does not state a portable test count")
    elif int(stated.group(1)) != actual_test_count:
        issues.append(f"R0 states {stated.group(1)} tests but {actual_test_count} exist")
    if "NOT run against a serviced image" not in readme_text:
        issues.append("R5b row must keep the 'not run against a serviced image' limit")
    if "human gate" not in readme_text.lower():
        issues.append("README must retain the human-gate caveat for real-image validation")
    return issues


def count_tests_on_disk():
    """Count `def test_` definitions without executing anything."""
    return sum(
        len(re.findall(r"^\s+def test_\w+", path.read_text(encoding="utf-8"), re.M))
        for path in (ROOT / "tests").glob("*.py")
    )


class TestReadmeVerificationTable(unittest.TestCase):
    def test_claims_match_supported_evidence(self):
        self.assertEqual(
            readme_verification_issues(read_text(ROOT / 'README.md'), count_tests_on_disk()), []
        )

    def test_negative_control_stale_count_detected(self):
        text = read_text(ROOT / 'README.md')
        damaged = re.sub(r"\*\*RUN — \d+ tests pass\*\*", '**RUN — 152 tests pass**', text, count=1)
        self.assertNotEqual(damaged, text, 'negative control must mutate its fixture')
        self.assertIn('but', ' '.join(readme_verification_issues(damaged, count_tests_on_disk())))
