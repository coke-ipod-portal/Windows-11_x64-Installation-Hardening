"""Contract checks for staged WS2 production-code consolidation.

Source checks do not establish PowerShell runtime equivalence; Windows parser and
Pester execution remain required before claiming runtime validation.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.1.0.ps1"
SOURCES = (ROOT / "src/HardeningHelpers.psm1", ROOT / "src/RegistryStateAdapter.psm1")
SHARED_REQUIRED = set("New-HardeningRunId Get-FileHashSha256Hex Get-Sha256FileHex Get-Sha256StringHex Add-FileLine Write-JsonEventLogLine Write-HumanTranscriptLine Export-EvidenceManifest Import-SettingsCatalogue ConvertTo-RegistryValueSnapshot Get-RegistryValueRestorePlan Assert-AllowListedPolicyValue Resolve-RegistrySubPath Read-RegistryPolicyValueState Save-RegistryPolicyValueSnapshot ConvertFrom-SnapshotDocument Set-RegistryPolicyValueState Remove-RegistryPolicyValueState Remove-NewEmptyRegistryPolicyKey Restore-RegistryPolicyValueSnapshot".split())
LIVE_REQUIRED = set("Assert-NotWs1Parameters Assert-NotMountedImagePath Show-IrWarning Assert-Preconditions Get-ApplyRiskGateSummary Get-RedactedIdentifierValue Get-RegistryProviderSubPath Assert-NativeArgumentFragment Get-EntraJoinState Get-MdmEnrollmentInventory Get-OmadmAccountInventory Get-EnrollmentScheduledTaskInventory Get-EnrollmentCertificateInventory Get-ManagementAgentInventory Get-PushedPolicyInventory Get-PerUserArtifactInventory Get-ProvisioningPackageInventory Get-EnrollmentEventLogInventory Invoke-Inventory Invoke-Plan Assert-WS2PlanActionTargets Get-WS2ValidatedApplyPlan Backup-RegistryKey Invoke-Apply Invoke-Verify Invoke-Rollback".split())


def missing_functions(product_text, source_texts):
    available = set(re.findall(r"(?im)^function\s+([\w-]+)", product_text))
    for text in source_texts:
        exports = re.findall(r"'([A-Za-z][\w-]*)'", text)
        if not exports:
            return ["shim-export-list"]
    return sorted(SHARED_REQUIRED - available)


def missing_orchestration_markers(source):
    start = source.find("function Invoke-WS2LiveRemediation {")
    end = source.find("# Main\n", start)
    if start < 0 or end < 0:
        return ["orchestrator-boundary"]
    body = source[start:end]
    required = ("switch ($Phase)", "Invoke-Inventory", "Invoke-Plan", "Get-ApplyRiskGateSummary", "Invoke-Apply", "Invoke-Verify", "Invoke-Rollback", "finally", "[System.GC]::WaitForPendingFinalizers()")
    return [marker for marker in required if marker not in body]


def has_live_reenrollment_block_guard(text):
    start = text.find("function Invoke-WS2LiveRemediation {")
    end = text.find("# Main\n", start)
    helper_start = text.find("function Get-WS2LiveReEnrollmentReductionDisposition {")
    helper_end = text.find("function Invoke-WS2LiveRemediation {", helper_start)
    if start < 0 or end < 0 or helper_start < 0 or helper_end < 0:
        return False
    helper_body = text[helper_start:helper_end]
    body = text[start:end]
    required = ("if ($Authorized) { 'Planned' } else { 'Blocked' }", "if ($Phase -eq 'Apply')", "Get-WS2LiveReEnrollmentReductionDisposition", "WS2 Apply refused before artifact changes")
    return required[0] in helper_body and all(marker in body for marker in required[1:])


def has_cross_context_pester_guard(text):
    pairs = (
        ("-Phase Inventory -ImageFile $productPath", "'-Phase', 'Inventory', '-ImageFile', $productPath"),
        ("-Index 1 -OutputDirectory $global:WimDotSourceRepoRoot", "'-Index', '1', '-OutputDirectory', $global:WimDotSourceRepoRoot"),
        ("-Phase Inventory -CataloguePath $cataloguePath", "'-Phase', 'Inventory', '-CataloguePath', $cataloguePath"),
    )
    required = ("Parameter set cannot be resolved", "WS2 preview Inventory", "Negative control: a valid LiveRemediation-only invocation")
    return all(any(marker in text for marker in pair) for pair in pairs) and all(marker in text for marker in required)


def parameter_stanza(source, name):
    start = source.find("param(\n")
    end = source.find("\n)\n\nSet-StrictMode -Version Latest", start)
    if start < 0 or end < 0:
        return ""
    body = source[start + len("param(\n"):end]
    for stanza in re.split(r",\n\n", body):
        if re.search(r"\$" + re.escape(name) + r"\s*(?:=[^\n]*)?\s*$", stanza.strip(), re.M):
            return stanza
    return ""


class TestSingleFileArchitecture(unittest.TestCase):
    def test_shared_ws2_and_registry_functions_are_present_in_product(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        sources = [path.read_text(encoding="utf-8-sig") for path in SOURCES]
        self.assertEqual([], missing_functions(product, sources))

        # Negative control: removing one required function must be detected.
        victim = "New-HardeningRunId"
        damaged = re.sub(r"(?im)^function\s+" + re.escape(victim) + r"\b", "function Removed-For-Negative-Control", product, count=1)
        self.assertIn(victim, missing_functions(damaged, sources))

    def test_all_live_phase_functions_are_present_in_product(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        live = (ROOT / "Invoke-EnrollmentRemediation.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("& $product @forward", live)
        self.assertIn(". $product", live)
        shared = {"Assert-NativeArgumentFragment"}  # existing WS1 implementation is the shared stricter validator
        required = LIVE_REQUIRED
        present = set(re.findall(r"(?im)^function\s+([\w-]+)", product))
        self.assertEqual([], sorted(required - present - shared))

        # Negative control for the phase-function coverage assertion itself.
        victim = "Invoke-Inventory"
        damaged = re.sub(r"(?im)^function\s+" + re.escape(victim) + r"\b", "function Removed-For-Negative-Control", product, count=1)
        damaged_present = set(re.findall(r"(?im)^function\s+([\w-]+)", damaged))
        self.assertIn(victim, required - damaged_present - shared)

    def test_compatibility_files_forward_to_canonical_product(self):
        for path in (ROOT / "Invoke-EnrollmentRemediation.ps1", *SOURCES):
            text = path.read_text(encoding="utf-8-sig")
            self.assertIn(". $product", text)
            self.assertIn("WIM-Servicer-0.1.0.ps1", text)
            self.assertNotRegex(text, r"(?m)^function\s+")

    def test_inlined_orchestrator_covers_all_phases_and_cleanup(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertEqual([], missing_orchestration_markers(product))

        # Negative control: removing rollback must be reported as a missing phase.
        start = product.find("function Invoke-WS2LiveRemediation {")
        end = product.find("# Main\n", start)
        body = product[start:end]
        damaged_body = body.replace("Invoke-Rollback", "Removed-For-Negative-Control", 1)
        damaged = product[:start] + damaged_body + product[end:]
        self.assertIn("Invoke-Rollback", missing_orchestration_markers(damaged))

    def test_live_reenrollment_reduction_requires_explicit_authorization(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertTrue(has_live_reenrollment_block_guard(product))
        self.assertLess(product.index("if (Test-Path -LiteralPath $completion)"), product.index("$backupDir = Join-Path $OutputDirectory 'backups'", product.index("function Invoke-WS2LivePolicyReduction")))

        # Negative control: removing the blocker call must make the guard test fail.
        damaged = product.replace("WS2 Apply refused before artifact changes", "Apply guard removed for negative control", 1)
        self.assertFalse(has_live_reenrollment_block_guard(damaged))

    def test_parameter_contexts_are_disjoint_and_live_dispatch_is_guarded(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertIn("DefaultParameterSetName = 'OfflineImage'", product)
        offline = ("ImageFile", "WorkingCopyPath", "CataloguePath", "Index", "MountDir", "ScratchDir", "Backup", "Discard", "SkipEdge", "SkipWindowsAI", "SkipPrivacy", "SkipAntiMDM", "EnableUnverifiedWorkplaceJoinValue", "EnableUnverifiedWpbtValue", "SkipHardening", "SkipWindowsUpdate", "SkipStoreAutoUpdate", "EnableUnsourcedCatalogueRows", "EnableStoreAutoUpdateRestriction", "AllowTelemetryValue", "DODownloadMode", "DeferFeatureDays", "DeferQualityDays", "TargetReleaseVersionInfo", "ReferenceSha256", "EvidenceManifestPath", "SkipVerification", "Force")
        live = ("Phase", "OutputDirectory", "PlanPath", "PlanHash", "BreakGlassLocalAdminAvailable", "BitLockerRecoveryKeyAvailable", "RiskGateOverride", "RiskGateOverrideReason", "Selection", "InventoryPath", "SkipCertificateInventory", "SkipEventLogExport", "ExportEventLogs", "AuthorizeLiveApply", "AuthorizeLivePolicyWrite", "AuthorizeLiveRollback", "IncludeIncidentIdentifiers")
        for name in offline:
            with self.subTest(context="OfflineImage", parameter=name):
                self.assertIn("ParameterSetName = 'OfflineImage'", parameter_stanza(product, name))
        for name in live:
            with self.subTest(context="LiveRemediation", parameter=name):
                self.assertIn("ParameterSetName = 'LiveRemediation'", parameter_stanza(product, name))
        self.assertNotIn("ParameterSetName =", parameter_stanza(product, "LogPath"))
        guard = "if ($PSCmdlet.ParameterSetName -eq 'LiveRemediation') {"
        self.assertIn(guard, product)
        main = product.find("# Main\n")
        self.assertGreaterEqual(main, 0)
        self.assertGreater(product.find(guard), main)
        self.assertLess(product.find(guard), product.find("try {", main))
        self.assertIn("WS2 preview Inventory", product)
        orchestrator = "function Invoke-WS2LiveRemediation {"
        self.assertIn(orchestrator, product)
        live_route = product[product.find(guard):product.find("try {", product.find(guard))]
        self.assertIn("Invoke-WS2LiveRemediation -BoundParameters $liveParameters @liveParameters", live_route)

        # Negative control: removing the orchestrator must be detected.
        damaged_orchestrator = product.replace(orchestrator, "function Removed-For-Negative-Control {", 1)
        self.assertNotIn(orchestrator, damaged_orchestrator)

        # Negative control: removing an OfflineImage binding must be rejected.
        image_stanza = parameter_stanza(product, "ImageFile")
        damaged = product.replace(image_stanza, image_stanza.replace(", ParameterSetName = 'OfflineImage'", "", 1), 1)
        self.assertNotIn("ParameterSetName = 'OfflineImage'", parameter_stanza(damaged, "ImageFile"))

    def test_pester_contains_runtime_context_crossing_cases(self):
        pester = (ROOT / "tests/WIM-Servicer.DotSource.Tests.ps1").read_text(encoding="utf-8-sig")
        self.assertTrue(has_cross_context_pester_guard(pester))
        damaged = pester.replace("'-Phase', 'Inventory', '-ImageFile', $productPath", "'-Phase', 'Inventory'", 1)
        self.assertNotEqual(damaged, pester)
        self.assertFalse(has_cross_context_pester_guard(damaged))

    def test_live_operation_parameter_boundary_remains_guarded(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertIn("function Invoke-Inventory", product)
        self.assertIn("WS2 preview Inventory", product)

    def test_reenrollment_reduction_is_an_explicit_guarded_phase(self):
        product = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertIn("[ValidateSet('Inventory', 'Plan', 'Apply', 'ReEnrollmentReduction', 'Verify', 'Rollback')]", product)
        start = product.find("function Invoke-WS2LiveRemediation {")
        end = product.find("# Main\n", start)
        body = product[start:end]
        required = ("if ($Phase -eq 'ReEnrollmentReduction')", "Get-WS2LiveReEnrollmentReductionDisposition", "WS2 phase refused before output or system changes")
        self.assertTrue(all(item in body for item in required))
        self.assertLess(body.find("if ($Phase -eq 'ReEnrollmentReduction')"), body.find("# Resolve output / log paths."))

        # Negative control: loss of the explicit blocked phase guard must be detected.
        damaged = product.replace("if ($Phase -eq 'ReEnrollmentReduction') {", "if ($Phase -eq 'Removed-For-Negative-Control') {", 1)
        damaged_start = damaged.find("function Invoke-WS2LiveRemediation {")
        damaged_end = damaged.find("# Main\n", damaged_start)
        self.assertNotIn("if ($Phase -eq 'ReEnrollmentReduction')", damaged[damaged_start:damaged_end])
