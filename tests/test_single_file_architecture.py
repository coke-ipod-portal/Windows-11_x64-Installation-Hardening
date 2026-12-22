"""Contract checks for the mounted-image-only WS2 implementation.

These source checks do not establish PowerShell runtime equivalence. Windows
PowerShell 5.1 parser/Pester and real mounted-WIM validation remain human gates.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
# Single-file architecture: no separate production entry points or modules.
# These paths must NOT exist; all production logic lives in PRODUCT.
RETIRED_SHIMS = (ROOT / "Invoke-EnrollmentRemediation.ps1", ROOT / "src/HardeningHelpers.psm1", ROOT / "src/RegistryStateAdapter.psm1")
SHARED_REQUIRED = set("New-HardeningRunId Get-FileHashSha256Hex Get-Sha256FileHex Get-Sha256StringHex Add-FileLine Write-JsonEventLogLine Write-HumanTranscriptLine Export-EvidenceManifest Import-SettingsCatalogue ConvertTo-RegistryValueSnapshot Get-RegistryValueRestorePlan Assert-AllowListedPolicyValue Resolve-RegistrySubPath Read-RegistryPolicyValueState Save-RegistryPolicyValueSnapshot ConvertFrom-SnapshotDocument Set-RegistryPolicyValueState Remove-RegistryPolicyValueState Remove-NewEmptyRegistryPolicyKey Restore-RegistryPolicyValueSnapshot".split())


def missing_functions(product_text):
    available = set(re.findall(r"(?im)^function\s+([\w-]+)", product_text))
    return sorted(SHARED_REQUIRED - available)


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
    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_shared_ws2_and_registry_functions_remain_in_product(self):
        self.assertEqual([], missing_functions(self.product))
        damaged = re.sub(r"(?im)^function\s+New-HardeningRunId\b", "function Removed-For-Negative-Control", self.product, count=1)
        self.assertIn("New-HardeningRunId", missing_functions(damaged))

    def test_live_endpoint_entrypoint_and_parameter_set_are_removed(self):
        forbidden = ("LiveRemediation", "Invoke-WS2LiveRemediation", "Invoke-WS2LivePolicyReduction", "Get-WS2LiveReEnrollmentReductionDisposition", "AuthorizeLiveApply", "AuthorizeLivePolicyWrite", "AuthorizeLiveRollback")
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, self.product)
        self.assertIn("function Invoke-WS2OfflineRemediation {", self.product)
        # Negative control: a restored live route is caught.
        damaged = self.product + "\nfunction Invoke-WS2LiveRemediation { }\n"
        self.assertIn("Invoke-WS2LiveRemediation", damaged)

    def test_parameter_sets_are_offline_image_or_mounted_wim_only(self):
        self.assertIn("DefaultParameterSetName = 'OfflineImage'", self.product)
        offline_image = ("ImageFile", "WorkingCopyPath", "CataloguePath", "Index", "MountDir", "ScratchDir", "Backup", "Discard", "SkipEdge", "SkipWindowsAI", "SkipPrivacy", "SkipAntiMDM", "EnableUnverifiedWorkplaceJoinValue", "EnableUnverifiedWpbtValue", "SkipHardening", "SkipWindowsUpdate", "SkipStoreAutoUpdate", "EnableUnsourcedCatalogueRows", "EnableStoreAutoUpdateRestriction", "EnableNetworkProtection", "AllowTelemetryValue", "DODownloadMode", "DeferFeatureDays", "DeferQualityDays", "TargetReleaseVersionInfo", "ReferenceSha256", "EvidenceManifestPath", "SkipVerification", "Force")
        offline_ws2 = ("Phase", "OutputDirectory", "PlanPath", "PlanHash", "OfflineRecoverySourceAvailable", "RiskGateOverride", "RiskGateOverrideReason", "InventoryPath", "SkipCertificateInventory", "AuthorizeOfflineApply", "AuthorizeOfflinePolicyWrite", "ImageFile", "WorkingCopyPath", "Index", "MountDir", "Discard", "ReferenceSha256")
        for name in offline_image:
            with self.subTest(context="OfflineImage", parameter=name):
                self.assertIn("ParameterSetName = 'OfflineImage'", parameter_stanza(self.product, name))
        for name in offline_ws2:
            with self.subTest(context="OfflineRemediation", parameter=name):
                self.assertIn("ParameterSetName = 'OfflineRemediation'", parameter_stanza(self.product, name))
        for name in ("ImageFile", "Index", "Phase"):
            self.assertIn("Mandatory = $true, ParameterSetName = 'OfflineRemediation'", parameter_stanza(self.product, name))
        # WS2 takes no mounted path or hive alias: the run mounts its own copy.
        for name in ("ImageRoot", "SystemHiveName", "SoftwareHiveName"):
            self.assertEqual("", parameter_stanza(self.product, name))
        self.assertNotIn("ParameterSetName =", parameter_stanza(self.product, "LogPath"))
        self.assertNotIn("ParameterSetName = 'OfflineImage'", parameter_stanza(self.product, "Phase"))
        # Negative control: WS1-only options never join the WS2 set.
        for name in ("Backup", "ScratchDir", "KitchenSink", "SkipVerification", "Force"):
            self.assertNotIn("ParameterSetName = 'OfflineRemediation'", parameter_stanza(self.product, name))

    def test_main_dispatch_has_only_offline_ws2_adapter(self):
        main = self.product.find("# Main\n")
        self.assertGreaterEqual(main, 0)
        dispatch = self.product[main:]
        self.assertIn("if ($PSCmdlet.ParameterSetName -eq 'OfflineRemediation') {", dispatch)
        self.assertIn("Invoke-WS2ImageTransaction -BoundParameters $offlineParameters", dispatch)
        self.assertNotIn("Invoke-WS2Live", dispatch)
        self.assertNotIn("live preview", dispatch.lower())
        damaged = dispatch.replace("Invoke-WS2ImageTransaction -BoundParameters $offlineParameters", "Invoke-WS2LiveRemediation", 1)
        self.assertIn("Invoke-WS2LiveRemediation", damaged)

    def test_offline_ws2_adapter_uses_offline_helpers_and_no_live_calls(self):
        start = self.product.find("function Invoke-WS2OfflineRemediation {")
        end = self.product.find("# Main\n", start)
        self.assertGreaterEqual(start, 0)
        body = self.product[start:end]
        required = (
            "Get-OfflineEnrollmentInventory", "Get-OfflineScheduledTaskInventory",
            "Get-OfflineCertificateInventory", "Get-OfflineServiceInventory",
            "Get-OfflineRunKeyInventory", "Get-OfflineWinlogonPersistenceInventory",
            "Get-OfflineAutoLogonInventory", "Get-OfflineLsaPersistenceInventory",
            "Get-OfflinePrintMonitorInventory", "Get-OfflineTimeProviderInventory",
            "Get-OfflineProvisioningPackageInventory", "Get-OfflineControlSet",
            "Mount-OfflineHive", "Dismount-OfflineHive", "Get-WS2ReEnrollmentPolicyRows",
            "Add-OfflinePolicyValue", "Test-OfflinePolicyValue",
        )
        self.assertTrue(all(item in body for item in required))
        forbidden = ("Get-EntraJoinState", "Get-MdmEnrollmentInventory", "Get-OmadmAccountInventory", "Get-EnrollmentScheduledTaskInventory", "Get-EnrollmentCertificateInventory", "Get-ManagementAgentInventory", "Get-PushedPolicyInventory", "Get-PerUserArtifactInventory", "Get-EnrollmentEventLogInventory", "Invoke-Inventory", "Invoke-Plan", "Invoke-Apply", "Invoke-Verify", "Invoke-Rollback", "IncludeIncidentIdentifiers")
        for token in forbidden:
            with self.subTest(forbidden=token):
                self.assertNotIn(token, body)
        # The offline adapter must not execute dsregcmd; its documentation may name the
        # command to state that runtime state is not fabricated.
        self.assertNotRegex(body, r"(?im)^\s*(?:&\s*)?dsregcmd(?:\.exe)?\b")
        # Negative control: an actual invocation is rejected by the call-pattern check.
        damaged = body + "\n& dsregcmd.exe /status\n"
        self.assertRegex(damaged, r"(?im)^\s*(?:&\s*)?dsregcmd(?:\.exe)?\b")

    def test_offline_apply_requires_explicit_authorization_before_writes(self):
        guard = "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required."
        for name, first_write in (("Invoke-WS2ImageTransaction", "[System.IO.File]::Copy($source, $working, $false)"),
                                  ("Invoke-WS2OfflineRemediation", "Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName")):
            start = self.product.find("function %s {" % name)
            body = self.product[start:self.product.find("\n}\n", start)]
            self.assertIn(guard, body)
            self.assertLess(body.find(guard), body.find(first_write))
            self.assertNotIn(guard, body.replace(guard, "authorization guard removed", 1))

    def test_reenrollment_rows_converge_with_ws1_catalogue_subset(self):
        start = self.product.find("function Get-WS2ReEnrollmentPolicyRows {")
        end = self.product.find("function Invoke-WS2OfflineRemediation {", start)
        self.assertGreaterEqual(start, 0)
        helper = self.product[start:end]
        rows = re.findall(r"\@\{ Path = 'HKLM:\\SOFTWARE\\([^']+)'; Name = '([^']+)'; Data = (\d+); Claim = '([^']+)' \}", helper)
        self.assertEqual(3, len(rows), "curated WS2 set must remain exactly three sourced policy rows")
        ws1 = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8"))
        catalogue = {(r["path"], r["name"], str(r["data"])) for r in ws1["settings"] if r.get("category") == "AntiMDM"}
        for path, name, data, _claim in rows:
            self.assertIn((path, name, data), catalogue)
            self.assertTrue(path.startswith("Policies\\Microsoft\\Windows\\"))
        # Negative control: an invented value is not in the WS1 catalogue subset.
        self.assertNotIn(("Policies\\Microsoft\\Windows\\MDM", "InventedValue", "1"), catalogue)

    def test_compatibility_shims_do_not_exist(self):
        for path in RETIRED_SHIMS:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertFalse(path.exists(), "single-file architecture: retired shim must not be reintroduced")

    def test_offline_whim_adapter_is_part_of_the_outer_workstream(self):
        self.assertIn("# --- OfflineRemediation parameter set (WS2 against a mounted working copy", self.product)
        self.assertIn("Invoke-WS2OfflineRemediation", self.product)
        self.assertIn("Nested WS2 offline phase", self.product)
