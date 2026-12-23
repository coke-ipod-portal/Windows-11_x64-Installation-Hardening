"""WS2 approval-chain wiring (spec 2.2, 14.4-14.6).

Source-level only. tests/WS2.Approval.Tests.ps1 exercises every refusal and
tests/ws2-transaction-e2e.ps1 runs a real Plan and Apply.
"""
import unittest

from test_servicing_transaction import COMMIT, COPY, PRODUCT, body, ordered

AUTH_01_FIELDS = (
    "AuthorizationId", "Domain", "Action", "TargetIdentity", "SourceIdentity",
    "WorkingCopyIdentity", "IndexIdentity", "PlanCoreDigest", "ConfigurationDigest",
    "Scope", "PermittedEnvironment", "IssuedAtUtc", "ExpiresAtUtc", "Validity",
    "Constraints", "Consequences", "RecoveryRequirement", "EvidenceReference",
    "ReplayPolicy",
)
PLAN_COMPARE = "(Get-WS2RecordDigest -Record $planCore) -cne [string]$reviewedPlan.PlanCoreDigest"


def approval_wiring_holds(source):
    """Checked before the copy, checked again and marked used before the commit,
    and PlanCore compared before the first write."""
    owner = body(source, "Invoke-WS2ImageTransaction")
    runner = body(source, "Invoke-WS2OfflineRemediation")
    return (
        ordered(owner, "Read-WS2ReviewedPlan -PlanPath", "New-WS2ApprovedPlanEnvelope", "Assert-WS2ApprovedPlanEnvelope",
                "Refusing to overwrite existing evidence file", "'ws2-offline-approval.json') -Json", COPY)
        and ordered(owner, "if ($commits -and $phaseExit -eq 0) {", "Assert-WS2ApprovedPlanEnvelope",
                    "Write-WS2AuthorizationConsumption", COMMIT)
        and ordered(runner, "New-WS2PlanCore", PLAN_COMPARE,
                    "Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName")
    )


class ApprovalWiringTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_approval_is_checked_before_copy_write_and_commit(self):
        self.assertTrue(approval_wiring_holds(self.source))
        for damaged in (self.source.replace(PLAN_COMPARE, "$false"),
                        self.source.replace("            Write-WS2AuthorizationConsumption -Path", "            #", 1)):
            self.assertNotEqual(damaged, self.source)
            self.assertFalse(approval_wiring_holds(damaged))

    def test_authorization_record_has_every_auth01_field(self):
        record = body(self.source, "New-WS2ExecutionAuthorization")
        for field in AUTH_01_FIELDS:
            self.assertRegex(record, r"\n\s+%s\s*= " % field, field)
        # Only the offline working-copy domain is ever issued.
        self.assertEqual(1, self.source.count("Domain = '"))
        self.assertIn("Domain = 'OfflineWorkingCopy'", record)
        self.assertIn("ReplayPolicy = 'SingleCommit'", record)

    def test_configuration_digest_covers_the_script_and_every_catalogue(self):
        digest = body(self.source, "Get-WS2ConfigurationDigest")
        for marker in ("Get-Sha256FileHex -Path $PSCommandPath", "'catalog\\probes.json'", "$binding.CatalogueSha256",
                       "$binding.ClassRegistrySha256", "$binding.FirmwareCatalogueSha256", "$binding.CoverageSha256"):
            self.assertIn(marker, digest)
        binding = body(self.source, "Get-WS2PlanRegistryBinding")
        self.assertIn("'WIM-Servicer-Catalogue.json'", binding)

    def test_plan_core_is_deterministic_and_complete(self):
        core = body(self.source, "New-WS2PlanCore")
        for marker in ("SourceIdentity", "WorkingCopyBaselineIdentity", "TargetIdentity", "IndexIdentity",
                       "InventoryHash", "CoverageHash", "RegistryHash", "CatalogueHash", "FirmwareCatalogueHash",
                       "PolicyVersion", "ApplicableClaimRevisions", "RequestedScope"):
            self.assertIn(marker, core)
        for volatile in ("RunId", "UtcNow", "Get-Date", "Path"):
            self.assertNotIn(volatile, core, volatile)
        before = body(self.source, "Get-WS2PlanObservedBefore")
        self.assertIn("Assert-NoImageLinkPath -ImageRoot $ImageRoot", before)
        risk = body(self.source, "New-WS2RiskDecision")
        self.assertIn("'Blocked'", risk)
        self.assertIn("ConvertFrom-WS2UtcText", body(self.source, "Assert-WS2ApprovedPlanEnvelope"))


if __name__ == "__main__":
    unittest.main()
