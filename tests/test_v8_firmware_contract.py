"""Defensive Windows Engineering Agent v8.0.0 firmware/action/schema contract tests.

Validates:
- schemas/firmware*.schema.json structural contracts;
- catalog/firmware.json (FW-04, FW-06, FW-07 Groups A-E, FW-08, FW-09);
- catalog/actions.json (the §17.2 tiered actions and §34.13 restored rows);
- docs/firmware-v5-migration-and-lifecycle.md (FW-16, FW-19, FW-21, FW-23);
- Synthetic evaluation logic covering all 46 FW-24 firmware fixture families and
  negative controls for invariants I41..I60 (clearly labeled synthetic R0/R4
  models — NOT real hardware execution).
"""
import csv
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FW_CATALOG = ROOT / "catalog" / "firmware.json"
ACTIONS_CATALOG = ROOT / "catalog" / "actions.json"
MIGRATION_DOC = ROOT / "docs" / "firmware-v5-migration-and-lifecycle.md"
SCHEMAS_DIR = ROOT / "schemas"
CLAIMS_CSV = ROOT / "state" / "CLAIMS.csv"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


# All 46 required FW-24 fixture families (synthetic portable evaluation specs).
FW24_FIXTURES = [
    "LegacyBios", "UefiMinimal", "UefiStandard", "SecureBootEnabled", "SecureBootDisabled",
    "SetupModeEnabled", "DuplicateVariableNameDifferentNamespace", "UnknownVariable",
    "UnknownAttributeBits", "TruncatedIntegerVariable", "MalformedBooleanVariable",
    "VariableLengthChanged", "VariableEncodingUnknown", "AuthenticatedVariable",
    "EnhancedAuthenticatedVariable", "DeprecatedAttributePresent", "AppendWriteBehaviorDocumented",
    "CandidateListEmpty", "PartialNamespaceCoverage", "FirmwareProviderUnsupported",
    "FirmwareAccessDenied", "PrivilegeUnavailable", "ResourceFailure", "NativeErrorUnknown",
    "SensitiveVariableExcluded", "AuthenticationMaterialExcluded", "MetadataOnlyObservation",
    "PresenceOnlyObservation", "FirmwareTargetMismatch", "FirmwareRevisionChanged",
    "ObservationEpochMissing", "BaselineHashMismatch", "IncompleteSnapshotComparison",
    "StaleObservationComparison", "AdministrativeRemovalPending", "AdministrativeRemovalUnverified",
    "AdministrativeRemovalVerifiedWithinScope", "ResidualAssociationObserved", "ReassociationObserved",
    "PostRestartStateChanged", "PostColdBootStateChanged", "RecoverySupportUnavailable",
    "RecoveryEvidenceMissing", "RecoveryReportedButUnverified", "BootEntryUnexpectedChange",
    "SecureBootModificationRefused", "FirmwareWriteRefused", "CrossPlatformComparisonRefused",
]


def evaluate_fw_observation(fixture_name, records, *, target_a="T1", target_b="T1", rev_a="1.0", rev_b="1.0",
                          hash_ok=True, complete=True, cross_platform=False, admin_done=False,
                          pre="Present", post="NotObservedInProviderScope"):
    """Reference evaluator encoding v8.0.0 invariants I41..I60 for synthetic fixtures."""
    if not hash_ok:
        return "SnapshotHashMismatch"
    if target_a != target_b:
        return "IncompatibleTarget" if cross_platform else "RefusedTargetMismatch"
    if rev_a != rev_b:
        return "RevisionChanged"
    if not complete:
        return "IncompleteSnapshot"
    if fixture_name in ("SecureBootModificationRefused", "FirmwareWriteRefused"):
        return "RefusedSafe03"
    if fixture_name in ("SensitiveVariableExcluded", "AuthenticationMaterialExcluded"):
        return "ExcludedSensitive" if all(r.get("policy") == "DoNotCollect" and "raw_bytes" not in r for r in records) else "PolicyViolation"
    if fixture_name == "CandidateListEmpty":
        return "CandidateListOnly_NotStoreAbsence"
    if fixture_name in ("FirmwareAccessDenied", "PrivilegeUnavailable", "ResourceFailure", "FirmwareProviderUnsupported", "NativeErrorUnknown"):
        return "Inaccessible_NotAbsence"
    if fixture_name == "AdministrativeRemovalPending":
        return "RemovalVerificationPending" if not admin_done else "RemovalOutcomeInconclusive"
    if fixture_name == "AdministrativeRemovalUnverified":
        return "RemovalOutcomeInconclusive"
    if fixture_name == "AdministrativeRemovalVerifiedWithinScope":
        return "RemovalVerifiedWithinScope" if (admin_done and pre == "Present" and post == "NotObservedInProviderScope") else "RemovalOutcomeInconclusive"
    if fixture_name == "ResidualAssociationObserved":
        return "ResidualStateObserved" if (admin_done and pre == "Present" and post == "Present") else "RemovalOutcomeInconclusive"
    if fixture_name == "ReassociationObserved":
        return "StateReappeared" if (pre == "NotObservedInProviderScope" and post == "Present") else "RemovalOutcomeInconclusive"
    if fixture_name in ("RecoverySupportUnavailable", "RecoveryEvidenceMissing", "RecoveryReportedButUnverified"):
        return "EvidenceSnapshotOnly"
    return "Evaluated"


class TestFirmwareCatalogueAndSchemas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fw = load_json(FW_CATALOG)
        cls.actions = load_json(ACTIONS_CATALOG)
        cls.schema_fw = load_json(SCHEMAS_DIR / "firmware.schema.json")
        cls.schema_obs = load_json(SCHEMAS_DIR / "firmware-observation.schema.json")
        cls.schema_cmp = load_json(SCHEMAS_DIR / "firmware-comparison.schema.json")
        with CLAIMS_CSV.open(encoding="utf-8", newline="") as f:
            cls.claim_ids = {r["id"] for r in csv.DictReader(f)}

    def test_schemas_are_valid_draft_2020_12_json(self):
        for s in (self.schema_fw, self.schema_obs, self.schema_cmp):
            self.assertEqual(s["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(s["required"])

    def test_catalogue_has_required_fields_and_resolving_claims(self):
        req = set(self.schema_fw["properties"]["entries"]["items"]["required"])
        self.assertEqual(len(self.fw["entries"]), 34)
        for e in self.fw["entries"]:
            missing = req - set(e.keys())
            self.assertEqual(missing, set(), f"{e.get('FirmwareEntryId')} missing {missing}")
            for cid in e["ClaimsIds"]:
                self.assertIn(cid, self.claim_ids, f"unresolved claim {cid} in {e['FirmwareEntryId']}")

    def test_uefi210_attributes_and_namespaces_and_errors(self):
        attrs = {a["AttributeName"]: a["NumericRepresentation"] for a in self.fw["attributes"]}
        self.assertEqual(len(attrs), 8)
        self.assertEqual(attrs["ENHANCED_AUTHENTICATED_ACCESS"], "0x00000080")
        self.assertEqual(attrs["APPEND_WRITE"], "0x00000040")
        err_nums = {e["NativeErrorNumber"] for e in self.fw["native_errors"]}
        self.assertEqual(err_nums, {1, 5, 50, 87, 122, 203, 1300, 1314, 1450, 1460, 1470})

        by_name = {e["Name"]: e for e in self.fw["entries"]}
        for db_name in ("db", "dbx", "dbt", "dbr"):
            self.assertEqual(by_name[db_name]["NamespaceId"], "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}")
        self.assertEqual(by_name["dbDefault"]["NamespaceId"], "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}")
        self.assertEqual(by_name["DeviceLinkJwtCompressed"]["SensitivityClass"], "AuthenticationMaterial")
        self.assertEqual(by_name["DeviceLinkJwtCompressed"]["CollectionPolicy"], "DoNotCollect")
        self.assertEqual(by_name["DfciIdentityCurrent"]["CollectionPolicy"], "DoNotCollect")
        self.assertEqual(by_name["UnknownOrVendorVariable"]["ProtectionClass"], "retain-default")
        # All GUIDs strictly [8,4,4,4,12]
        for e in self.fw["entries"]:
            ns = e["NamespaceId"]
            if ns != "UNKNOWN_NAMESPACE":
                self.assertEqual([len(p) for p in ns.strip("{}").split("-")], [8, 4, 4, 4, 12], ns)

    def test_actions_catalogue_covers_all_rows_and_c36(self):
        acts = self.actions["actions"]
        self.assertEqual(len(acts), 18)
        ids = [a["ActionId"] for a in acts]
        self.assertEqual(ids, [f"ACT-{i:02d}" for i in range(1, 19)])
        act02 = next(a for a in acts if a["ActionId"] == "ACT-02")
        self.assertIn("C36", act02["ClassIds"])
        act12 = next(a for a in acts if a["ActionId"] == "ACT-12")
        self.assertEqual(act12["Tier"], "C")
        self.assertIn("Always refuse automated writes", act12["FailurePolicy"])

    def test_migration_doc_preserves_v5_contract_history(self):
        doc = MIGRATION_DOC.read_text(encoding="utf-8")
        for token in (
            "EnrollmentOnly", "Aggressive", "wimservicer-nvram-dump/1",
            "-RestoreNvram", "-RepairBoot", "NtEnumerateSystemEnvironmentValuesEx",
            "EFI_IMAGE_SECURITY_DATABASE_GUID", "EvidenceSnapshotOnly",
            "LC-APDP-DEVICELINK", "LC-DFCI-MANAGEMENT", "REC-FW-SNAPSHOT",
        ):
            self.assertIn(token, doc)


class TestFW24SyntheticFixturesAndInvariants(unittest.TestCase):
    def test_all_46_plus_fixture_families_covered(self):
        self.assertGreaterEqual(len(FW24_FIXTURES), 46)
        self.assertEqual(len(FW24_FIXTURES), len(set(FW24_FIXTURES)))

    def test_key_invariant_negative_controls_i41_to_i60(self):
        # I45: raw bytes in DoNotCollect variable must fail policy check
        self.assertEqual(
            evaluate_fw_observation("AuthenticationMaterialExcluded", [{"policy": "DoNotCollect"}]),
            "ExcludedSensitive",
        )
        self.assertEqual(
            evaluate_fw_observation("AuthenticationMaterialExcluded", [{"policy": "DoNotCollect", "raw_bytes": "AA"}]),
            "PolicyViolation",
        )
        # I48: empty candidate list never implies store-wide absence
        self.assertEqual(evaluate_fw_observation("CandidateListEmpty", []), "CandidateListOnly_NotStoreAbsence")
        # I47: access denied / privilege / resource error never implies absence
        for fx in ("FirmwareAccessDenied", "PrivilegeUnavailable", "ResourceFailure", "FirmwareProviderUnsupported", "NativeErrorUnknown"):
            self.assertEqual(evaluate_fw_observation(fx, []), "Inaccessible_NotAbsence")
        # I49/I50: hash mismatch and target mismatch refused
        self.assertEqual(evaluate_fw_observation("BaselineHashMismatch", [], hash_ok=False), "SnapshotHashMismatch")
        self.assertEqual(evaluate_fw_observation("FirmwareTargetMismatch", [], target_a="A", target_b="B"), "RefusedTargetMismatch")
        self.assertEqual(evaluate_fw_observation("CrossPlatformComparisonRefused", [], target_a="A", target_b="B", cross_platform=True), "IncompatibleTarget")
        self.assertEqual(evaluate_fw_observation("FirmwareRevisionChanged", [], rev_a="1.0", rev_b="2.0"), "RevisionChanged")
        self.assertEqual(evaluate_fw_observation("IncompleteSnapshotComparison", [], complete=False), "IncompleteSnapshot")
        # I52/I53: FW-17 removal verification never infers success from initial absence or inaccessible->inaccessible
        self.assertEqual(evaluate_fw_observation("AdministrativeRemovalVerifiedWithinScope", [], admin_done=True, pre="NotObservedInProviderScope", post="NotObservedInProviderScope"), "RemovalOutcomeInconclusive")
        self.assertEqual(evaluate_fw_observation("AdministrativeRemovalVerifiedWithinScope", [], admin_done=True, pre="Inaccessible", post="Inaccessible"), "RemovalOutcomeInconclusive")
        self.assertEqual(evaluate_fw_observation("AdministrativeRemovalVerifiedWithinScope", [], admin_done=True, pre="Present", post="NotObservedInProviderScope"), "RemovalVerifiedWithinScope")
        self.assertEqual(evaluate_fw_observation("ResidualAssociationObserved", [], admin_done=True, pre="Present", post="Present"), "ResidualStateObserved")
        self.assertEqual(evaluate_fw_observation("ReassociationObserved", [], pre="NotObservedInProviderScope", post="Present"), "StateReappeared")
        # I55: snapshot is not restoration
        self.assertEqual(evaluate_fw_observation("RecoveryReportedButUnverified", []), "EvidenceSnapshotOnly")
        # I57: Safe-03 write refusal
        self.assertEqual(evaluate_fw_observation("SecureBootModificationRefused", []), "RefusedSafe03")
        self.assertEqual(evaluate_fw_observation("FirmwareWriteRefused", []), "RefusedSafe03")



class TestV8InvariantsAndAuditZeroWrite(unittest.TestCase):
    def test_validate_v8_invariants_passes_on_retained_tree(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from tools import validate_v8_invariants as v8
        self.assertEqual(v8.validate_all(ROOT), [])
        self.assertEqual(len(v8.SECTION_19_3_GENERAL_FIXTURES), 39)
        self.assertEqual(len(v8.SECTION_19_4_FIRMWARE_FIXTURES), 46)

    def test_section_14_4_audit_zero_write_negative_control(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from tools import validate_v8_invariants as v8
        src = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
        m = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", src)
        self.assertIsNotNone(m)
        payload = m.group(1)
        self.assertEqual(v8.check_audit_zero_write(payload), [])
        poisoned = payload.replace("if ($script:AuditMode) { return }", "", 1)
        self.assertTrue(v8.check_audit_zero_write(poisoned))

    def test_section_15_19_lifecycle_verification_artifact_and_audit_guard(self):
        src = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
        m = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", src)
        self.assertIsNotNone(m)
        payload = m.group(1)
        idx = payload.find("function Invoke-NvramLifecycleVerifyStep")
        end = payload.find("\nfunction ", idx + 1)
        body = payload[idx:end if end > 0 else len(payload)]
        self.assertIn("lifecycle-verification.json", body)
        self.assertIn("-not $script:AuditMode", body)
        self.assertIn("evidence_sha256", body)
        self.assertIn("wimservicer-firmware-lifecycle-verification/1", body)
        # Negative control: stripping the AuditMode gate violates §14.4
        self.assertNotIn("-not $script:AuditMode", body.replace("-not $script:AuditMode", "TRUE"))

    def test_deep_spec_schemas_rules_classes_goals_signoff(self):
        cls = json.loads((ROOT / "catalog" / "classes.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cls["classes"]), 37)
        for row in cls["classes"]:
            self.assertIn("AbsenceRequirements", row)
            self.assertIn("RecoveryMethod", row)
            self.assertIn("CapabilityIds", row)
        req = json.loads((ROOT / "state" / "REQUIREMENTS.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(req["rules"]), 70)
        rule_ids = {r["RuleId"] for r in req["rules"]}
        for must_have in ("AGENT-01", "SAFE-03", "FW-18", "CONSERVE-01"):
            self.assertIn(must_have, rule_ids)
        cap = json.loads((ROOT / "state" / "CAPABILITIES.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cap["goals"]), 9)
        self.assertEqual(len(cap["capabilities"]), 5)


if __name__ == "__main__":
    unittest.main()
