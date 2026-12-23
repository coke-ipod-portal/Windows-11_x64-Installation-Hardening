"""Every catalogue, registry and release record conforms to its schema."""
import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import schema_check  # noqa: E402

PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"

CAT02_FIELDS = """Id Goals CapabilityIds Name Category Scope Tier Window TargetType Hive Path ValueName
ValueType DesiredData PolicyOrPreference Purpose Mechanism ThreatAddressed Applicability
RequiredBuildEvidence RequiredEditionEvidence PreFirstBootRequired PreFirstBootReason Sources ClaimsIds
EvidenceLabels DefaultState OptIn Prerequisites Dependencies Limitations UncoveredPaths
FunctionalityImpact SkipHow BackupMethod RecoveryMethod OfflineValidation RuntimeValidation
ResearchStatus ActionEligibility""".split()
CAT03_FIELDS = """Id Name Description Goals CapabilityIds Locators EnumerationMethods CoverageBoundary
LinkagePredicates HistoricalDisposition Disposition Tier Window OptIn SafetyClass ProtectedComponent
Dependencies Evidence ClaimsIds LocatorClaimsIds AttributionClaimsIds DispositionClaimsIds
VerificationClaimsIds RecoveryClaimsIds SkipHow Limitations ApplicabilityPredicate AbsenceRequirements
ActionEligibility VerificationMethod RecoveryMethod""".split()


class SchemaContracts(unittest.TestCase):
    def test_every_document_conforms(self):
        self.assertEqual(schema_check.check_all(), [])

    def test_negative_controls_are_rejected(self):
        schema = schema_check.load("schemas/classes.schema.json")
        document = schema_check.load("catalog/classes.json")
        document["classes"][0]["Tier"] = "D"
        document["classes"][1]["Surprise"] = True
        del document["classes"][2]["HistoricalDisposition"]
        problems = schema_check.errors(document, schema)
        self.assertEqual(len(problems), 3, problems)

    def test_one_pair_mode_reports_violations(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as out:
            schema = Path(directory) / "s.json"
            document = Path(directory) / "d.json"
            schema.write_text('{"type": "object", "required": ["a"], "additionalProperties": false, "properties": {"a": {"type": "string"}}}')
            document.write_text('\ufeff{"a": "x"}', encoding="utf-8")
            self.assertEqual(0, schema_check.main([str(schema), str(document)]))
            document.write_text('{"b": 1}', encoding="utf-8")
            self.assertEqual(1, schema_check.main([str(schema), str(document)]))
            self.assertIn("unexpected property b", out.getvalue())
            self.assertEqual(2, schema_check.main([str(schema)]))

    def test_unimplemented_keywords_are_refused_not_ignored(self):
        with self.assertRaises(schema_check.SchemaError):
            schema_check.errors(1, {"maximum": 0})

    def test_booleans_are_not_integers(self):
        self.assertTrue(schema_check.errors(True, {"type": "integer"}))
        self.assertTrue(schema_check.errors(True, {"const": 1}))

    def test_settings_schema_accounts_for_every_cat02_field(self):
        schema = schema_check.load("schemas/settings.schema.json")
        mapping = schema["x-cat02-field-map"]
        self.assertEqual(sorted(mapping), sorted(CAT02_FIELDS))
        row = schema["properties"]["settings"]["items"]["properties"]
        for field, source in mapping.items():
            self.assertRegex(source, r"^(row|constant|gap):")
            for name in re.findall(r"row:(\w+)", source):
                self.assertIn(name, row, field)

    def test_class_schema_requires_every_cat03_field(self):
        schema = schema_check.load("schemas/classes.schema.json")
        required = schema["properties"]["classes"]["items"]["required"]
        self.assertEqual([f for f in CAT03_FIELDS if f not in required], [])

    def test_actions_name_real_helpers_and_known_dependencies(self):
        actions = schema_check.load("catalog/actions.json")["actions"]
        source = PRODUCT.read_text(encoding="utf-8-sig")
        functions = set(re.findall(r"(?m)^\s*function (?:global:)?([A-Za-z0-9-]+)", source))
        ids = [a["ActionId"] for a in actions]
        self.assertEqual(len(ids), len(set(ids)))
        for action in actions:
            self.assertEqual([h for h in action["SharedHelpers"] if h not in functions], [], action["ActionId"])
            self.assertEqual([d for d in action["Dependencies"] if d not in ids], [], action["ActionId"])

    def test_snapshot_diff_is_identical_in_host_and_payload(self):
        source = PRODUCT.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
        blocks = re.findall(r"# BEGIN nvram-snapshot-diff.*?# END nvram-snapshot-diff", source, re.S)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0], blocks[1])


if __name__ == "__main__":
    unittest.main()
