"""Delivery records (spec DELIVER-01/02): one per deliverable, identities current."""
import copy
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import deliverables  # noqa: E402

PURPOSES = [
    "Complete single-file production servicer",
    "README and operational runbook",
    "Component registry and coverage schema",
    "G1-G9 research and coverage matrix",
    "Settings catalogue and functionality-impact matrix",
    "WS2 artifact and action matrix",
    "Automated tests, fixtures and pinned analyzer configuration",
    "Engineering ledger, selected memory, candidate and decision records",
    "Residual-risk statement",
    "One consolidated human-validation checklist",
    "Baseline and transition report",
    "Regression and source-retention report",
    "Machine-readable release report",
    "Firmware-variable catalogue",
    "Firmware observation and coverage package",
    "Administrative removal and recovery matrix",
    "Requirement-conservation matrix",
    "Evidence dependency and invalidation report",
    "Transaction and recovery reconciliation evidence",
    "Distribution manifest for the delivered artifact set",
]
FIELDS = ["DeliverableId", "Purpose", "ApplicabilityPredicate", "Location", "Version", "ContentIdentity",
          "ImplementationIdentity", "Dependencies", "ValidationRequirements", "ValidationResults",
          "EvidenceReferences", "CurrentStatus", "Limitations", "DeliveryInterface", "DeliveryVerification"]
STALE_HINT = "; run python3 tools/release_status.py --repin"


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


class DeliveryRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = load(deliverables.RECORDS)
        cls.records = cls.document["deliverables"]

    def test_one_complete_record_per_deliverable(self):
        self.assertEqual([r["DeliverableId"] for r in self.records], [f"DEL-{n:02d}" for n in range(1, 21)])
        self.assertEqual([r["Purpose"] for r in self.records], PURPOSES)
        ids = {r["DeliverableId"] for r in self.records}
        gates = {g["GateId"] for g in load("state/RELEASE.json")["release_gates"]}
        for record in self.records:
            name = record["DeliverableId"]
            with self.subTest(deliverable=name):
                self.assertEqual(sorted(record), sorted(FIELDS))
                self.assertTrue(set(record["Dependencies"]) <= ids - {name})
                self.assertTrue(set(record["ValidationResults"]) <= gates)
                for reference in record["EvidenceReferences"]:
                    self.assertTrue((ROOT / reference).is_file(), reference)
                self.assertIn(record["CurrentStatus"], ("Delivered", "Partial", "NotProduced"))
                if record["CurrentStatus"] != "Delivered":
                    self.assertTrue(record["Limitations"], "an incomplete deliverable says what is missing")

    def test_identities_are_current(self):
        self.assertEqual(deliverables.check(self.document), [], STALE_HINT)

    def test_stale_identity_and_missing_file_are_reported(self):
        damaged = copy.deepcopy(self.document)
        damaged["deliverables"][0]["ContentIdentity"]["sha256"] = "0" * 64
        damaged["deliverables"][1]["Location"] = ["docs/does-not-exist.md"]
        errors = deliverables.check(damaged)
        self.assertIn("DEL-01: ContentIdentity is stale", errors)
        self.assertIn("DEL-02: no file for docs/does-not-exist.md", errors)
        manifest = load(deliverables.MANIFEST)
        manifest["files"][0]["sha256"] = "0" * 64
        self.assertTrue(any("is stale" in e for e in deliverables.check(self.document, recorded_manifest=manifest)))

    def test_one_production_script_with_the_required_name(self):
        scripts = [p.name for p in ROOT.glob("WIM-Servicer-*.ps1")]
        self.assertEqual(scripts, [deliverables.PRODUCT])
        self.assertRegex(scripts[0], re.compile(r"^WIM-Servicer-\d+\.\d+\.\d+\.ps1$"))

    def test_release_record_reports_the_same_statuses(self):
        self.assertEqual(load("state/RELEASE.json")["delivery_results"],
                         [{"DeliverableId": r["DeliverableId"], "Status": r["CurrentStatus"]} for r in self.records])


if __name__ == "__main__":
    unittest.main()
