"""Readiness derivation: positive and negative cases (governing prompt 31.4, 34.20)."""
import copy
import json
from pathlib import Path
import unittest

from tools import release_status as rs

ROOT = Path(__file__).resolve().parents[1]
ART = "A" * 64


def gate(gate_id, outcome="PASS", verifier="ci", freshness="current", artifact=ART, evidence=("run",)):
    return {
        "GateId": gate_id, "RequirementIds": ["R"], "CapabilityIds": ["C"], "Applicability": "True",
        "Mandatory": True, "ExpectedCondition": "x", "ObservedCondition": "y", "Outcome": outcome,
        "ArtifactIdentity": artifact, "VerifierIdentity": verifier,
        "EvidenceReferences": list(evidence), "CheckedAtUtc": "2026-12-22T00:00:00Z",
        "Freshness": freshness, "Blocker": "",
    }


def record(*gates, status="", blockers=()):
    return {"status": status, "release_gates": list(gates), "release_blockers": list(blockers)}


class Derivation(unittest.TestCase):
    def test_every_gate_satisfied_is_release_ready(self):
        full = record(gate("AUTO"), gate("HUMAN", verifier=rs.HUMAN_VERIFIER))
        self.assertEqual(rs.derive(full, ART), "RELEASE_READY")
        full["release_blockers"] = ["open item"]
        self.assertNotEqual(rs.derive(full, ART), "RELEASE_READY")

    def test_only_pending_human_gates_is_ready_for_human_validation(self):
        pending = record(gate("AUTO"), gate("HUMAN", "UNEXECUTED", rs.HUMAN_VERIFIER, "pending"))
        self.assertEqual(rs.derive(pending, ART), "READY_FOR_HUMAN_VALIDATION")
        failed = record(gate("AUTO"), gate("HUMAN", "FAIL", rs.HUMAN_VERIFIER))
        self.assertEqual(rs.derive(failed, ART), "PARTIALLY_VERIFIED")

    def test_weak_evidence_does_not_count(self):
        for weak in (
            gate("W", freshness="stale"), gate("W", artifact="B" * 64), gate("W", evidence=()),
            gate("W", "STALE"), gate("W", "UNEXECUTED"), gate("W", "FAIL"),
        ):
            with self.subTest(outcome=weak["Outcome"], freshness=weak["Freshness"]):
                self.assertEqual(rs.derive(record(weak), ART), "IMPLEMENTED_UNEXECUTED")
                mixed = record(gate("OK"), weak, gate("HUMAN", "UNEXECUTED", rs.HUMAN_VERIFIER))
                self.assertEqual(rs.derive(mixed, ART), "PARTIALLY_VERIFIED")

    def test_blocked_and_empty_records(self):
        self.assertEqual(rs.derive(record(gate("OK"), gate("B", "BLOCKED")), ART), "BLOCKED")
        self.assertEqual(rs.derive(record(), ART), "IMPLEMENTED_UNEXECUTED")
        self.assertEqual(rs.derive(record(), ""), "IN_PROGRESS")

    def test_check_rejects_a_stronger_status_and_unsupported_passes(self):
        honest = record(gate("OK"), gate("ENG", "FAIL"), status="PARTIALLY_VERIFIED")
        self.assertEqual(rs.check(honest, ART), [])
        for stronger in ("READY_FOR_HUMAN_VALIDATION", "VALIDATED_WITHIN_SCOPE", "RELEASE_READY", "DONE"):
            self.assertTrue(rs.check(dict(honest, status=stronger), ART), stronger)
        stale_pass = copy.deepcopy(honest)
        stale_pass["release_gates"][0]["ArtifactIdentity"] = "B" * 64
        self.assertTrue(any("without" in e for e in rs.check(stale_pass, ART)))
        self.assertTrue(rs.check(record(status="IMPLEMENTED_UNEXECUTED"), ART))
        missing = copy.deepcopy(honest)
        del missing["release_gates"][0]["Freshness"]
        self.assertTrue(any("missing fields" in e for e in rs.check(missing, ART)))

    def test_repin_stales_passes_and_rebinds_the_rest(self):
        live = record(gate("PASSED"), gate("HUMAN", "UNEXECUTED", rs.HUMAN_VERIFIER), status="x")
        live["implementation_identity"] = {"sha256": ART}
        live["evidence_invalidations"] = [{"Open": True, "NewArtifactIdentity": ART}]
        self.assertTrue(rs.repin(live, "B" * 64))
        passed, human = live["release_gates"]
        self.assertEqual(("STALE", "stale", ART), (passed["Outcome"], passed["Freshness"], passed["ArtifactIdentity"]))
        self.assertEqual(("UNEXECUTED", "B" * 64), (human["Outcome"], human["ArtifactIdentity"]))
        self.assertEqual("B" * 64, live["evidence_invalidations"][0]["NewArtifactIdentity"])
        self.assertEqual(rs.check(live, "B" * 64), [])
        self.assertFalse(rs.repin(live, "B" * 64))

    def test_live_record_matches_its_evidence(self):
        live = json.loads((ROOT / "state" / "RELEASE.json").read_text(encoding="utf-8"))
        self.assertEqual(rs.check(live, rs.artifact_identity()), [])


if __name__ == "__main__":
    unittest.main()
