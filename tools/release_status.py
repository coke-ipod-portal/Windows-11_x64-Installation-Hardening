#!/usr/bin/env python3
"""Derive the release status from the gates recorded in state/RELEASE.json.

Governing prompt 31.2-31.4 and 34.20: the status is computed from frozen gate
evidence and can never be stronger than that evidence supports.
VALIDATED_WITHIN_SCOPE is never derived: this record predeclares no bounded
request narrower than the whole prompt.

Usage: python3 tools/release_status.py  (prints the derived and recorded status)
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = "WIM-Servicer-2.0.0.ps1"

STATUSES = (
    "IN_PROGRESS", "IMPLEMENTED_UNEXECUTED", "PARTIALLY_VERIFIED", "BLOCKED",
    "READY_FOR_HUMAN_VALIDATION", "VALIDATED_WITHIN_SCOPE", "RELEASE_READY",
)
OUTCOMES = ("PASS", "FAIL", "BLOCKED", "UNKNOWN", "NOT_APPLICABLE", "STALE", "UNEXECUTED")
GATE_FIELDS = (
    "GateId", "RequirementIds", "CapabilityIds", "Applicability", "Mandatory",
    "ExpectedCondition", "ObservedCondition", "Outcome", "ArtifactIdentity",
    "VerifierIdentity", "EvidenceReferences", "CheckedAtUtc", "Freshness", "Blocker",
)
HUMAN_VERIFIER = "human-operator"


def satisfied(gate: dict, artifact: str) -> bool:
    """A gate counts only with current, identity-matching evidence."""
    if not gate.get("EvidenceReferences"):
        return False
    if gate.get("Outcome") == "NOT_APPLICABLE":
        return True
    return (gate.get("Outcome") == "PASS" and gate.get("Freshness") == "current"
            and gate.get("ArtifactIdentity") == artifact)


def derive(record: dict, artifact: str) -> str:
    mandatory = [g for g in record.get("release_gates", [])
                 if g.get("Mandatory") and g.get("Applicability") != "False"]
    if mandatory:
        human = [g for g in mandatory if g.get("VerifierIdentity") == HUMAN_VERIFIER]
        automated = [g for g in mandatory if g.get("VerifierIdentity") != HUMAN_VERIFIER]
        if all(satisfied(g, artifact) for g in mandatory) and not record.get("release_blockers"):
            return "RELEASE_READY"
        if automated and all(satisfied(g, artifact) for g in automated):
            # Only outstanding human gates may remain; a failed or blocked one is not "pending".
            open_human = [g for g in human if not satisfied(g, artifact)]
            if open_human and all(g.get("Outcome") in ("UNEXECUTED", "UNKNOWN") for g in open_human):
                return "READY_FOR_HUMAN_VALIDATION"
        if any(g.get("Outcome") == "BLOCKED" for g in automated):
            return "BLOCKED"
        if any(g.get("Outcome") == "PASS" and satisfied(g, artifact) for g in mandatory):
            return "PARTIALLY_VERIFIED"
    return "IMPLEMENTED_UNEXECUTED" if artifact else "IN_PROGRESS"


def check(record: dict, artifact: str) -> list[str]:
    errors = []
    gates = record.get("release_gates", [])
    if not gates:
        errors.append("RELEASE-02: the release gate inventory is empty")
    for gate in gates:
        name = gate.get("GateId", "<unnamed>")
        missing = [f for f in GATE_FIELDS if f not in gate]
        if missing:
            errors.append(f"RELEASE-02: gate {name} missing fields {missing}")
        if gate.get("Outcome") not in OUTCOMES:
            errors.append(f"RELEASE-02: gate {name} has unknown outcome {gate.get('Outcome')!r}")
        if gate.get("Outcome") in ("PASS", "NOT_APPLICABLE") and not satisfied(gate, artifact):
            errors.append(f"RELEASE-02: gate {name} claims {gate.get('Outcome')} without "
                          "current, identity-matching evidence")
    status = record.get("status")
    if status not in STATUSES:
        errors.append(f"RELEASE-04: unknown status {status!r}")
    elif status != derive(record, artifact):
        errors.append(f"RELEASE-04: recorded status {status} differs from derived {derive(record, artifact)}")
    return errors


def artifact_identity(root: Path = ROOT) -> str:
    return hashlib.sha256((root / PRODUCT).read_bytes()).hexdigest().upper()


def main() -> int:
    record = json.loads((ROOT / "state" / "RELEASE.json").read_text(encoding="utf-8"))
    errors = check(record, artifact_identity())
    print(f"derived={derive(record, artifact_identity())} recorded={record.get('status')}")
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
