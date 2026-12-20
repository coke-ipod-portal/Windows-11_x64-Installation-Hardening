#!/usr/bin/env python3
"""One-shot v9.0.0 rule-registry import for state/REQUIREMENTS.json (turn 44).

Conservative, re-runnable-once design: asserts the pre-import shape (73 v8
rules, spec_version v8.0.0) before writing, so a rerun refuses instead of
double-importing.  See state/DECISIONS.jsonl DEC-V9-001 and the CONSERVE-04
record for the conservation basis and its recorded limitation (v8 spec body
text unavailable in this workspace; mapping derived from the v8 rule registry
plus the full v9 text).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQ = ROOT / "state" / "REQUIREMENTS.json"
SPEC = Path("/tmp/arena-coding-uploads/Defensive-Windows-Engineering-Agent v9.md")

DOC_V9 = "Defensive-Windows-Engineering-Agent v9.0.0.md"
SCOPE = "Repository-wide (WS1/WS2/firmware/state/docs/CI)"
V_METHOD = "tests/ + CI (R7 where physical/Windows runtime required)"

# v9 section number per rule id, from the authoritative v9 heading map.
def v9_headings(text: str) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for m in re.finditer(
        r"^(#{2,3})\s+(\d+(?:\.\d+)*)\s+(.*?)\s+—\s+([A-Z][A-Z0-9\-]+)\s*$",
        text, re.M,
    ):
        out[m.group(4)] = (m.group(2), m.group(3).strip())
    return out

# Classification policy for the 124 newly registered v9 rules.
# Default CONTRACT (ExplicitOperatorChangeControl).  IMMUTABLE only where the
# clause is a no-weakening safety/integrity prohibition; IMPLEMENTATION only
# for evidence-backed process mechanics that DOC-01/LOOP allow to evolve.
IMMUTABLE_NEW = {
    "ENG-03",   # engineering outcome principle (successor id of v8 ENG-02)
    "PS-04",    # side effects: dot-source must not alter external state; no force bypass
    "PS-06",    # no empty implementations / placeholder bodies / simulated success
    "CAT-09",   # protected classes remain protected
    "CAT-10",   # transaction immutability
    "VERIFY-07",# verifier integrity (no candidate edits its own acceptance rules)
    "WORK-04",  # hard gates
    "CONSERVE-05",  # firmware permanence
}
IMPLEMENTATION_NEW = {
    "LOOP-07", "LOOP-08", "LOOP-09", "LOOP-10", "LOOP-11", "LOOP-12", "LOOP-13",
    "METRIC-01", "METRIC-02", "METRIC-03", "METRIC-04",
    "BUDGET-01", "BUDGET-02", "BUDGET-03", "BUDGET-04",
}

def main() -> int:
    doc = json.loads(REQ.read_text(encoding="utf-8"))
    assert doc["spec_version"] == "Defensive-Windows-Engineering-Agent v8.0.0", doc["spec_version"]
    rules = doc["rules"]
    assert len(rules) == 73, len(rules)

    headings = v9_headings(SPEC.read_text(encoding="utf-8"))
    assert len(headings) == 197, len(headings)

    # 1) ENG-02 (v8 outcome principle) -> ENG-03 (v9 §0.5).  v9 assigns ENG-02
    #    to the new mutation-authority matrix at §0.3, so the identity moves.
    eng = next(r for r in rules if r["RuleId"] == "ENG-02")
    assert "outcome" in eng["Purpose"].lower() or "equate" in eng["Purpose"].lower(), eng["Purpose"]
    eng["RuleId"] = "ENG-03"
    eng["NormativeOwner"] = f"{DOC_V9} §{headings['ENG-03'][0]}"
    eng["IntroducedVersion"] = "9.0.0"  # the ENG-03 identifier is new in v9.0.0

    # 2) Renumber every remaining existing rule to its v9 home section.
    renumbered = 0
    for r in rules:
        if r["RuleId"] == "ENG-03":
            continue
        sec, _title = headings[r["RuleId"]]
        owner = r["NormativeOwner"]
        m = re.search(r"§([\d.]+)", owner)
        assert m, owner
        if m.group(1) != sec:
            renumbered += 1
        r["NormativeOwner"] = f"{DOC_V9} §{sec}"
    # 53 true section moves; the v8-vs-v9 heading diff's 54th hit was the
    # ENG-02 ID collision (handled as the identity move above).
    assert renumbered == 53, renumbered

    # 3) Add every v9 rule id not yet registered (124: 123 new + ENG-02 matrix).
    have = {r["RuleId"] for r in rules}
    added = 0
    for rid, (sec, title) in headings.items():
        if rid in have:
            continue
        if rid in IMMUTABLE_NEW:
            cls, auth = "IMMUTABLE", "Immutable-NoWeakening"
        elif rid in IMPLEMENTATION_NEW:
            cls, auth = "IMPLEMENTATION", "EvidenceBackedEngineering"
        else:
            cls, auth = "CONTRACT", "ExplicitOperatorChangeControl"
        rules.append({
            "RuleId": rid,
            "Classification": cls,
            "NormativeOwner": f"{DOC_V9} §{sec}",
            "Purpose": title,
            "ApplicableScope": SCOPE,
            "Dependencies": ["AUTH-00"],
            "ModificationAuthority": auth,
            "VerificationMethod": V_METHOD,
            "IntroducedVersion": "9.0.0",
            "Supersedes": [],
            "CurrentStatus": "ACTIVE",
        })
        added += 1
    assert added == 124, added
    assert len(rules) == 197, len(rules)
    assert len({r["RuleId"] for r in rules}) == 197

    # 4) Six tracked requirements: current normative home moves to v9 sections;
    #    original v8 source is preserved in Origin and newly recorded in
    #    OriginDocument/OriginSection (CONSERVE-01 field shape).
    req_moves = {
        # requirement: (v8 origin section, v9 home section or None to keep
        # an implementation-artifact NormativeOwner unchanged)
        "SAFE-03": ("§2.6", "§2.6"),
        "§14.4-AUDIT": ("§14.4", "§15.4"),
        "FW-04..FW-09": ("§15", "§16"),
        "FW-15..FW-24": ("§15", "§16"),
        "C01-C36": ("§10", None),       # NormativeOwner is catalog/classes.json
        "R7-HUMAN-LAB": ("§19.1/§23", None),  # NormativeOwner is docs/CHECKLIST.md
    }
    for req in doc["requirements"]:
        rid = req["RequirementId"]
        old_sec, new_sec = req_moves[rid]
        assert req["Origin"] == f"v8.0.0 {old_sec}", (rid, req["Origin"])
        req["OriginDocument"] = "Defensive-Windows-Engineering-Agent v8.0.0.md"
        req["OriginSection"] = old_sec
        if new_sec is not None:
            assert req["NormativeOwner"] == f"SPEC {old_sec}", (rid, req["NormativeOwner"])
            req["NormativeOwner"] = f"SPEC {new_sec}"

    doc["spec_version"] = "Defensive-Windows-Engineering-Agent v9.0.0"
    doc["updated"] = "2026-12-20"

    REQ.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"imported: {len(rules)} rules (73 conserved, {added} added, "
          f"{renumbered} section renumbers + ENG-02->ENG-03 identity move), "
          f"6 requirements repointed to v9 homes")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
