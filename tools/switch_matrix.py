#!/usr/bin/env python3
"""Deterministic switch-matrix generator for WIM-Servicer (spec sections 7 and 34.14).

Derives the list of top-level [switch] parameters from the script's own param block
(not from memory), then writes:
  state/switch_matrix_summary.json  - counts, the exhaustive combination arithmetic, and identities
  state/switch_matrix_cases.jsonl   - one JSON line per planned case (default, singles, pairs)

Exhaustive coverage of 2^N Boolean combinations is reported as a count and is NOT generated
or claimed: for N=50 it is 1,125,899,906,842,624 cases. Every planned case is status
UNEXECUTED until a Windows PowerShell 5.1 runner executes it (spec section 4.5 and 19.5).
"""
import hashlib
import itertools
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
OUT_SUMMARY = ROOT / "state" / "switch_matrix_summary.json"
OUT_CASES = ROOT / "state" / "switch_matrix_cases.jsonl"


def top_level_param_block(text: str) -> str:
    start = text.index("\nparam(")
    depth = 0
    for k in range(start + len("\nparam"), len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return text[start:k]
    raise ValueError("unterminated param block")


def switches(text: str) -> list:
    block = top_level_param_block(text)
    names = re.findall(r"\[switch\]\s*\$(\w+)", block)
    seen = set()
    ordered = []
    for n in names:
        if n in seen:
            raise ValueError(f"duplicate switch {n}")
        seen.add(n)
        ordered.append(n)
    return ordered


def build(text: str):
    names = switches(text)
    n = len(names)
    cases = []
    cases.append({"case_id": "C-000", "kind": "default", "arguments": [], "expected": "per-case expectation not derived here"})
    for i, name in enumerate(names, start=1):
        cases.append({"case_id": f"C-S{i:03d}", "kind": "single-on", "arguments": [name], "expected": "per-case expectation not derived here"})
    pair_no = 0
    for a, b in itertools.combinations(names, 2):
        pair_no += 1
        cases.append({"case_id": f"C-P{pair_no:04d}", "kind": "pair-on", "arguments": [a, b], "expected": "per-case expectation not derived here"})
    for c in cases:
        c["status"] = "UNEXECUTED"
        c["runtime"] = "none (no Windows PowerShell 5.1 in this environment)"
    summary = {
        "script": SCRIPT.name,
        "script_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest().upper(),
        "boolean_switch_count": n,
        "switches": names,
        "exhaustive_combinations_2_pow_n": 2 ** n,
        "exhaustive_generated": False,
        "planned_cases": len(cases),
        "planned_by_kind": {
            "default": 1,
            "single-on": n,
            "pair-on": n * (n - 1) // 2,
        },
        "executed_cases": 0,
        "status_counts": {"UNEXECUTED": len(cases)},
        "limitation": "Exhaustive 2^N coverage is arithmetically unattainable for N=50 and is not claimed. Pairwise and single-switch cases are plans only; none were executed.",
    }
    return summary, cases


def render(text: str):
    summary, cases = build(text)
    lines = "".join(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n" for c in cases)
    summary["cases_sha256"] = hashlib.sha256(lines.encode("utf-8")).hexdigest().upper()
    summary_text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    return summary_text, lines


def main(argv: list) -> int:
    text = SCRIPT.read_text(encoding="utf-8-sig")
    summary_text, lines = render(text)
    if "--check" in argv:
        ok = OUT_SUMMARY.exists() and OUT_CASES.exists() and OUT_SUMMARY.read_text(encoding="utf-8") == summary_text and OUT_CASES.read_text(encoding="utf-8") == lines
        print("CURRENT" if ok else "STALE")
        return 0 if ok else 1
    OUT_SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    OUT_SUMMARY.write_text(summary_text, encoding="utf-8", newline="\n")
    OUT_CASES.write_text(lines, encoding="utf-8", newline="\n")
    print(f"wrote {OUT_SUMMARY.name} and {OUT_CASES.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
