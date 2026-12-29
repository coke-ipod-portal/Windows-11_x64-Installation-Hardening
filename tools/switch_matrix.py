#!/usr/bin/env python3
"""Round 27: switch-combination matrix for WIM-Servicer (recreated from scratch).

What this does (static only; PowerShell 5.1 is not available in this sandbox):
  1. Parses the top-level [CmdletBinding()] param(...) block of the active script.
  2. Extracts every top-level [switch] parameter and its ParameterSetName membership
     (no ParameterSetName = member of every set, i.e. __AllParameterSets).
  3. Plans cases: the default (no switch), each single switch, and each unordered pair.
     Exhaustive 2^N is counted, never generated.
  4. Statically classifies each case against parameter-set membership:
       statically-bindable  - at least one parameter set admits every switch in the case
       set-conflict         - no common parameter set (PowerShell would reject the binding)
  5. Writes state/switch_matrix_summary.json and state/switch_matrix_cases.jsonl.
Every case carries execution_status = UNEXECUTED. Static classification is not runtime evidence.

Usage:
  python3 tools/switch_matrix.py            # regenerate outputs
  python3 tools/switch_matrix.py --check    # fail if committed outputs differ from regeneration
"""
import itertools
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
SUMMARY = ROOT / "state" / "switch_matrix_summary.json"
CASES = ROOT / "state" / "switch_matrix_cases.jsonl"
ALL = "__AllParameterSets"

DECL = re.compile(r"^\s*\[(?P<type>[A-Za-z0-9_\[\]\.]+)\]\s*\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^,]*)?,?\s*(?:#.*)?$")
PSN = re.compile(r"ParameterSetName\s*=\s*'([^']+)'")
DEFAULT_SET = re.compile(r"DefaultParameterSetName\s*=\s*'([^']+)'")


def parse_param_block(text: str):
    start = text.index("[CmdletBinding(")
    end = text.index("\n)\n", start)
    header = text[start:end]
    default_set = DEFAULT_SET.search(header)
    default_set = default_set.group(1) if default_set else None
    body = text[text.index("param(", start) + len("param("):end]
    params = []
    pending_sets = []
    pending_attr = False
    for line in body.split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("[Parameter("):
            pending_attr = True
            pending_sets.extend(PSN.findall(stripped))
            continue
        if stripped.startswith("["):
            m = DECL.match(stripped)
            if m:
                params.append({"type": m.group("type"), "name": m.group("name"),
                               "sets": sorted(set(pending_sets)) or [ALL]})
                pending_sets = []
                pending_attr = False
                continue
            # other attribute lines (ValidateNotNull, Alias, ValidateScript, ...)
            continue
        m = DECL.match(stripped)
        if m:
            params.append({"type": m.group("type"), "name": m.group("name"),
                           "sets": sorted(set(pending_sets)) or [ALL]})
            pending_sets = []
            pending_attr = False
    return default_set, params


def parameter_sets_of(params):
    names = set()
    for p in params:
        for s in p["sets"]:
            if s != ALL:
                names.add(s)
    return sorted(names)


def switches_of(params):
    out = [p for p in params if p["type"].lower() == "switch"]
    names = [p["name"] for p in out]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate switch name in param block")
    return out


def admitted_sets(switch_list, all_sets):
    allowed = set(all_sets)
    for sw in switch_list:
        if ALL in sw["sets"]:
            continue
        allowed &= set(sw["sets"])
    return sorted(allowed)


def build():
    text = SCRIPT.read_text(encoding="utf-8-sig")
    default_set, params = parse_param_block(text)
    sw = switches_of(params)
    names = [p["name"] for p in sw]
    n = len(names)
    all_sets = parameter_sets_of(params)
    by_name = {p["name"]: p for p in sw}

    cases = []
    cases.append(("default", []))
    for a in names:
        cases.append(("single", [a]))
    for a, b in itertools.combinations(names, 2):
        cases.append(("pair", [a, b]))

    records = []
    counts = {"statically-bindable": 0, "set-conflict": 0}
    for idx, (kind, combo) in enumerate(cases, start=1):
        chosen = [by_name[c] for c in combo]
        sets = admitted_sets(chosen, all_sets) if chosen else sorted(all_sets)
        if not chosen:
            status = "statically-bindable"
            sets = [default_set] if default_set else sorted(all_sets)
        else:
            status = "statically-bindable" if sets else "set-conflict"
        counts[status] += 1
        records.append({
            "case_id": "SW-%04d" % idx,
            "kind": kind,
            "switches_on": combo,
            "admitted_parameter_sets": sets,
            "static_binding": status,
            "execution_status": "UNEXECUTED",
        })

    summary = {
        "schema": "switch-matrix/1",
        "source": "WIM-Servicer-2.0.0.ps1",
        "source_sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
        "default_parameter_set": default_set,
        "parameter_sets": all_sets,
        "top_level_switch_count": n,
        "switch_names": names,
        "exhaustive_combinations_2_pow_n": 2 ** n,
        "exhaustive_generated": False,
        "planned_cases": len(records),
        "planned_default": 1,
        "planned_single_on": n,
        "planned_pair_on": n * (n - 1) // 2,
        "static_bindable_cases": counts["statically-bindable"],
        "static_set_conflict_cases": counts["set-conflict"],
        "executed_cases": 0,
        "execution_status": "UNEXECUTED",
        "note": "Static parameter-set classification only. No case was executed under PowerShell 5.1.",
    }
    return summary, records


def render(summary, records):
    s = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    c = "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
    return s, c


def main(argv):
    summary, records = build()
    s, c = render(summary, records)
    if "--check" in argv:
        ok = True
        if not SUMMARY.exists() or SUMMARY.read_text(encoding="utf-8") != s:
            print("CHECK FAILED: state/switch_matrix_summary.json differs from regeneration")
            ok = False
        if not CASES.exists() or CASES.read_text(encoding="utf-8") != c:
            print("CHECK FAILED: state/switch_matrix_cases.jsonl differs from regeneration")
            ok = False
        print("CURRENT" if ok else "STALE")
        return 0 if ok else 1
    SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY.write_text(s, encoding="utf-8", newline="\n")
    CASES.write_text(c, encoding="utf-8", newline="\n")
    print("wrote %d switches, %d planned cases (%d statically-bindable, %d set-conflict)"
          % (summary["top_level_switch_count"], summary["planned_cases"],
             summary["static_bindable_cases"], summary["static_set_conflict_cases"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
