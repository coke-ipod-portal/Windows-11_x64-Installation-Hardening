#!/usr/bin/env python3
"""Comprehensive test matrix for WIM-Servicer-2.0.0.ps1, derived from the code and tests.

NOTE: "named_in_static_tests" means the identifier appears in a test file; it does not mean
the identifier is exercised. Writes state/TEST_MATRIX.json. Every row is derived from the script's own text or from the
test suite, not from memory. Execution status is recorded per tier. No tier is marked
executed here unless this tool actually ran it; PS 5.1 runtime tiers are UNEXECUTED.

Tiers:
  T0  parse screen: tree-sitter-powershell (substitute, qualified; see state/TEST_MATRIX.json)
  T1  static contracts: tests/*.py (run by unittest)
  T2  switch inventory and parameter-set parity (this matrix)
  T3  PowerShell 5.1 runtime (UNEXECUTED: no Windows PowerShell host)
  T4  Windows-only effects: DISM, offline hives, UEFI/NVRAM, reboot (UNEXECUTED; human gate)
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
OUT = ROOT / "state" / "TEST_MATRIX.json"


def param_block(text):
    s = text.index("\nparam(")
    depth = 0
    for k in range(s + 6, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return text[s:k]
    raise ValueError("unterminated param block")


def switch_parameter_sets(block):
    """Map each top-level [switch] to the ParameterSetName values on its attribute group."""
    result = {}
    # Each parameter declaration: attribute groups then the variable.
    for m in re.finditer(r"((?:\s*\[[^\]\n]*(?:\([^\n]*?\))?[^\]\n]*\]\s*)+)\$(\w+)", block):
        attrs, name = m.group(1), m.group(2)
        if "[switch]" not in attrs:
            continue
        sets = re.findall(r"ParameterSetName\s*=\s*'([^']+)'", attrs)
        result[name] = sorted(set(sets)) if sets else ["(all sets)"]
    return result


def switches(block):
    names = re.findall(r"\[switch\]\s*\$(\w+)", block)
    if len(names) != len(set(names)):
        raise ValueError("duplicate switch name")
    return names


def functions(text):
    out = []
    for m in re.finditer(r"^function ([A-Za-z][A-Za-z0-9-]*)\s*\{", text, re.M):
        line = text.count("\n", 0, m.start()) + 1
        out.append((m.group(1), line))
    return out


def test_corpus():
    corpus = {}
    for p in sorted((ROOT / "tests").glob("*.py")):
        corpus[p.relative_to(ROOT).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    for p in sorted((ROOT / "tests").rglob("*.ps1")):
        corpus[p.relative_to(ROOT).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return corpus


def build():
    text = SCRIPT.read_text(encoding="utf-8-sig")
    block = param_block(text)
    body = text[text.index("\nparam(") + len(block):]
    sw = switches(block)
    psets = switch_parameter_sets(block)
    corpus = test_corpus()

    switch_rows = []
    for name in sw:
        test_refs = sorted(f for f, body_text in corpus.items() if re.search(r"\b" + re.escape(name) + r"\b", body_text))
        body_refs = len(re.findall(r"\$" + re.escape(name) + r"\b", body))
        switch_rows.append({
            "switch": name,
            "parameter_sets": psets.get(name, ["(unknown)"]),
            "script_body_references": body_refs,
            "test_files": test_refs,
            "named_in_static_tests": bool(test_refs),
            "runtime_status": "UNEXECUTED",
        })

    func_rows = []
    for name, line in functions(text):
        refs = sorted(f for f, body_text in corpus.items() if re.search(r"\b" + re.escape(name) + r"\b", body_text))
        func_rows.append({
            "function": name,
            "line": line,
            "test_files": refs,
            "named_in_static_tests": bool(refs),
            "runtime_status": "UNEXECUTED",
        })

    set_members = {}
    for row in switch_rows:
        for ps in row["parameter_sets"]:
            set_members.setdefault(ps, []).append(row["switch"])

    summary = {
        "script": SCRIPT.name,
        "script_sha256": __import__("hashlib").sha256(text.encode("utf-8")).hexdigest().upper(),
        "switch_count": len(sw),
        "switches_not_named_in_tests": [r["switch"] for r in switch_rows if not r["named_in_static_tests"]],
        "switches_with_unknown_parameter_set": [r["switch"] for r in switch_rows if r["parameter_sets"] == ["(unknown)"]],
        "function_count": len(func_rows),
        "functions_not_named_in_tests": [r["function"] for r in func_rows if not r["named_in_static_tests"]],
        "parameter_set_membership": {k: len(v) for k, v in sorted(set_members.items())},
        "exhaustive_switch_combinations": 2 ** len(sw),
        "exhaustive_generated": False,
        "tiers": {
            "T0_parse_screen": "substitute tree-sitter-powershell; qualified (not a PS parser); regression signal only",
            "T1_static_contracts": "tests/*.py via unittest",
            "T2_inventory_parity": "this matrix",
            "T3_ps51_runtime": "UNEXECUTED (no Windows PowerShell host in sandbox)",
            "T4_windows_effects": "UNEXECUTED (human gate; physical Windows 11 machine required)",
        },
    }
    return {"summary": summary, "switches": switch_rows, "functions": func_rows}


def main(argv):
    data = build()
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if "--check" in argv:
        ok = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("CURRENT" if ok else "STALE")
        return 0 if ok else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name}: {data['summary']['switch_count']} switches, {data['summary']['function_count']} functions")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
