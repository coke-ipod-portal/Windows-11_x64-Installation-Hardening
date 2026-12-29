#!/usr/bin/env python3
"""T0 parse screen (qualified substitute for the PowerShell language parser).

Uses tree-sitter-powershell (PyPI). This grammar is NOT the Microsoft PowerShell parser: it
reports known false positives on valid code (backtick continuations, nested enum types,
switch expressions). It is therefore used only as a REGRESSION screen: the error-node
signatures are compared with state/PARSE_SCREEN_BASELINE.json, and any new signature fails.
Signatures use the stripped text of the error line, so pure line-number shifts do not fail.

Usage:
  python3 tools/parse_screen.py            # compare with baseline (exit 1 on regression)
  python3 tools/parse_screen.py --record   # rewrite the baseline (requires review)
"""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
BASELINE = ROOT / "state" / "PARSE_SCREEN_BASELINE.json"


def signatures(source_bytes):
    import tree_sitter_powershell as tsp
    from tree_sitter import Language, Parser
    parser = Parser(Language(tsp.language()))
    tree = parser.parse(source_bytes)
    lines = source_bytes.decode("utf-8", errors="replace").splitlines()
    found = Counter()
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            row = node.start_point[0]
            text = lines[row].strip() if row < len(lines) else ""
            key = node.type + ("(missing)" if node.is_missing else "") + "|" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            found[key] += 1
        stack.extend(node.children)
    return found


def main(argv):
    try:
        found = signatures(SCRIPT.read_bytes())
    except ImportError:
        print("T0 UNAVAILABLE: tree-sitter-powershell is not installed (UNEXECUTED)")
        return 2
    if "--record" in argv:
        BASELINE.write_text(json.dumps({"script": SCRIPT.name, "signatures": dict(sorted(found.items())), "total": sum(found.values())}, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"recorded {sum(found.values())} error node(s) in {BASELINE.name}")
        return 0
    base = json.loads(BASELINE.read_text(encoding="utf-8"))["signatures"]
    new = {k: v - base.get(k, 0) for k, v in found.items() if v > base.get(k, 0)}
    if new:
        print(f"T0 REGRESSION: {sum(new.values())} new error node(s): {sorted(new)[:10]}")
        return 1
    print(f"T0 OK: {sum(found.values())} error node(s), none new versus baseline (substitute parser; qualified)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
