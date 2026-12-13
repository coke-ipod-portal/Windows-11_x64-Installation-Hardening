#!/usr/bin/env python3
"""Repository state gate; does not parse or execute the Windows PowerShell product."""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.validate_state import validate, validate_queue  # noqa: E402


def run_tests():
    return subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=ROOT,
        check=False,
    ).returncode


def strict_json():
    for path in sorted((ROOT / "state").glob("*.json")):
        with path.open(encoding="utf-8") as stream:
            json.load(stream)


def mutation_check():
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        state = root / "state"
        state.mkdir()
        (state / "QUEUE.json").write_text("[]", encoding="utf-8")
        (state / "INTENT.json").write_text("{}", encoding="utf-8")
        # validate() also enforces the HANDOFF/GUARDS line budgets, so the fixture must
        # carry both documents; otherwise it fails on a missing file before it ever reaches
        # the malformed CSV row this control exists to prove.
        (state / "HANDOFF.md").write_text("# HANDOFF\n\n- line\n", encoding="utf-8")
        (state / "GUARDS.md").write_text("# GUARDS\n\n- G-ONE: line\n", encoding="utf-8")
        with (state / "CLAIMS.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            # Header must be the real 11-field schema, otherwise validate() rejects the
            # HEADER (not the malformed row) and the negative control proves nothing.
            writer.writerow([
                "id", "date", "label", "claim", "source_url", "publisher",
                "published_or_updated", "accessed", "supporting_excerpt", "limits",
                "recheck_by",
            ])
            writer.writerow(["NEG", "2026-12-10", "UNVERIFIED", "claim", "", "", "", "2026-12-10", "", "limits", "", "extra"])
        try:
            validate(root)
        except ValueError as error:
            if "has 12 fields; expected 11" in str(error):
                print("mutation check passed: malformed twelve-field row rejected")
                return 0
            raise
        print("mutation check failed: malformed row was accepted", file=sys.stderr)
        return 1


def queue_mutation_check():
    item = {"id": "NEG", "title": "negative fixture", "goal": "G7", "dependencies": [],
            "status": "in_progress", "done_when": ["test"], "evidence": []}
    try:
        validate_queue([item, dict(item, id="NEG-2")])
    except ValueError as error:
        if "at most one in_progress" in str(error):
            print("mutation check passed: multiple active queue items rejected")
            return 0
        raise
    print("mutation check failed: multiple active queue items were accepted", file=sys.stderr)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fast", action="store_true", help="validate state and run unit tests")
    group.add_argument("--strict", action="store_true", help="fast checks plus all state JSON")
    group.add_argument("--mutate", action="store_true", help="run malformed-state negative control")
    args = parser.parse_args()

    if args.mutate:
        csv_result = mutation_check()
        queue_result = queue_mutation_check()
        return csv_result or queue_result
    validate(ROOT)
    print("state JSON and claims CSV are valid")
    if args.strict:
        strict_json()
        print("all state JSON files are valid")
    return run_tests()


if __name__ == "__main__":
    raise SystemExit(main())
