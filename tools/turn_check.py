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
        # validate() now enforces the LEDGER.jsonl row contract too; the fixture must
        # carry a valid ledger, otherwise it fails there before reaching the malformed
        # CSV row this control exists to prove.
        (state / "LEDGER.jsonl").write_text(
            json.dumps(
                {"id": "L-1", "date": "2026-12-10", "category": "tool",
                 "fp": "0123456789ab", "status": "fixed"}
            ) + "\n",
            encoding="utf-8",
        )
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


def ledger_mutation_check():
    """Negative controls for the append-only LEDGER.jsonl row contract.

    Proves that validate() rejects a malformed fingerprint on an unsuperseded
    row AND a supersedes pointer that does not reference an earlier row. A
    guard without a demonstrated rejection is a suggestion.
    """
    def build_state(root: Path, ledger_text: str) -> None:
        state = root / "state"
        state.mkdir()
        (state / "QUEUE.json").write_text("[]", encoding="utf-8")
        (state / "INTENT.json").write_text("{}", encoding="utf-8")
        (state / "HANDOFF.md").write_text("# HANDOFF\n\n- line\n", encoding="utf-8")
        (state / "GUARDS.md").write_text("# GUARDS\n\n- G-ONE: line\n", encoding="utf-8")
        with (state / "CLAIMS.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow([
                "id", "date", "label", "claim", "source_url", "publisher",
                "published_or_updated", "accessed", "supporting_excerpt", "limits",
                "recheck_by",
            ])
        (state / "LEDGER.jsonl").write_text(ledger_text, encoding="utf-8")

    valid_row = json.dumps(
        {"id": "L-1", "date": "2026-12-10", "category": "tool",
         "fp": "0123456789ab", "status": "fixed"}
    )
    bad_fp_row = json.dumps(
        {"id": "L-2", "date": "2026-12-10", "category": "tool",
         "fp": "not-a-fingerprint", "status": "fixed"}
    )
    dangling_row = json.dumps(
        {"id": "L-3", "date": "2026-12-10", "category": "tool",
         "supersedes": "NO-SUCH-ROW"}
    )

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        build_state(root, bad_fp_row + "\n")
        try:
            validate(root)
        except ValueError as error:
            if "fp must be 12 lowercase hex characters" not in str(error):
                raise
        else:
            print("ledger mutation check failed: malformed fp was accepted", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        build_state(root, valid_row + "\n" + dangling_row + "\n")
        try:
            validate(root)
        except ValueError as error:
            if "does not appear earlier in the ledger" not in str(error):
                raise
        else:
            print("ledger mutation check failed: dangling supersedes was accepted", file=sys.stderr)
            return 1

    print("mutation check passed: malformed ledger fp and dangling supersedes rejected")
    return 0


def claims_recheck_mutation_check():
    """Negative controls for the section 5 recheck_by contract.

    Proves validate() rejects a time-sensitive claim without a recheck_by date
    and a recheck_by that is not a real calendar date.
    """
    def build_state(root: Path, claim_row) -> None:
        state = root / "state"
        state.mkdir()
        (state / "QUEUE.json").write_text("[]", encoding="utf-8")
        (state / "INTENT.json").write_text("{}", encoding="utf-8")
        (state / "HANDOFF.md").write_text("# HANDOFF\n\n- line\n", encoding="utf-8")
        (state / "GUARDS.md").write_text("# GUARDS\n\n- G-ONE: line\n", encoding="utf-8")
        (state / "LEDGER.jsonl").write_text(
            json.dumps({"id": "L-1", "date": "2026-12-10", "category": "tool",
                        "fp": "0123456789ab", "status": "fixed"}) + "\n",
            encoding="utf-8",
        )
        with (state / "CLAIMS.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow([
                "id", "date", "label", "claim", "source_url", "publisher",
                "published_or_updated", "accessed", "supporting_excerpt", "limits",
                "recheck_by",
            ])
            writer.writerow(claim_row)

    sourced_no_recheck = ["C-1", "2026-12-10", "SOURCED", "claim", "", "", "",
                          "2026-12-10", "excerpt", "limits", ""]
    bad_recheck_date = ["C-2", "2026-12-10", "SOURCED", "claim", "", "", "",
                        "2026-12-10", "excerpt", "limits", "2027-13-45"]

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        build_state(root, sourced_no_recheck)
        try:
            validate(root)
        except ValueError as error:
            if "requires recheck_by" not in str(error):
                raise
        else:
            print("claims recheck mutation check failed: SOURCED without recheck accepted",
                  file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        build_state(root, bad_recheck_date)
        try:
            validate(root)
        except ValueError as error:
            if "invalid recheck_by" not in str(error):
                raise
        else:
            print("claims recheck mutation check failed: invalid recheck_by accepted",
                  file=sys.stderr)
            return 1

    print("mutation check passed: time-sensitive claim without recheck and invalid recheck_by rejected")
    return 0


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
        ledger_result = ledger_mutation_check()
        claims_result = claims_recheck_mutation_check()
        return csv_result or queue_result or ledger_result or claims_result
    validate(ROOT)
    print("state JSON, LEDGER.jsonl, and claims CSV are valid")
    if args.strict:
        strict_json()
        print("all state JSON files are valid")
    return run_tests()


if __name__ == "__main__":
    raise SystemExit(main())
