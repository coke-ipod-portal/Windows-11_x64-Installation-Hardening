import csv
import json
import tempfile
import unittest
from pathlib import Path

from tools.validate_state import (
    MAX_GUARDS_LINES,
    MAX_HANDOFF_LINES,
    MAX_OPEN_QUEUE_ITEMS,
    validate,
    validate_document_limits,
    validate_ledger,
    validate_problems,
    validate_queue,
)


class ValidateStateTests(unittest.TestCase):
    @staticmethod
    def ledger_row(row_id="L-1", **overrides):
        row = {"id": row_id, "date": "2026-12-10", "category": "tool",
               "fp": "0123456789ab", "status": "fixed"}
        row.update(overrides)
        return row

    @staticmethod
    def problem_row(problem_id="P1", **overrides):
        row = {
            "problem_id": problem_id,
            "name": "fixture root-cause hypothesis",
            "opened_round": 1,
            "scope": "state",
            "aliases": [],
            "merged_into": None,
            "fingerprints": ["0123456789ab"],
            "attempts": [
                {
                    "round": 1,
                    "accepted": True,
                    "change": "fixture enforcement retained",
                    "files": ["tests/test_validate_state.py"],
                    "rationale": "fixture rationale",
                    "scope": "state",
                    "predicted": ["fixture prediction"],
                    "observed": {"fixed": [], "missed": [], "passed": 1, "total": 1},
                    "evidence_label": "VERIFIED-LOCAL",
                    "enforcement": "test",
                    "superseded_by": None,
                }
            ],
        }
        row.update(overrides)
        return row

    def write_problems(self, root: Path, rows) -> Path:
        path = root / "state" / "PROBLEMS.jsonl"
        path.write_text(
            "".join(
                json.dumps(row, separators=(",", ":")) + "\n" for row in rows
            ),
            encoding="utf-8",
        )
        return path

    def write_ledger(self, root: Path, rows) -> Path:
        path = root / "state" / "LEDGER.jsonl"
        path.write_text(
            "".join(
                json.dumps(row, separators=(",", ":")) + "\n"
                for row in rows
            ),
            encoding="utf-8",
        )
        return path

    def make_state(self, root: Path, claim_rows):
        state = root / "state"
        state.mkdir()
        (state / "QUEUE.json").write_text("[]", encoding="utf-8")
        (state / "INTENT.json").write_text("{}", encoding="utf-8")
        (state / "HANDOFF.md").write_text("# HANDOFF\n\n- line\n", encoding="utf-8")
        (state / "GUARDS.md").write_text("# GUARDS\n\n- G-ONE: line\n", encoding="utf-8")
        (state / "LEDGER.jsonl").write_text(
            json.dumps(self.ledger_row(), separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        with (state / "CLAIMS.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow([
                "id", "date", "label", "claim", "source_url", "publisher",
                "published_or_updated", "accessed", "supporting_excerpt", "limits",
                "recheck_by",
            ])
            writer.writerows(claim_rows)
        (state / "PROBLEMS.jsonl").write_text(
            json.dumps(self.problem_row(), separators=(",", ":")) + "\n",
            encoding="utf-8",
        )

    def test_accepts_eleven_column_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [["C-1", "2026-12-10", "VERIFIED-LOCAL", "claim", "", "", "", "2026-12-10", "", "limits", ""]])
            validate(root)

    def test_rejects_wrong_column_count_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [["C-1", "2026-12-10", "VERIFIED-LOCAL", "claim", "", "", "", "2026-12-10", "", "limits", "", "unexpected"]])
            with self.assertRaisesRegex(ValueError, "has 12 fields; expected 11"):
                validate(root)

    def test_rejects_crlf_claims_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [["C-1", "2026-12-10", "VERIFIED-LOCAL", "claim", "", "", "", "2026-12-10", "", "limits", ""]])
            claims = root / "state" / "CLAIMS.csv"
            claims.write_bytes(claims.read_bytes().replace(b"\n", b"\r\n"))
            with self.assertRaisesRegex(ValueError, "must use LF line endings"):
                validate(root)

    def test_queue_schema_accepts_valid_item(self):
        valid = [{"id": "Q-1", "title": "Example", "goal": "G7", "dependencies": [],
                  "status": "todo", "done_when": ["test"], "evidence": []}]
        validate_queue(valid)

    def test_queue_schema_rejects_duplicate_ids_negative_control(self):
        item = {"id": "Q-1", "title": "Example", "goal": "G7", "dependencies": [],
                "status": "todo", "done_when": ["test"], "evidence": []}
        with self.assertRaisesRegex(ValueError, "duplicate id"):
            validate_queue([item, dict(item)])

    def test_queue_schema_rejects_multiple_active_items_negative_control(self):
        item = {"id": "Q-1", "title": "Example", "goal": "G7", "dependencies": [],
                "status": "in_progress", "done_when": ["test"], "evidence": []}
        with self.assertRaisesRegex(ValueError, "at most one in_progress"):
            validate_queue([item, dict(item, id="Q-2")])

    def test_queue_schema_rejects_missing_required_fields_negative_control(self):
        with self.assertRaisesRegex(ValueError, "missing required fields"):
            validate_queue([{"id": "Q-1"}])

    def test_queue_schema_rejects_non_string_status_negative_control(self):
        item = {"id": "Q-1", "title": "Example", "goal": "G7", "dependencies": [],
                "status": [], "done_when": ["test"], "evidence": []}
        with self.assertRaisesRegex(ValueError, "invalid status"):
            validate_queue([item])

    def test_rejects_queue_over_the_open_item_limit_negative_control(self):
        def item(index):
            return {"id": f"Q-{index}", "title": "Example", "goal": "G7", "dependencies": [],
                    "status": "todo", "done_when": ["test"], "evidence": []}
        validate_queue([item(i) for i in range(MAX_OPEN_QUEUE_ITEMS)])
        with self.assertRaisesRegex(ValueError, "unresolved items"):
            validate_queue([item(i) for i in range(MAX_OPEN_QUEUE_ITEMS + 1)])

    def test_done_items_do_not_count_towards_the_open_limit(self):
        def item(index, status):
            return {"id": f"Q-{index}", "title": "Example", "goal": "G7", "dependencies": [],
                    "status": status, "done_when": ["test"], "evidence": []}
        queue = [item(i, "todo") for i in range(MAX_OPEN_QUEUE_ITEMS)]
        queue += [item(100 + i, "done") for i in range(5)]
        validate_queue(queue)

    def test_document_limits_accept_a_file_at_the_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "HANDOFF.md").write_text(
                "\n".join(f"- line {i}" for i in range(MAX_HANDOFF_LINES)) + "\n", encoding="utf-8")
            (root / "state" / "GUARDS.md").write_text(
                "\n".join(f"- guard {i}" for i in range(MAX_GUARDS_LINES)) + "\n", encoding="utf-8")
            validate_document_limits(root)

    def test_handoff_limit_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "HANDOFF.md").write_text(
                "\n".join(f"- line {i}" for i in range(MAX_HANDOFF_LINES + 1)) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "HANDOFF.md has .*the limit is 25"):
                validate_document_limits(root)

    def test_guards_limit_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "GUARDS.md").write_text(
                "\n".join(f"- guard {i}" for i in range(MAX_GUARDS_LINES + 1)) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "GUARDS.md has .*the limit is 20"):
                validate_document_limits(root)

    def test_blank_lines_do_not_count_towards_the_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "HANDOFF.md").write_text(
                "\n".join([""] * 40 + [f"- line {i}" for i in range(MAX_HANDOFF_LINES)]), encoding="utf-8")
            validate_document_limits(root)

    def test_missing_state_document_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "GUARDS.md").unlink()
            with self.assertRaisesRegex(ValueError, "GUARDS.md is missing"):
                validate_document_limits(root)

    # --- LEDGER.jsonl row contract (append-only; corrections supersede, never edit) ---

    def test_ledger_accepts_fail_then_superseding_fix_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(root, [
                self.ledger_row("FAIL-1", fp="aaaaaaaaaaaa", status="open"),
                self.ledger_row("FIX-1", fp="bbbbbbbbbbbb", status="fixed",
                                supersedes="FAIL-1"),
            ])
            validate_ledger(root)
            validate(root)

    def test_ledger_rejects_short_fp_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(root, [self.ledger_row(fp="4cc02f3b8e1")])
            with self.assertRaisesRegex(ValueError, "fp must be 12 lowercase hex characters"):
                validate_ledger(root)

    def test_ledger_rejects_slug_fp_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(
                root, [self.ledger_row(fp="explicit-phase-validate-early-refusal")]
            )
            with self.assertRaisesRegex(ValueError, "fp must be 12 lowercase hex characters"):
                validate_ledger(root)

    def test_ledger_allows_legacy_bad_fp_only_when_superseded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            legacy = self.ledger_row("LEGACY-1", fp="not-a-fingerprint", status="open")
            self.write_ledger(root, [legacy])
            with self.assertRaisesRegex(ValueError, "fp must be 12 lowercase hex characters"):
                validate_ledger(root)
            self.write_ledger(root, [
                legacy,
                self.ledger_row("CORRECTION-1", fp="cccccccccccc",
                                status="supersedes incorrect fingerprint",
                                supersedes="LEGACY-1"),
            ])
            validate_ledger(root)

    def test_ledger_rejects_fp_without_status_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            row = self.ledger_row()
            del row["status"]
            self.write_ledger(root, [row])
            with self.assertRaisesRegex(ValueError, "carries fp but no status"):
                validate_ledger(root)

    def test_ledger_rejects_duplicate_id_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(root, [
                self.ledger_row("DUP"),
                self.ledger_row("DUP", fp="dddddddddddd"),
            ])
            with self.assertRaisesRegex(ValueError, "duplicate id"):
                validate_ledger(root)

    def test_ledger_rejects_dangling_supersedes_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(
                root, [self.ledger_row(supersedes="NO-SUCH-ROW")]
            )
            with self.assertRaisesRegex(ValueError, "does not appear earlier"):
                validate_ledger(root)

    def test_ledger_rejects_forward_supersedes_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(root, [
                self.ledger_row("FIRST", supersedes="SECOND"),
                self.ledger_row("SECOND"),
            ])
            with self.assertRaisesRegex(ValueError, "does not appear earlier"):
                validate_ledger(root)

    def test_ledger_rejects_cr_line_endings_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            path = self.write_ledger(root, [self.ledger_row()])
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
            with self.assertRaisesRegex(ValueError, "must use LF line endings"):
                validate_ledger(root)

    def test_ledger_rejects_missing_file_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "LEDGER.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "LEDGER.jsonl is missing"):
                validate(root)

    def test_ledger_rejects_non_iso_date_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_ledger(root, [self.ledger_row(date="2026-13-99")])
            with self.assertRaisesRegex(ValueError, "non-ISO date"):
                validate_ledger(root)

    # --- CLAIMS.csv recheck_by contract (section 5: time-sensitive claims) ---

    @staticmethod
    def claim_row(label="VERIFIED-LOCAL", recheck_by="", accessed="2026-12-10",
                  claim_date="2026-12-10", claim_id="C-1"):
        return [claim_id, claim_date, label, "claim text", "", "", "", accessed,
                "excerpt", "limits", recheck_by]

    def test_claims_accepts_time_sensitive_row_with_future_recheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [self.claim_row(label="SOURCED", recheck_by="2027-03-10")])
            validate(root)

    def test_claims_reject_invalid_recheck_date_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [self.claim_row(recheck_by="2027-13-45")])
            with self.assertRaisesRegex(ValueError, "invalid recheck_by"):
                validate(root)

    def test_claims_reject_malformed_recheck_shape_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [self.claim_row(recheck_by="03/13/2027")])
            with self.assertRaisesRegex(ValueError, "invalid recheck_by"):
                validate(root)

    def test_claims_reject_time_sensitive_label_without_recheck_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [self.claim_row(label="SOURCED", recheck_by="")])
            with self.assertRaisesRegex(ValueError, "time-sensitive .* requires recheck_by"):
                validate(root)

    def test_claims_reject_parenthesized_unverified_without_recheck_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(
                root, [self.claim_row(label="UNVERIFIED (community-consistent)", recheck_by="")]
            )
            with self.assertRaisesRegex(ValueError, "time-sensitive .* requires recheck_by"):
                validate(root)

    def test_claims_reject_recheck_not_after_anchor_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(
                root,
                [self.claim_row(label="SOURCED", recheck_by="2026-12-09",
                                accessed="2026-12-10")],
            )
            with self.assertRaisesRegex(ValueError, "not after its anchor date"):
                validate(root)

    def test_claims_local_labels_exempt_from_recheck_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(
                root,
                [
                    self.claim_row(label="VERIFIED-LOCAL", recheck_by="", claim_id="C-LOCAL"),
                    self.claim_row(label="CONFIRMED (operator assumption)", recheck_by="",
                                   claim_id="C-CONF"),
                    self.claim_row(label="INFERRED", recheck_by="", claim_id="C-INFER"),
                ],
            )
            validate(root)

    # --- PROBLEMS.jsonl problem-memory contract (section 4) ---

    def test_problems_accept_a_valid_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            validate_problems(root)

    def test_problems_reject_missing_file_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "PROBLEMS.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "PROBLEMS.jsonl is missing"):
                validate_problems(root)

    def test_problems_reject_duplicate_problem_id_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_problems(root, [self.problem_row(), self.problem_row(fingerprints=["aaaaaaaaaaaa"])])
            with self.assertRaisesRegex(ValueError, "duplicate problem_id"):
                validate_problems(root)

    def test_problems_reject_bad_scope_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_problems(root, [self.problem_row(scope="nonsense")])
            with self.assertRaisesRegex(ValueError, "is not one of"):
                validate_problems(root)

    def test_problems_reject_attempt_missing_predicted_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            bad = self.problem_row()
            del bad["attempts"][0]["predicted"]
            self.write_problems(root, [bad])
            with self.assertRaisesRegex(ValueError, "missing required fields: predicted"):
                validate_problems(root)

    def test_problems_reject_backwards_rounds_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            bad = self.problem_row()
            second = json.loads(json.dumps(bad["attempts"][0]))
            second["round"] = 0
            bad["attempts"] = [bad["attempts"][0], second]
            bad["attempts"][1]["round"] = 0
            # round 1 then round 0 is backwards; round must stay >= 1 so use 2 then 1
            bad["attempts"][0]["round"] = 2
            bad["attempts"][1]["round"] = 1
            self.write_problems(root, [bad])
            with self.assertRaisesRegex(ValueError, "goes backwards in time"):
                validate_problems(root)

    def test_problems_reject_duplicate_fingerprint_across_problems_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_problems(
                root,
                [self.problem_row("P1"), self.problem_row("P2")],
            )
            with self.assertRaisesRegex(ValueError, "attached to more than one problem"):
                validate_problems(root)

    def test_problems_reject_dangling_merged_into_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_problems(root, [self.problem_row(merged_into="P9")])
            with self.assertRaisesRegex(ValueError, "unknown problem"):
                validate_problems(root)

    def test_problems_reject_malformed_fingerprint_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            self.write_problems(root, [self.problem_row(fingerprints=["not-hex"])])
            with self.assertRaisesRegex(ValueError, "12 lowercase hex characters"):
                validate_problems(root)

    def test_problems_reject_pass_greater_than_total_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            bad = self.problem_row()
            bad["attempts"][0]["observed"] = {"fixed": [], "missed": [], "passed": 2, "total": 1}
            self.write_problems(root, [bad])
            with self.assertRaisesRegex(ValueError, "passed exceeds total"):
                validate_problems(root)

    def test_validate_runs_problems_contract_last(self):
        # The full validate() entry point must include the problem-memory contract.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_state(root, [])
            (root / "state" / "PROBLEMS.jsonl").unlink()
            with self.assertRaisesRegex(ValueError, "PROBLEMS.jsonl is missing"):
                validate(root)


if __name__ == "__main__":
    unittest.main()
