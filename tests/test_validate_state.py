import csv
import tempfile
import unittest
from pathlib import Path

from tools.validate_state import (
    MAX_GUARDS_LINES,
    MAX_HANDOFF_LINES,
    MAX_OPEN_QUEUE_ITEMS,
    validate,
    validate_document_limits,
    validate_queue,
)


class ValidateStateTests(unittest.TestCase):
    def make_state(self, root: Path, claim_rows):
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
            writer.writerows(claim_rows)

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


if __name__ == "__main__":
    unittest.main()
