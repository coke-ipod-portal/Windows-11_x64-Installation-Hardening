import csv
import tempfile
import unittest
from pathlib import Path

from tools.validate_state import validate, validate_queue


class ValidateStateTests(unittest.TestCase):
    def make_state(self, root: Path, claim_rows):
        state = root / "state"
        state.mkdir()
        (state / "QUEUE.json").write_text("[]", encoding="utf-8")
        (state / "INTENT.json").write_text("{}", encoding="utf-8")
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


if __name__ == "__main__":
    unittest.main()
