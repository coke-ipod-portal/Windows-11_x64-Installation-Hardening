"""Round 10: the crosswalk screen artifacts are internally consistent.

Checks the committed state/CROSSWALK.csv against the summary in docs/crosswalk-round10.md and
rejects malformed rows (negative controls). The source-regeneration check needs the uploaded
attachments; it is skipped where they are absent.
"""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "state" / "CROSSWALK.csv"
DOC_PATH = ROOT / "docs" / "crosswalk-round10.md"
FIELDS = ["id", "source", "source_line", "prohibition", "status", "score",
          "merged_lines", "disposition", "text"]
STATUSES = {"LEXICAL-MATCH", "LEXICAL-PARTIAL", "NO-LEXICAL-MATCH"}
SOURCES = {"V6", "V7", "V8", "V9", "W2D", "W2G", "W3", "W4", "W4.5", "W5"}


def validate_row(row: dict) -> list[str]:
    problems = []
    if set(row) != set(FIELDS):
        problems.append("field set")
    if row.get("source") not in SOURCES:
        problems.append("unknown source")
    if not str(row.get("id", "")).startswith(str(row.get("source", "")) + ":L"):
        problems.append("id/source mismatch")
    if row.get("status") not in STATUSES:
        problems.append("unknown status")
    if row.get("prohibition") not in {"yes", "no"}:
        problems.append("bad prohibition flag")
    if row.get("disposition") != "REVIEW-REQUIRED":
        problems.append("disposition not REVIEW-REQUIRED")
    try:
        score = float(row.get("score", ""))
        if not 0.0 <= score <= 1.0:
            problems.append("score out of range")
    except ValueError:
        problems.append("score not numeric")
    return problems


def load_rows():
    with CSV_PATH.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


class CrosswalkArtifacts(unittest.TestCase):
    def test_every_committed_row_is_valid(self):
        rows = load_rows()
        self.assertGreater(len(rows), 2000)
        for r in rows:
            self.assertEqual(validate_row(r), [], r.get("id"))

    def test_ids_are_unique(self):
        ids = [r["id"] for r in load_rows()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_summary_totals_match_csv(self):
        rows = load_rows()
        doc = DOC_PATH.read_text(encoding="utf-8")
        m = re.search(r"\| \*\*Total\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| "
                      r"\*\*(\d+)\*\* \| \*\*(\d+)\*\* \|", doc)
        self.assertIsNotNone(m, "summary total row missing")
        total, match, partial, nomatch, prohib_nomatch = (int(x) for x in m.groups())
        self.assertEqual(total, len(rows))
        self.assertEqual(match, sum(r["status"] == "LEXICAL-MATCH" for r in rows))
        self.assertEqual(partial, sum(r["status"] == "LEXICAL-PARTIAL" for r in rows))
        self.assertEqual(nomatch, sum(r["status"] == "NO-LEXICAL-MATCH" for r in rows))
        self.assertEqual(prohib_nomatch, sum(r["status"] == "NO-LEXICAL-MATCH"
                                             and r["prohibition"] == "yes" for r in rows))

    def test_doc_states_screen_is_not_semantic_reconciliation(self):
        doc = DOC_PATH.read_text(encoding="utf-8")
        self.assertIn("not proof that a requirement is preserved", doc)
        self.assertIn("REVIEW-REQUIRED", doc)

    def test_negative_control_bad_status_is_rejected(self):
        row = dict(load_rows()[0], status="LEXICAL-PROVEN")
        self.assertIn("unknown status", validate_row(row))

    def test_negative_control_disposition_cannot_claim_done(self):
        row = dict(load_rows()[0], disposition="PRESERVED")
        self.assertIn("disposition not REVIEW-REQUIRED", validate_row(row))

    def test_negative_control_score_out_of_range_is_rejected(self):
        row = dict(load_rows()[0], score="1.7")
        self.assertIn("score out of range", validate_row(row))


class CrosswalkRegeneration(unittest.TestCase):
    def test_csv_regenerates_byte_identical_from_sources(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import crosswalk  # noqa: E402
        if not (crosswalk.DEFAULT_SOURCE_DIR / crosswalk.MERGED_NAME).exists():
            self.skipTest("source attachments not present in this environment")
        rows = crosswalk.build_rows(crosswalk.DEFAULT_SOURCE_DIR)
        self.assertEqual(crosswalk.render_csv(rows), CSV_PATH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
