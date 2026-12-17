#!/usr/bin/env python3
"""README "What a default run changes" table must stay generated from the catalogue.

Repository review P5-18: the README carries a one-page table of every row a
default WS1 run writes. The table is derived from WIM-Servicer-Catalogue.json
(default_state == "on"), so a row flip in the catalogue that is not mirrored in
the README fails here instead of silently drifting.

Mutation negative controls: dropping a table row, changing a data cell and
claiming the wrong default-on count must all be detected.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
CATALOGUE = ROOT / "WIM-Servicer-Catalogue.json"

SECTION_HEADING = "## What a default run changes"


def load_settings():
    doc = json.loads(CATALOGUE.read_text(encoding="utf-8-sig"))
    return doc["settings"]


def default_on_rows():
    return [r for r in load_settings() if r["default_state"] == "on"]


def render_table(rows):
    lines = [
        "| ID | Policy (`path\\name`) | Data | Category | What you give up (first clause) |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        impact = r["impact"].split(";")[0].split(".")[0].strip()
        pol = (r["path"] + "\\" + r["name"]).replace("|", "\\|")
        lines.append(f"| {r['id']} | `{pol}` | `{r['data']}` | {r['category']} | {impact} |")
    return "\n".join(lines)


class DefaultRunTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = README.read_text(encoding="utf-8")
        cls.rows = default_on_rows()
        cls.table = render_table(cls.rows)

    def test_section_present(self):
        self.assertIn(SECTION_HEADING, self.readme)
        self.assertIn("[What a default run changes](#what-a-default-run-changes)", self.readme)

    def test_default_on_count_is_92(self):
        # P3 flipped 15 surprise default-on rows to default-off (79 = 94 - 15);
        # the 21st increment added three default-on CloudContent rows (82 = 79 + 3);
        # the 22nd increment added ten default-on rows (92 = 82 + 10): OOBE and
        # ShareSheet machine rows plus eight default-user Spotlight/consumer rows.
        self.assertEqual(len(self.rows), 92)

    def test_readme_contains_generated_table(self):
        self.assertIn(self.table, self.readme,
                      "README default-run table drifted from WIM-Servicer-Catalogue.json")

    def test_review_p3_groups_are_default_off_in_catalogue(self):
        by_id = {r["id"]: r for r in load_settings()}
        for rid in ("W1-0095", "W1-0149", "W1-0057", "W1-0002", "W1-0131"):
            self.assertEqual(by_id[rid]["default_state"], "off", rid)
        for rid in [f"W1-{n:04d}" for n in range(134, 145)]:
            self.assertEqual(by_id[rid]["default_state"], "off", rid)
        # No default-on row may sit in the two review-created categories.
        cats = {r["category"] for r in self.rows}
        self.assertNotIn("Compatibility", cats)
        self.assertNotIn("RemoteManagement", cats)

    def test_no_boilerplate_impact_remains(self):
        boilerplate = ("May disable consumer conveniences named in the row path; "
                       "verify the affected component still behaves as required (R7).")
        hits = [r["id"] for r in load_settings() if r["impact"] == boilerplate]
        self.assertEqual(hits, [], "review P3: every boilerplate impact must be row-specific")

    def test_negative_control_dropped_row_is_detected(self):
        mutated = self.readme.replace(self.table.splitlines()[2], "", 1)
        self.assertNotIn(self.table, mutated)

    def test_negative_control_changed_data_cell_is_detected(self):
        first = self.table.splitlines()[2]
        mutated_row = re.sub(r"\| `\d+` \|", "| `999` |", first, count=1)
        self.assertNotEqual(first, mutated_row)
        mutated_table = self.table.replace(first, mutated_row, 1)
        # The README holds the real table; the mutated variant must be absent.
        self.assertNotIn(mutated_table, self.readme)


if __name__ == "__main__":
    unittest.main()
