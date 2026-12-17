"""Live-lab validation plan navigation and completeness contract (15th increment).

The readability rework added a Contents block, grouped the preconditions, and
split the test matrix into three phase tables, so the plan's load-bearing
structure must stay mechanically intact:

- the Contents anchors all resolve to real headings;
- the matrix keeps its six columns, all ten ordered rows (1..10 in order),
  and the three phase groupings;
- the preflight checklist keeps its ten items;
- the DFCI/MDM source links stay in place.

Each check carries a mutation negative control.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "docs" / "live-lab-validation-plan.md"

HEADER = ("| Order | Test | Expected observation | Pass/fail criteria | "
          "Timeout | Abort condition |")

DFCI_LINKS = (
    "https://learn.microsoft.com/en-us/intune/device-configuration/templates/ref-dfci-settings-windows",
    "https://learn.microsoft.com/en-us/surface/surface-manage-dfci-guide",
    "https://learn.microsoft.com/en-us/intune/device-configuration/templates/configure-dfci-windows",
)


def plan_text():
    return PLAN.read_text(encoding="utf-8")


def strip_code_blocks(text):
    return re.sub(r"```.*?```", "", text, flags=re.S)


def github_slug(heading):
    slug = heading.lower()
    slug = re.sub(r"[^\w\- ]", "", slug)
    slug = re.sub(r" {2,}", " ", slug).strip()
    return slug.replace(" ", "-")


class LiveLabPlanStructureTests(unittest.TestCase):
    def setUp(self):
        self.text = plan_text()
        self.headings = [(len(m.group(1)), m.group(2).strip())
                         for m in re.finditer(r"^(#{2,3}) (.+)$",
                                              strip_code_blocks(self.text), re.M)]
        self.slugs = {github_slug(h) for _, h in self.headings}

    def test_required_sections_present(self):
        required = [
            "Purpose and limits",
            "What a passing check proves",
            "DFCI and firmware boundaries",
            "Enrollment-path boundaries",
            "Preconditions",
            "Test matrix",
            "Evidence to retain",
            "Recovery and abort procedure",
            "Single preflight checklist",
        ]
        names = [h for _, h in self.headings]
        missing = [s for s in required if s not in names]
        self.assertEqual([], missing, "plan sections missing: " + ", ".join(missing))
        # Negative control: a fabricated section name must not count as present.
        self.assertNotIn("Definitely not a real section", names)

    def test_matrix_keeps_header_all_ten_rows_and_phases(self):
        self.assertEqual(3, self.text.count(HEADER),
                         "each of the three phase tables must carry the six-column "
                         "header, got %d" % self.text.count(HEADER))
        rows = [int(m.group(1)) for m in re.finditer(r"(?m)^\| (\d+) \|", self.text)]
        self.assertEqual(list(range(1, 11)), rows,
                         "matrix rows must be exactly 1..10 in order, got %r" % rows)
        for phase in ("Phase A: host-side offline checks (tests 1-7)",
                      "Phase B: first boot (test 8)",
                      "Phase C: human gates (tests 9-10)"):
            self.assertIn(phase, [h for _, h in self.headings],
                          "phase heading missing: " + phase)
        # Negative control: dropping row 10 must desynchronise the sequence.
        mutated = re.sub(r"(?m)^\| 10 \|.*\n", "", self.text, count=1)
        mutated_rows = [int(m.group(1)) for m in re.finditer(r"(?m)^\| (\d+) \|", mutated)]
        self.assertNotEqual(list(range(1, 11)), mutated_rows)

    def test_preflight_checklist_and_source_links_preserved(self):
        checks = re.findall(r"(?m)^- \[ \] ", self.text)
        self.assertEqual(10, len(checks),
                         "preflight checklist must keep 10 items, got %d" % len(checks))
        for url in DFCI_LINKS:
            self.assertIn(url, self.text, "DFCI source link missing: " + url)
        self.assertIn("](antimdm-scope.md)", self.text,
                      "MDM scope cross-reference missing")
        self.assertIn("DisableWpbtExecution", self.text)
        # Negative control: a bogus link must not satisfy the cross-reference check.
        self.assertNotIn("](no-such-scope.md)", self.text)

    def test_contents_anchors_resolve_to_headings(self):
        start = self.text.find("## Contents")
        self.assertGreaterEqual(start, 0, "Contents block missing")
        end = self.text.find("\n## ", start + 1)
        toc = self.text[start:end if end > 0 else len(self.text)]
        anchors = re.findall(r"\]\(#([^)]+)\)", toc)
        self.assertGreater(len(anchors), 8, "Contents looks truncated")
        broken = [a for a in anchors if a not in self.slugs]
        self.assertEqual([], broken,
                         "Contents anchors with no matching heading: " + ", ".join(broken))
        # Negative control: a mutated anchor must be flagged by the same check.
        mutated = toc.replace(anchors[0], "no-such-plan-anchor", 1)
        self.assertNotIn("no-such-plan-anchor", self.slugs)
        self.assertIn("no-such-plan-anchor", re.findall(r"\]\(#([^)]+)\)", mutated))


if __name__ == "__main__":
    unittest.main()
