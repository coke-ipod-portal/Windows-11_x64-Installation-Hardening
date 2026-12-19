"""Spec section 24.7 propagation invariants 3 and 5 (portable, R0).

Invariant 3: every class ID in the component-class registry appears in the WS2
artifact matrix AND in the goal (research-and-coverage) matrix, and neither
matrix invents a class ID the registry does not own. The goal matrix's coverage
status column must stay in lockstep with the normative ``state/COVERAGE.json``.

Invariant 5: no relative link or anchor resolves to nothing across every
git-tracked markdown file. Link semantics enforced here:

- a relative file target must exist on disk;
- an ``#L<n>`` line anchor is valid iff ``n`` does not exceed the target's
  line count (GitHub line-anchor semantics, any file type);
- a heading anchor is valid iff it matches a GitHub-style slug of a heading in
  the target markdown file (lowercase, punctuation stripped, spaces to hyphens);
- ``http(s)://`` and ``mailto:`` targets are out of scope for this invariant.

Every check carries a negative control proving it detects malformed input.
"""
import json
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "catalog" / "classes.json"
COVERAGE = ROOT / "state" / "COVERAGE.json"
WS2_MATRIX = ROOT / "docs" / "ws2-artifact-matrix.md"
GOAL_MATRIX = ROOT / "docs" / "research-and-coverage-matrix.md"

CLASS_TOKEN_RE = re.compile(r"\bC\d{2}\b")
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
LINE_ANCHOR_RE = re.compile(r"^L(\d+)$")
HEADING_RE = re.compile(r"(?m)^#{1,6}\s+(.+)$")


def registry_ids():
    rows = json.loads(REGISTRY.read_text(encoding="utf-8"))["classes"]
    return [row["Id"] for row in rows]


def coverage_statuses():
    rows = json.loads(COVERAGE.read_text(encoding="utf-8"))["classes"]
    return {row["Id"]: row["status"] for row in rows}


def github_slug(heading):
    heading = heading.strip().lower()
    heading = re.sub(r"[^\w\- ]", "", heading, flags=re.UNICODE)
    return heading.replace(" ", "-")


_HEADING_CACHE = {}


def headings_of(path):
    key = str(path)
    if key not in _HEADING_CACHE:
        text = path.read_text(encoding="utf-8", errors="replace")
        _HEADING_CACHE[key] = {github_slug(m.group(1)) for m in HEADING_RE.finditer(text)}
    return _HEADING_CACHE[key]


def line_count(path):
    return len(path.read_text(encoding="utf-8", errors="replace").splitlines())


def tracked_markdown():
    """All git-tracked *.md files, relative to ROOT (glob fallback if git fails)."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "--", "*.md"],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=True,
        ).stdout.split()
        if out:
            return [ROOT / rel for rel in out]
    except (OSError, subprocess.SubprocessError):
        pass
    return [p for p in ROOT.rglob("*.md") if ".git" not in p.parts]


def scan_dead_links(source, text):
    """Return [(source, target, reason)] for link targets in ``text`` that resolve
    to nothing under the semantics documented in this module's docstring.
    ``source`` is the file the text belongs to (used to resolve relative targets)."""
    dead = []
    for match in LINK_RE.finditer(text):
        target = match.group(1)
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if target.startswith("/"):
            file_part, frag = (target[1:].split("#", 1) + [None])[:2] if "#" in target[1:] else (target[1:], None)
            resolved_file = ROOT / file_part
        elif "#" in target:
            file_part, frag = target.split("#", 1)
            resolved_file = (source.parent / file_part).resolve() if file_part else source.resolve()
        else:
            frag = None
            resolved_file = (source.parent / target).resolve()
        if not resolved_file.exists():
            dead.append((str(source), target, "missing-file"))
            continue
        if frag is None:
            continue
        line_match = LINE_ANCHOR_RE.match(frag)
        if line_match:
            if int(line_match.group(1)) > line_count(resolved_file):
                dead.append((str(source), target, "line-out-of-range"))
        elif resolved_file.suffix == ".md":
            if frag.lower() not in headings_of(resolved_file):
                dead.append((str(source), target, "no-heading-slug"))
        else:
            dead.append((str(source), target, "anchor-on-non-markdown"))
    return dead


def assert_ids_present(text, ids, label):
    """Core of invariant 3's presence check (shared with negative controls)."""
    for class_id in ids:
        if not re.search(rf"\b{class_id}\b", text):
            raise AssertionError(f"invariant 3: {class_id} missing from {label}")


def assert_no_unknown_tokens(text, ids, label):
    """Core of invariant 3's no-invented-IDs check (shared with negative controls)."""
    unknown = set(CLASS_TOKEN_RE.findall(text)) - set(ids)
    if unknown:
        raise AssertionError(
            f"invariant 3: {label} names class IDs the registry does not own: {unknown}")


def parse_status_table(goal_text):
    seen = {}
    for line in goal_text.splitlines():
        match = re.match(r"^\|\s*(C\d{2})\s*\|[^|]*\|\s*([a-z-]+)\s*\|", line)
        if match:
            seen[match.group(1)] = match.group(2)
    return seen


def assert_status_table(goal_text, expected):
    """Core of the goal-matrix/COVERAGE lockstep check (shared with negative controls)."""
    seen = parse_status_table(goal_text)
    if set(seen) != set(expected):
        raise AssertionError("goal matrix per-class rows must cover exactly the registry IDs")
    for class_id, status in expected.items():
        if seen.get(class_id) != status:
            raise AssertionError(
                f"goal matrix status for {class_id} drifted from state/COVERAGE.json")


class Invariant3ClassMatrixCoverage(unittest.TestCase):
    def test_every_registry_class_id_appears_in_both_matrices(self):
        ids = registry_ids()
        self.assertEqual(len(ids), len(set(ids)))
        assert_ids_present(WS2_MATRIX.read_text(encoding="utf-8"), ids,
                           "ws2-artifact-matrix")
        assert_ids_present(GOAL_MATRIX.read_text(encoding="utf-8"), ids,
                           "research-and-coverage-matrix")

    def test_no_unknown_class_id_tokens_in_either_matrix(self):
        ids = registry_ids()
        for path in (WS2_MATRIX, GOAL_MATRIX):
            assert_no_unknown_tokens(path.read_text(encoding="utf-8"), ids, path.name)

    def test_goal_matrix_coverage_status_matches_coverage_json(self):
        assert_status_table(GOAL_MATRIX.read_text(encoding="utf-8"), coverage_statuses())

    def test_negative_control_missing_class_is_detected(self):
        # Mutate the goal matrix so the victim ID appears nowhere at all; the
        # exact presence core used by the real test must reject it.
        victim = registry_ids()[0]
        mutated = GOAL_MATRIX.read_text(encoding="utf-8").replace(victim, victim + "X")
        self.assertNotRegex(mutated, rf"\b{victim}\b")
        with self.assertRaises(AssertionError):
            assert_ids_present(mutated, registry_ids(), "mutated goal matrix")

    def test_negative_control_unknown_class_is_detected(self):
        text = WS2_MATRIX.read_text(encoding="utf-8") + "\n| C36 | invented | nowhere |\n"
        with self.assertRaises(AssertionError):
            assert_no_unknown_tokens(text, registry_ids(), "mutated ws2 matrix")

    def test_negative_control_status_drift_is_detected(self):
        mutated = GOAL_MATRIX.read_text(encoding="utf-8").replace(
            "| C01 | ", "| C01 | ", 1)
        # Flip the first status cell C01 row: not-enumerable -> enumerated.
        mutated = re.sub(
            r"(?m)^(\| C01 \| [^|]+\| )not-enumerable( \|)",
            r"\1enumerated\2", mutated, count=1)
        self.assertIn("| C01 |", mutated)
        with self.assertRaises(AssertionError):
            assert_status_table(mutated, coverage_statuses())


class Invariant5LinkResolution(unittest.TestCase):
    def test_no_dead_relative_links_or_anchors(self):
        dead = []
        for path in tracked_markdown():
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            dead.extend(scan_dead_links(path, text))
        self.assertEqual(dead, [], f"invariant 5: dead links/anchors: {dead[:10]}")

    def test_negative_control_missing_file_link_is_detected(self):
        dead = scan_dead_links(ROOT / "README.md", "[x](docs/definitely-not-a-real-file.md)")
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0][2], "missing-file")

    def test_negative_control_out_of_range_line_anchor_is_detected(self):
        dead = scan_dead_links(ROOT / "README.md", "[x](README.md#L999999999)")
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0][2], "line-out-of-range")

    def test_negative_control_bad_heading_slug_is_detected(self):
        dead = scan_dead_links(ROOT / "README.md", "[x](README.md#no-such-heading-exists)")
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0][2], "no-heading-slug")

    def test_positive_control_valid_targets_resolve_clean(self):
        # Same controls with well-formed targets: the scanner must report nothing.
        dead = scan_dead_links(
            ROOT / "README.md",
            "[a](README.md#L1) [b](docs/ws2-artifact-matrix.md) [c](https://example.com/x) [d](README.md)",
        )
        self.assertEqual(dead, [])


if __name__ == "__main__":
    unittest.main()
