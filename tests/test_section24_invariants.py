"""Spec section 24.7 propagation invariants 2, 3, 5 and 7 (portable, R0).

Invariant 2 (exit-code reachability): the README exit-code tables and every
executable exit path in WIM-Servicer-2.0.0.ps1 agree bidirectionally - the WS1
table documents exactly the binary values the WS1 paths assign/exit, the WS2
table documents exactly the ``$ExitCode`` hashtable, every numeric exit value
anywhere in the file stays inside the two tables, every documented WS2 code is
reachable (catch-chain literal or ``$ExitCode.<key>`` usage), and the WS2
remediation function never returns a bare numeric literal.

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

Invariant 7 (single normative statement): each Safety-contracts bullet in
README.md - the normative home for the safety rules - occurs (whitespace-
normalized) in exactly one tracked markdown file. Other documents may link or
paraphrase the rules, but copying a statement creates a second normative
source and fails.

Invariant 9 (help/parameter parity): every ``.PARAMETER`` entry in the
product's comment-based help names a parameter that exists in the script
``param()`` block, and every script parameter is present in the help block
either as a ``.PARAMETER`` entry or as a word-boundary ``-Name`` mention.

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

PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
README = ROOT / "README.md"
SAFETY_HEADING = "## Safety contracts (both workstreams)"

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


def _readme_exit_region(start_heading, end_pattern):
    text = README.read_text(encoding="utf-8")
    start = text.index(start_heading)
    end_match = re.search(end_pattern, text[start:])
    end = start + end_match.start() if end_match else len(text)
    region = text[start:end]
    return {int(m.group(1)) for m in re.finditer(r"(?m)^\|\s*(\d+)\s*\|", region)}


def readme_exit_tables():
    """(WS1, WS2) documented exit-code sets from the README Exit codes tables."""
    ws1 = _readme_exit_region(
        "## Exit codes\n", r"(?m)^### WS2 phases\s*$")
    ws2 = _readme_exit_region(
        "### WS2 phases\n", r"(?m)^(?:## |### Verification evaluation)")
    return ws1, ws2


def readme_verification_exit_table():
    return _readme_exit_region("### Verification evaluation\n", r"(?m)^(?:## |### Snapshot comparison)")


def readme_comparison_exit_table():
    return _readme_exit_region("### Snapshot comparison\n", r"(?m)^## ")


def split_verification_dispatch(text):
    """(product text without the read-only host dispatches, verification block,
    snapshot-comparison block)."""
    start = text.index("    if ($PSCmdlet.ParameterSetName -eq 'VerificationEvidence') {")
    middle = text.index("    if ($PSCmdlet.ParameterSetName -eq 'SnapshotComparison') {", start)
    end = text.index("    if ($PSCmdlet.ParameterSetName -eq 'OfflineRemediation') {", middle)
    return text[:start] + text[end:], text[start:middle], text[middle:end]


def product_exit_facts():
    """Every executable exit-code fact extracted from the product script."""
    text, verification, comparison = split_verification_dispatch(PRODUCT.read_text(encoding="utf-8-sig"))
    facts = {"verification_exits": {int(c) for c in re.findall(r"\bexit\s+(\d+)\b", verification)},
             "comparison_exits": {int(c) for c in re.findall(r"\bexit\s+(\d+)\b", comparison)}}
    table_block = re.search(r"\$ExitCode = @\{(.*?)\}", text, re.S)
    facts["ws2_table"] = {
        key: int(value)
        for key, value in re.findall(r"(\w+)\s*=\s*(\d+)", table_block.group(1))
    }
    facts["literal_exits"] = {
        int(m.group(1)) for m in re.finditer(r"(?m)^\s*exit\s+(\d+)\b", text)
    }
    facts["script_exit_assigns"] = {
        int(m.group(1))
        for m in re.finditer(r"\$script:ExitCode\s*=\s*(\d+)\b", text)
    }
    facts["restore_assigns"] = {
        int(m.group(1))
        for m in re.finditer(r"\$restoreExit\s*=\s*(\d+)\b", text)
    }
    facts["dispatcher_codes"] = {
        int(m.group(1))
        for m in re.finditer(r"\$ws2FailureCode\s*=\s*(\d+)\b", text)
    }
    used_keys = {m.group(1) for m in re.finditer(r"\$ExitCode\.(\w+)", text)}
    facts["table_key_usages"] = used_keys
    facts["phase_exit_key_assigns"] = {
        m.group(1)
        for m in re.finditer(r"\$phaseExitCode\s*=\s*\$ExitCode\.(\w+)", text)
    }
    facts["phase_exit_literal_assigns"] = {
        int(m.group(1))
        for m in re.finditer(r"\$phaseExitCode\s*=\s*(\d+)\b", text)
    }
    # Invoke-WS2OfflineRemediation body: no bare numeric returns.
    fn_start = text.index("function Invoke-WS2OfflineRemediation")
    fn_end = text.index("\nfunction ", fn_start + 10)
    fn_body = text[fn_start:fn_end]
    facts["bare_numeric_returns"] = {
        int(m.group(1)) for m in re.finditer(r"(?m)^\s*return\s+(\d+)\b", fn_body)
    }
    facts["fn_returns_phase_exit"] = bool(
        re.search(r"(?m)^\s*return\s+\$phaseExitCode\s*$", fn_body))
    return facts


def assert_exit_code_contract(ws1_table, ws2_table, facts, label=""):
    """Core of invariant 2 (shared with negative controls)."""
    where = label or "exit-code contract"
    ws2_values = set(facts["ws2_table"].values())
    # Bidirectional: README WS1 table == WS1 executable values.
    ws1_values = (facts["script_exit_assigns"] | facts["literal_exits"]
                  | facts["restore_assigns"])
    if ws1_table != ws1_values:
        raise AssertionError(
            f"invariant 2: {where}: WS1 table {sorted(ws1_table)} != "
            f"WS1 executable values {sorted(ws1_values)}")
    # Bidirectional: README WS2 table == the $ExitCode hashtable.
    if ws2_table != ws2_values:
        raise AssertionError(
            f"invariant 2: {where}: WS2 table {sorted(ws2_table)} != "
            f"$ExitCode hashtable {sorted(ws2_values)}")
    # No undocumented numeric exit anywhere.
    all_values = (ws1_values | facts["dispatcher_codes"]
                  | facts["phase_exit_literal_assigns"])
    undocumented = all_values - ws1_table - ws2_table
    if undocumented:
        raise AssertionError(
            f"invariant 2: {where}: undocumented exit codes returned: "
            f"{sorted(undocumented)}")
    # Every documented WS2 code is reachable: 0 via Success, others via a
    # catch-chain literal or an $ExitCode.<key> usage / phase assignment.
    used_values = {facts["ws2_table"][k] for k in facts["table_key_usages"]
                   if k in facts["ws2_table"]}
    phantom_keys = facts["table_key_usages"] - set(facts["ws2_table"])
    if phantom_keys:
        raise AssertionError(
            f"invariant 2: {where}: $ExitCode keys not in the table: "
            f"{sorted(phantom_keys)}")
    reachable = facts["dispatcher_codes"] | used_values
    unreachable = ws2_table - {0} - reachable
    if unreachable:
        raise AssertionError(
            f"invariant 2: {where}: documented WS2 codes with no reachable "
            f"path: {sorted(unreachable)}")
    for key in facts["phase_exit_key_assigns"]:
        if key not in facts["ws2_table"]:
            raise AssertionError(
                f"invariant 2: {where}: $phaseExitCode assigned from unknown "
                f"key {key}")
    if facts["phase_exit_literal_assigns"] - ws2_table:
        raise AssertionError(
            f"invariant 2: {where}: $phaseExitCode literal outside the table: "
            f"{sorted(facts['phase_exit_literal_assigns'] - ws2_table)}")
    if facts["bare_numeric_returns"]:
        raise AssertionError(
            f"invariant 2: {where}: Invoke-WS2OfflineRemediation returns bare "
            f"numerics {sorted(facts['bare_numeric_returns'])}")
    if not facts["fn_returns_phase_exit"]:
        raise AssertionError(
            f"invariant 2: {where}: Invoke-WS2OfflineRemediation must return "
            f"$phaseExitCode")


def safety_section_statements():
    """Whitespace-normalized bullet statements of README's Safety contracts."""
    text = README.read_text(encoding="utf-8")
    start = text.index(SAFETY_HEADING)
    end_match = re.search(r"(?m)^##\s+\S", text[start + 10:])
    section = text[start:start + 10 + end_match.start()] if end_match else text[start:]
    statements, current = [], None
    for line in section.splitlines():
        if line.startswith("- "):
            if current is not None:
                statements.append(" ".join(current))
            current = [line[2:]]
        elif current is not None and line[:1] in (" ", "\t") and line.strip():
            current.append(line.strip())
        elif current is not None:
            statements.append(" ".join(current))
            current = None
    if current is not None:
        statements.append(" ".join(current))
    return [re.sub(r"\s+", " ", s).strip() for s in statements]


def tracked_markdown_contents(extra_edits=None):
    """Normalized contents of every tracked markdown file, with optional
    {relative_path: appended_text} edits applied in memory (for controls)."""
    contents = {}
    for path in tracked_markdown():
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(ROOT))
        if extra_edits and rel in extra_edits:
            text += extra_edits[rel]
        contents[rel] = re.sub(r"\s+", " ", text)
    return contents


def assert_single_normative_home(statements, contents, label=""):
    """Core of invariant 7 (shared with negative controls)."""
    where = label or "safety statements"
    for statement in statements:
        homes = [rel for rel, text in contents.items() if statement in text]
        if len(homes) != 1:
            raise AssertionError(
                f"invariant 7: {where}: statement has {len(homes)} homes "
                f"{homes}: {statement[:80]!r}")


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
        text = WS2_MATRIX.read_text(encoding="utf-8") + "\n| C38 | invented | nowhere |\n"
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


PARAM_BLOCK_RE = re.compile(r"\[CmdletBinding[^\]]*\]\s*\r?\nparam\(")
PARAM_NAME_RE = re.compile(r"(?m)^\s*(?:\[[^\]]+\]\s*)*\$(\w+)")
HELP_PARAM_RE = re.compile(r"(?m)^\.PARAMETER\s+(\w+)\s*$")
HELP_MENTION_RE_TMPL = r"(?<![\w-])-{name}(?![\w-])"


def script_param_names():
    """Parameter names declared in the product script's param() block."""
    text = PRODUCT.read_text(encoding="utf-8-sig")
    match = PARAM_BLOCK_RE.search(text)
    if match is None:
        raise AssertionError("product param() block not found")
    start = text.index("(", match.end() - 1)
    depth = 0
    for pos in range(start, len(text)):
        if text[pos] == "(":
            depth += 1
        elif text[pos] == ")":
            depth -= 1
            if depth == 0:
                break
    else:
        raise AssertionError("product param() block not closed")
    return PARAM_NAME_RE.findall(text[start + 1:pos])


def script_help_block():
    """The product's comment-based help block (from .SYNOPSIS to its #>)."""
    text = PRODUCT.read_text(encoding="utf-8-sig")
    start = text.index(".SYNOPSIS")
    end = text.index("#>", start)
    return text[start:end]


def assert_no_phantom_help_parameters(help_text, param_names, label=""):
    """Core of invariant 9 direction 1 (shared with negative controls)."""
    where = label or "help block"
    declared = HELP_PARAM_RE.findall(help_text)
    if not declared:
        raise AssertionError(
            f"invariant 9: {where}: help block declares no .PARAMETER entries")
    phantoms = sorted(set(declared) - set(param_names))
    if phantoms:
        raise AssertionError(
            f"invariant 9: {where}: .PARAMETER entries with no script "
            f"parameter: {phantoms}")


def assert_every_parameter_documented(help_text, param_names, label=""):
    """Core of invariant 9 direction 2 (shared with negative controls)."""
    where = label or "help block"
    declared = set(HELP_PARAM_RE.findall(help_text))
    missing = []
    for name in param_names:
        mentioned = re.search(HELP_MENTION_RE_TMPL.format(name=name), help_text)
        if not mentioned and name not in declared:
            missing.append(name)
    if missing:
        raise AssertionError(
            f"invariant 9: {where}: script parameters absent from help: "
            f"{missing}")


class Invariant2ExitCodeReachability(unittest.TestCase):
    def test_exit_code_tables_match_code_bidirectionally(self):
        ws1_table, ws2_table = readme_exit_tables()
        self.assertEqual(ws1_table, {0, 1})
        self.assertEqual(ws2_table, {0, 10, 11, 12, 13, 14, 15, 16, 17, 18})
        assert_exit_code_contract(ws1_table, ws2_table, product_exit_facts())
        self.assertEqual(readme_verification_exit_table(), {0, 1, 2, 10})
        self.assertEqual(product_exit_facts()["verification_exits"], {0, 1, 2, 10})
        self.assertEqual(readme_comparison_exit_table(), {0, 10})
        self.assertEqual(product_exit_facts()["comparison_exits"], {0, 10})

    def test_negative_control_bogus_readme_row_is_detected(self):
        ws1_table, ws2_table = readme_exit_tables()
        with self.assertRaises(AssertionError):
            assert_exit_code_contract(ws1_table, ws2_table | {19},
                                      product_exit_facts(), "bogus row")

    def test_negative_control_code_table_drift_is_detected(self):
        ws1_table, ws2_table = readme_exit_tables()
        facts = product_exit_facts()
        del facts["ws2_table"]["VerifyUnresolved"]  # code loses 16
        with self.assertRaises(AssertionError):
            assert_exit_code_contract(ws1_table, ws2_table, facts, "drift")

    def test_negative_control_undocumented_dispatcher_code_is_detected(self):
        ws1_table, ws2_table = readme_exit_tables()
        facts = product_exit_facts()
        facts["dispatcher_codes"] = facts["dispatcher_codes"] | {21}
        with self.assertRaises(AssertionError):
            assert_exit_code_contract(ws1_table, ws2_table, facts, "undocumented")


class Invariant7SingleNormativeStatement(unittest.TestCase):
    def test_safety_contract_statements_have_one_home(self):
        statements = safety_section_statements()
        self.assertGreaterEqual(
            len(statements), 18,
            "Safety contracts section must keep its rule statements")
        assert_single_normative_home(statements, tracked_markdown_contents())

    def test_negative_control_copied_statement_is_detected(self):
        statements = safety_section_statements()
        victim = statements[0]
        contents = tracked_markdown_contents(
            extra_edits={"docs/operator-runbook.md": "\n- " + victim + "\n"})
        with self.assertRaises(AssertionError):
            assert_single_normative_home(statements, contents, "copied")

    def test_positive_control_reworded_pointer_does_not_trip(self):
        statements = safety_section_statements()
        paraphrase = statements[0].replace("requires", "needs", 1)
        self.assertNotEqual(paraphrase, statements[0])
        contents = tracked_markdown_contents(
            extra_edits={"docs/operator-runbook.md": "\n- See README: " + paraphrase + "\n"})
        assert_single_normative_home(statements, contents, "paraphrase")


class Invariant9HelpParameterParity(unittest.TestCase):
    def test_help_declares_no_phantom_parameters(self):
        assert_no_phantom_help_parameters(script_help_block(),
                                          script_param_names())

    def test_every_script_parameter_appears_in_help(self):
        assert_every_parameter_documented(script_help_block(),
                                          script_param_names())

    def test_negative_control_phantom_help_parameter_is_detected(self):
        mutated = script_help_block() + ".PARAMETER NotARealParameter\n    x\n"
        with self.assertRaises(AssertionError):
            assert_no_phantom_help_parameters(mutated, script_param_names(),
                                              "phantom")

    def test_negative_control_undocumented_parameter_is_detected(self):
        help_text = script_help_block()
        # Pick a parameter whose ONLY help presence is its .PARAMETER entry
        # (no -Name mention anywhere else), then drop that entry.
        for victim in HELP_PARAM_RE.findall(help_text):
            if not re.search(HELP_MENTION_RE_TMPL.format(name=victim),
                             help_text):
                break
        else:
            self.fail("no entry-only parameter available as control victim")
        mutated = re.sub(r"(?m)^\.PARAMETER " + victim + r"\n(    .*\n)+",
                         "", help_text, count=1)
        self.assertNotEqual(mutated, help_text)
        self.assertNotIn(f".PARAMETER {victim}\n", mutated)
        with self.assertRaises(AssertionError):
            assert_every_parameter_documented(mutated, script_param_names(),
                                              "undocumented")

    def test_positive_control_synthetic_parity_passes(self):
        help_text = ".SYNOPSIS\n    x\n.PARAMETER Alpha\n    a\n.PARAMETER Beta\n    b\n#>"
        assert_no_phantom_help_parameters(help_text, ["Alpha", "Beta"])
        assert_every_parameter_documented(help_text, ["Alpha", "Beta"])


if __name__ == "__main__":
    unittest.main()
