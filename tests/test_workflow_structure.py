#!/usr/bin/env python3
"""Guard: GitHub Actions workflow steps must carry a runnable action.

A step with only `name` (no `uses`/`run`) makes GitHub reject the ENTIRE workflow
file with 'Invalid workflow file ... Add one of these properties: cancel, run,
shell, uses, wait, wait-all, with, working-directory'. This test scans every
workflow file in .github/workflows and asserts every step has an action key.

The scan is deliberately structural (the repo's workflow files use the standard
shape: a `steps:` list of flat `- name:`/`- uses:` items) — YAML is validated
by GitHub itself, this guard covers the failure mode GitHub reports on run.

T111: the scan is now scoped to `steps:` blocks. Scanning every `- ` line produced
false positives for ordinary YAML arrays elsewhere in the file (`paths-ignore`,
`branches`, `matrix` values), which cannot contain step keys and are not steps.
"""
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

VALID_STEP_KEYS = ("uses:", "run:", "cancel:", "wait:", "wait-all:", "with:")


def _indent(line):
    return len(line) - len(line.lstrip())


def steps_block_ranges(lines):
    """Yield (start, end) line indexes of the body of every `steps:` key.

    Only a list nested under a `steps:` key can be a GitHub Actions step list.
    Any other `- ` item in the file (paths-ignore, branches, matrix values) is
    not a step and must not be validated as one.
    """
    ranges = []
    for i, line in enumerate(lines):
        if not re.match(r"^\s*steps:\s*$", line):
            continue
        steps_indent = _indent(line)
        j = i + 1
        while j < len(lines):
            if lines[j].strip() and _indent(lines[j]) <= steps_indent:
                break
            j += 1
        ranges.append((i + 1, j))
    return ranges


def workflow_steps(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    steps = []
    for start, end in steps_block_ranges(lines):
        i = start
        while i < end:
            stripped = lines[i].strip()
            m = re.match(r"^-\s*(.*)$", stripped)
            if m:
                indent = _indent(lines[i])
                step_lines = [stripped]
                j = i + 1
                while j < end:
                    next_line = lines[j]
                    if not next_line.strip():
                        j += 1
                        continue
                    if _indent(next_line) <= indent:
                        break
                    step_lines.append(next_line.strip())
                    j += 1
                steps.append(" ".join(step_lines))
                i = j
            else:
                i += 1
    return steps


class TestWorkflowStructure(unittest.TestCase):
    def test_every_step_has_action_key(self):
        files = sorted(WORKFLOWS_DIR.glob("*.yml")) + sorted(WORKFLOWS_DIR.glob("*.yaml"))
        self.assertTrue(files, "no workflow files found")
        problems = []
        for f in files:
            steps = workflow_steps(f)
            self.assertTrue(steps, f"{f.name}: no steps parsed (scanner broken?)")
            for step in steps:
                if not any(k in step for k in VALID_STEP_KEYS):
                    problems.append(f"{f.name}: step '{step}' has no action key")
        self.assertEqual(problems, [], "name-only steps are rejected by GitHub:\n" + "\n".join(problems))

    def test_scanner_finds_steps_and_flags_name_only_steps(self):
        # Negative control: craft a fixture file with one valid and one name-only
        # step and require the scan to flag exactly the name-only one.
        fixture = Path(tempfile.mkdtemp()) / "bad.yml"
        fixture.write_text(
            "jobs:\n"
            "  x:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - name: bogus\n"
            "      - run: echo ok\n",
            encoding="utf-8",
        )
        steps = workflow_steps(fixture)
        self.assertEqual(len(steps), 3)
        name_only = [s for s in steps if not any(k in s for k in VALID_STEP_KEYS)]
        self.assertEqual(len(name_only), 1)
        self.assertIn("bogus", name_only[0])

    def test_non_step_yaml_arrays_are_ignored(self):
        # Negative control for the T111 scoping fix: a `- ` list that is NOT under
        # `steps:` (paths-ignore, branches, matrix) must not be treated as steps.
        fixture = Path(tempfile.mkdtemp()) / "arrays.yml"
        fixture.write_text(
            "on:\n"
            "  push:\n"
            "    paths-ignore:\n"
            "      - 'state/**'\n"
            "      - 'docs/**'\n"
            "jobs:\n"
            "  x:\n"
            "    runs-on: ubuntu-latest\n"
            "    strategy:\n"
            "      matrix:\n"
            "        py: ['3.10', '3.11']\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: echo ok\n",
            encoding="utf-8",
        )
        steps = workflow_steps(fixture)
        self.assertEqual(len(steps), 2, f"expected only the 2 step items, got {steps}")
        for step in steps:
            self.assertTrue(any(k in step for k in VALID_STEP_KEYS), step)


if __name__ == "__main__":
    unittest.main()
