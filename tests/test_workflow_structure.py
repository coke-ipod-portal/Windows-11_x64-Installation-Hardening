#!/usr/bin/env python3
"""Guard: GitHub Actions workflow steps must carry a runnable action.

A step with only `name` (no `uses`/`run`) makes GitHub reject the ENTIRE workflow
file with 'Invalid workflow file ... Add one of these properties: cancel, run,
shell, uses, wait, wait-all, with, working-directory'. This test scans every
workflow file in .github/workflows and asserts every step has an action key.

The scan is deliberately structural (the repo's workflow files use the standard
shape: a `steps:` list of flat `- name:`/`- uses:` items) — YAML is validated
by GitHub itself, this guard covers the failure mode GitHub reports on run.
"""
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

VALID_STEP_KEYS = ("uses:", "run:", "cancel:", "wait:", "wait-all:", "with:")


def workflow_steps(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    steps = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        m = re.match(r"^-\s*(.*)$", stripped)
        if m:
            indent = len(lines[i]) - len(lines[i].lstrip())
            step_lines = [lines[i].strip()]
            j = i + 1
            while j < len(lines):
                next_line = lines[j]
                if not next_line.strip():
                    j += 1
                    continue
                next_indent = len(next_line) - len(next_line.lstrip())
                if next_indent <= indent:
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


if __name__ == "__main__":
    unittest.main()
