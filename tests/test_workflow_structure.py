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

VALID_STEP_KEYS = ("uses:", "run:", "cancel:", "wait:", "wait-all:")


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
    def test_pester_invokes_wim_dot_source_runtime_guard(self):
        workflow = (WORKFLOWS_DIR / "windows-powershell51-parse.yml").read_text(encoding="utf-8")
        required = "tests/WIM-Servicer.DotSource.Tests.ps1"
        self.assertIn(required, workflow)
        damaged = workflow.replace(required, "tests/Removed.DotSource.Tests.ps1", 1)
        self.assertNotIn(required, damaged, "negative control must detect when the dot-source guard leaves CI")

    def test_pester_gate_checks_container_block_and_overall_result(self):
        workflow = (WORKFLOWS_DIR / "windows-powershell51-parse.yml").read_text(encoding="utf-8")
        for token in (
            "$result.FailedContainersCount -gt 0",
            "$result.FailedBlocksCount -gt 0",
            "$result.Result -ne 'Passed'",
        ):
            with self.subTest(token=token):
                self.assertIn(token, workflow)

    def test_pester_files_resolve_repo_root_from_parent_of_psscriptroot(self):
        tests_dir = REPO_ROOT / "tests"
        pester_files = sorted(tests_dir.glob("*.Tests.ps1"))
        self.assertTrue(pester_files, "expected Pester test files")
        bad_assign = re.compile(r"if\s*\(\$PSScriptRoot\)\s*\{\s*\$global:\w+\s*=\s*\$PSScriptRoot\s*\}")
        for pf in pester_files:
            text = pf.read_text(encoding="utf-8-sig")
            if "$PSScriptRoot" in text and "WIM-Servicer-0.8.0.ps1" in text:
                with self.subTest(file=pf.name):
                    self.assertIsNone(
                        bad_assign.search(text),
                        f"{pf.name} captures tests/ ($PSScriptRoot) instead of Split-Path -Parent $PSScriptRoot",
                    )
                    self.assertIn("Split-Path -Parent $PSScriptRoot", text)

    def test_pester_files_dot_source_product_inside_beforeall_not_discovery(self):
        tests_dir = REPO_ROOT / "tests"
        for pf in sorted(tests_dir.glob("*.Tests.ps1")):
            text = pf.read_text(encoding="utf-8-sig")
            # A bare script-scope `. $global:...ProductScript` runs in Pester 5
            # Discovery scope and disappears before Describe/It Run scope.
            for lineno, line in enumerate(text.splitlines(), start=1):
                if re.match(r"^\.\s+\$global:\w*ProductScript\b", line):
                    self.fail(
                        f"{pf.name}:{lineno} dot-sources product script at Pester 5 Discovery scope; "
                        "move it inside BeforeAll"
                    )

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

# Top-level keys GitHub Actions accepts. `paths`, `paths-ignore`, `branches`,
# `tags`, and `schedule` are event-trigger sub-keys ONLY: at the top level GitHub
# rejects the entire workflow with "Invalid workflow file", every push fails in
# 0s with zero jobs, and no annotation explains why. That happened on this repo
# (run 49075461297) when a top-level `paths-ignore:` was added by hand.
VALID_TOP_LEVEL_KEYS = {
    "name", "on", "permissions", "env", "defaults", "concurrency", "jobs", "run-name",
}
TRIGGER_ONLY_KEYS = {"paths", "paths-ignore", "branches", "branches-ignore", "tags", "tags-ignore", "schedule", "types", "cron"}


def top_level_keys(text):
    keys = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _indent(line) == 0 and ":" in line:
            keys.append(line.split(":", 1)[0].strip().strip('"\''))
    return keys


class TestWorkflowFileSchema(unittest.TestCase):
    """Reject structurally invalid workflow files before GitHub does.

    GitHub's own validation is authoritative but invisible: it reports a failure
    with an empty job list. These are the two mistake classes that actually cost
    runs on this repository.
    """

    def setUp(self):
        self.path = WORKFLOWS_DIR / "windows-powershell51-parse.yml"
        self.text = self.path.read_text(encoding="utf-8")

    def test_top_level_keys_are_all_valid(self):
        unknown = [k for k in top_level_keys(self.text) if k not in VALID_TOP_LEVEL_KEYS]
        self.assertEqual(
            unknown, [],
            "invalid top-level workflow key(s): GitHub rejects the whole file and every "
            "push fails in 0s with no jobs",
        )

    def test_trigger_only_keys_are_nested_under_an_event(self):
        offenders = []
        for line in self.text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or not stripped:
                continue
            if ":" not in stripped:
                continue
            key = stripped.split(":", 1)[0].strip()
            if key in TRIGGER_ONLY_KEYS and _indent(line) <= 2:
                offenders.append(stripped)
        self.assertEqual(
            offenders, [],
            "trigger-only key(s) must sit under an event in `on:` (indented), never at the "
            "top level or directly under `on:`",
        )

    def test_negative_control_top_level_paths_ignore_detected(self):
        damaged = self.text.replace(
            "on:\n  push:\n",
            "paths-ignore:\n  - 'state/**'\n\non:\n  push:\n",
            1,
        )
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        unknown = [k for k in top_level_keys(damaged) if k not in VALID_TOP_LEVEL_KEYS]
        self.assertIn("paths-ignore", unknown)

    def test_negative_control_trigger_key_after_on_detected(self):
        damaged = self.text.replace("on:\n  push:\n", "on:\n  paths-ignore:\n  - 'state/**'\n  push:\n", 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        offenders = [
            ln.strip() for ln in damaged.splitlines()
            if ln.strip().startswith("paths-ignore") and _indent(ln) <= 2
        ]
        self.assertEqual(offenders, ["paths-ignore:"], "guard must flag a misplaced key")

    def test_guard_steps_are_well_formed(self):
        steps = workflow_steps(self.path)
        self.assertGreater(len(steps), 5, "workflow should still contain its steps")
        for step in steps:
            self.assertTrue(any(k in step for k in VALID_STEP_KEYS), step)

    def test_every_job_has_runs_on_and_steps(self):
        lines = self.text.splitlines()
        start = next(i for i, ln in enumerate(lines) if ln.strip() == "jobs:")
        current = None
        jobs = {}
        for line in lines[start + 1:]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if _indent(line) == 2 and line.rstrip().endswith(":"):
                current = line.strip().rstrip(":")
                jobs[current] = []
            elif current:
                jobs[current].append(line.strip())
        self.assertTrue(jobs, "no jobs parsed")
        for name, body in jobs.items():
            joined = " ".join(body)
            self.assertIn("runs-on:", joined, f"job {name} has no runs-on")
            self.assertIn("steps:", joined, f"job {name} has no steps")

# PowerShell constructs that are parse errors when used inside a `for` init/iterator:
# `for ($x = 0, $y = 1; ...)` must be `for ($x = 0; ...) { $y++ }`. A parse error here
# kills the entire step before any output, so the failure appears with no message.
INVALID_FOR_INIT = re.compile(r"for\s*\(\s*\$\w+\s*=[^;]*,", re.M)


def inline_powershell_issues(text):
    issues = []
    for number, line in enumerate(text.splitlines(), start=1):
        if INVALID_FOR_INIT.search(line):
            issues.append(f"line {number}: for-loop init contains a comma expression")
    return issues


class TestActionPinning(unittest.TestCase):
    def test_every_action_use_is_sha_pinned(self) -> None:
        """Supply-chain guard: floating action tags (e.g. @v4) are forbidden.

        The checkout pin (verified v4.4.0 = 11d5960a...) is load-bearing: a
        revert to a mutable tag would pass every other CI check silently.
        Every `uses:` in every workflow must reference a full 40-hex commit SHA.
        """
        uses_re = re.compile(r"uses:\s*([^\s#]+)")
        sha_re = re.compile(r"^[0-9a-f]{40}$")
        checked = 0
        for wf in sorted(WORKFLOWS_DIR.glob("*.yml")) + sorted(WORKFLOWS_DIR.glob("*.yaml")):
            for line_no, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                m = uses_re.search(line)
                if not m:
                    continue
                ref = m.group(1)
                with self.subTest(workflow=wf.name, line=line_no, ref=ref):
                    self.assertIn("@", ref, f"{wf.name}:{line_no} uses without a ref: {ref!r}")
                    sha = ref.rsplit("@", 1)[1]
                    self.assertRegex(
                        sha, sha_re,
                        f"{wf.name}:{line_no} action {ref!r} is not pinned to a full commit SHA",
                    )
                checked += 1
        self.assertGreater(checked, 0, "no `uses:` lines found — scanner is broken")


class TestInlinePowerShellValidity(unittest.TestCase):
    def test_no_invalid_for_loop_init(self):
        text = (WORKFLOWS_DIR / "windows-powershell51-parse.yml").read_text(encoding="utf-8")
        self.assertEqual(inline_powershell_issues(text), [])

    def test_negative_control_detected(self):
        damaged = "for ($offset = 0, $index = 1; $offset -lt 10; $offset += 3000, $index++) { }"
        self.assertIn("comma expression", " ".join(inline_powershell_issues(damaged)))
