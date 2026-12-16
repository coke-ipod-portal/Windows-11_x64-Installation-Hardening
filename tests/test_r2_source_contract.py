"""
Portable contract checks for the R2 (PSScriptAnalyzer) gate.

These validate repository structure and pins only. They do NOT execute the analyzer
(that happens in CI on windows-latest, where pwsh is available). Every assertion here
is a text/data-level check of the repo contract:
  - PSScriptAnalyzerSettings.psd1 exists, is a strict PowerShell hashtable with the
    required narrow rule set (PSUseCompatibleSyntax + PSUseCompatibleCommands for the
    declared 5.1 framework profile),
  - tests/ps-analyzer-check.ps1 exists, contains the negative control, and the gate
    fails on findings (no silent pass),
  - the CI workflow installs PSScriptAnalyzer pinned to 1.25.0 and runs the check
    script (no unpinned install).

A malformed-settings negative control guards the findings-fail-gate logic in the same
shape as the parse-harness negative controls.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / "PSScriptAnalyzerSettings.psd1"
CHECK = ROOT / "tests" / "ps-analyzer-check.ps1"
WORKFLOW = ROOT / ".github" / "workflows" / "windows-powershell51-parse.yml"

REQUIRED_PROFILE = (
    "win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework"
)
PIN = "1.25.0"


def read_text(path):
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return raw.decode("utf-8", errors="replace")


class TestR2SettingsContract(unittest.TestCase):
    def setUp(self):
        self.text = read_text(SETTINGS)

    def test_settings_file_exists(self):
        self.assertTrue(SETTINGS.is_file(), "PSScriptAnalyzerSettings.psd1 must exist at repo root")

    def test_settings_enables_narrow_rules(self):
        # Both rules must be named explicitly and enabled.
        self.assertIn("PSUseCompatibleSyntax", self.text)
        self.assertIn("PSUseCompatibleCommands", self.text)
        self.assertRegex(self.text, r"IncludeRules\s*=\s*@\(['\"]PSUseCompatibleSyntax['\"].*['\"]PSUseCompatibleCommands['\"]")

    def test_settings_targets_powershell_51(self):
        self.assertRegex(self.text, r"TargetVersions\s*=\s*@\(\s*['\"]5\.1['\"]\s*\)",
                          "PSUseCompatibleSyntax must target 5.1")

    def test_settings_targets_documented_win10_framework_profile(self):
        self.assertIn(REQUIRED_PROFILE, self.text,
                      "PSUseCompatibleCommands TargetProfiles must include the declared win-48 5.1 framework profile")

    def test_settings_is_an_actual_powershell_hashtable(self):
        # Structural check only (no PS interpreter locally): comments must be
        # stripped and the file must begin with a hashtable literal.
        body = []
        for line in self.text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            body.append(stripped)
        joined = " ".join(body)
        self.assertTrue(joined.startswith("@{"), "settings must be a hashtable literal")
        self.assertTrue(joined.rstrip().endswith("}"), "settings must be a hashtable literal")
        self.assertIn("Rules", self.text)
        self.assertIn("Severity", self.text)

    def test_settings_documents_runtime_caveat(self):
        # The settings file must document, in-line, why PSUseCompatibleSyntax cannot
        # fire under PS 5.1 and what enforces syntax compatibility instead.
        self.assertIn("PSUseCompatibleSyntax", self.text)
        self.assertRegex(self.text, r"(?i)(net462|PS 5\.1|PS 5\.1 parser|PSV7)")
        self.assertIn("PSScriptAnalyzer", self.text)


class TestR2CheckScriptContract(unittest.TestCase):
    def setUp(self):
        self.text = read_text(CHECK)

    def test_check_script_exists(self):
        self.assertTrue(CHECK.is_file(), "tests/ps-analyzer-check.ps1 must exist")

    def test_check_script_requires_powershell_51(self):
        self.assertIn("#Requires -Version 5.1", self.text)

    def test_check_script_runs_negative_control_and_fails_on_findings(self):
        self.assertIn("negative control", self.text.lower())
        self.assertIn("Invoke-ScriptAnalyzer", self.text)
        self.assertIn("PSUseCompatibleSyntax", self.text)
        # The gate must throw on findings (not silently succeed).
        self.assertIn("throw", self.text)
        self.assertRegex(self.text, r"findings\.Count\s*-gt\s*0", "gate must fail on findings")

    def test_check_script_reports_annotations(self):
        self.assertIn("Write-Output", self.text)
        self.assertIn("::warning", self.text)

    def test_check_script_covers_tests_ps1_harnesses(self):
        # The mission scope includes the tests/ PowerShell harnesses, not just the
        # three product files. The gate must analyse them via a Get-ChildItem over tests/.
        self.assertIn("Get-ChildItem", self.text)
        self.assertIn("'tests'", self.text.lower())  # tests/ path segment


class TestR2WorkflowContract(unittest.TestCase):
    def setUp(self):
        self.text = read_text(WORKFLOW)

    def test_workflow_has_r2_step(self):
        self.assertIn("ps-analyzer-check.ps1", self.text,
                      "CI workflow must run the R2 check script")

    def test_workflow_pins_psscriptanalyzer_version(self):
        # Install-Module PSScriptAnalyzer must not be unpinned or unverified.
        self.assertRegex(self.text, r"Install-Module\s+PSScriptAnalyzer[^\n]*-RequiredVersion\s*(" + re.escape(PIN) + r")",
                         "CI workflow must pin PSScriptAnalyzer to 1.25.0")

    def test_workflow_does_not_unpin_psscriptanalyzer(self):
        # No unqualified `Install-Module PSScriptAnalyzer` without -RequiredVersion.
        matches = re.findall(r"Install-Module\s+PSScriptAnalyzer[^\n]*", self.text)
        self.assertTrue(len(matches) >= 1, "workflow must install PSScriptAnalyzer")
        for m in matches:
            self.assertIn("-RequiredVersion", m, "PSScriptAnalyzer install must be pinned")

    def test_workflow_r2_step_surfaced_as_annotation(self):
        # The R2 step must surface failures as GitHub check annotations.
        step = re.search(r"name:\s*PSScriptAnalyzer R2.*?(?=\n      - name:)", self.text, re.DOTALL)
        self.assertIsNotNone(step, "R2 step must exist in workflow")
        self.assertIn("::error", step.group(0), "R2 step must write ::error:: annotations on failure")



    def test_analyzer_harness_uses_portable_temp(self) -> None:
        """R2-ANALYZER-PWSH-TEMP-2026-12-16: $env:TEMP is null on Linux pwsh.

        The analyzer-pwsh CI job executes tests/ps-analyzer-check.ps1 under
        pwsh on ubuntu; $env:TEMP does not exist there, so Join-Path threw
        'Cannot bind argument to parameter Path because it is null' and the
        job died before the analyzer ran. Temp paths must use
        [System.IO.Path]::GetTempPath(), which resolves on both platforms.
        """
        text = (ROOT / "tests" / "ps-analyzer-check.ps1").read_text(encoding="utf-8")

        def flagged(src: str) -> bool:
            return "$env:TEMP" in src

        # Negative control: the detector must flag the exact defect class.
        self.assertTrue(flagged("$p = Join-Path $env:TEMP ('x')"),
                        "detector must reject $env:TEMP usage")
        # The real harness must be clean.
        self.assertFalse(flagged(text),
                         "ps-analyzer-check.ps1 must not use $env:TEMP "
                         "(null on Linux pwsh; use [System.IO.Path]::GetTempPath())")
        self.assertIn("GetTempPath()", text)


if __name__ == "__main__":
    unittest.main()
