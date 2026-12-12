"""
Portable, text-level contract checks for the WS2 (live enrollment remediation) files.

These validate source markers, BOM, and PowerShell 5.1 compatibility only. They do NOT
execute the scripts or prove runtime/registry/DISM behavior. A malformed-syntax negative
control guards each banned-construct detector.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WS2 = ROOT / "Invoke-EnrollmentRemediation.ps1"
MODULE = ROOT / "src" / "HardeningHelpers.psm1"
PRODUCT = ROOT / "WIM-Servicer-0.1.0.ps1"  # regression: WS1 BOM must stay intact
WS2_PARSE_HARNESS = ROOT / "tests" / "parse-ws2-powershell51.ps1"

# Unambiguous PowerShell 7-only constructs that must not appear in 5.1 code.
BANNED_PATTERNS = [
    (re.compile(r"\?\?"), "null-coalescing '??'"),
    (re.compile(r"\?\?="), "null-coalescing assignment '??='"),
    (re.compile(r"\?\."), "null-conditional member '?.'"),
    (re.compile(r"\?\["), "null-conditional index '?['"),
    (re.compile(r"\)\s*\?\s"), "ternary operator 'cond ? a : b'"),
    (re.compile(r"&&\s"), "pipeline-chain '&&'"),
    (re.compile(r"\|\|\s"), "pipeline-chain '||'"),
    (re.compile(r"ForEach-Object\s+-Parallel"), "ForEach-Object -Parallel"),
    (re.compile(r"ConvertFrom-Json\s+-AsHashtable"), "ConvertFrom-Json -AsHashtable"),
    (re.compile(r"\$IsWindows"), "$IsWindows automatic variable"),
    (re.compile(r"clean\s*\{"), "clean{} block"),
]


def find_banned(text):
    hits = []
    for pattern, label in BANNED_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append((label, m.start()))
    return hits


def read_text(path):
    # BOM-aware read; PS 5.1 reads BOM-less UTF-8 as the default codepage, so we
    # treat BOM-handling separately and read content as UTF-8-BOM-or-plain.
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8")
    return raw.decode("utf-8", errors="replace")


class TestWs2Bom(unittest.TestCase):
    def test_ws2_script_preserves_utf8_bom(self):
        raw = WS2.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "Invoke-EnrollmentRemediation.ps1 must retain UTF-8 BOM")

    def test_helper_module_preserves_utf8_bom(self):
        raw = MODULE.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "src/HardeningHelpers.psm1 must retain UTF-8 BOM")

    def test_ws1_product_bom_intact_regression(self):
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "WIM-Servicer-0.1.0.ps1 BOM must remain intact (regression)")

    def test_bom_strip_negative_control(self):
        raw = WS2.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        stripped = raw.lstrip(b"\xef\xbb\xbf")
        self.assertNotEqual(stripped, raw, "negative control must mutate its fixture")
        self.assertFalse(stripped.startswith(b"\xef\xbb\xbf"))


class TestWs2BannedSyntax(unittest.TestCase):
    def setUp(self):
        self.text = read_text(WS2)
        self.module_text = read_text(MODULE)

    def test_ws2_script_has_no_banned_syntax(self):
        hits = find_banned(self.text)
        self.assertEqual(hits, [], "WS2 script contains PS 7-only syntax: %r" % hits)

    def test_helper_module_has_no_banned_syntax(self):
        hits = find_banned(self.module_text)
        self.assertEqual(hits, [], "Helper module contains PS 7-only syntax: %r" % hits)

    def test_detector_flags_null_coalescing_negative_control(self):
        self.assertTrue(find_banned("$x = $y ?? $z"), "should flag '??'")

    def test_detector_flags_null_conditional_negative_control(self):
        self.assertTrue(find_banned("$x = $y?.Name"), "should flag '?.'")

    def test_detector_flags_pipeline_chain_negative_control(self):
        self.assertTrue(find_banned("Get-A | %{ $_ } && Write-Host done"), "should flag '&&'")

    def test_detector_flags_ternary_negative_control(self):
        self.assertTrue(find_banned("$a = ($b -gt 0) ? 1 : 2"), "should flag ternary")

    def test_detector_accepts_clean_powershell(self):
        clean = "function Test { param([string]$Name) $x = if ($true) { 1 } else { 2 } }"
        self.assertEqual(find_banned(clean), [], "clean PS 5.1 snippet falsely flagged")


class TestWs2GuardMarkers(unittest.TestCase):
    def setUp(self):
        self.text = read_text(WS2)

    def test_supports_should_process_high_present(self):
        self.assertIn(
            "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
            self.text,
            "WS2 entry must declare SupportsShouldProcess with ConfirmImpact High",
        )

    def test_force_is_rejected(self):
        self.assertIn("-Force is no longer supported: backups are never overwritten.", self.text)

    def test_ws1_parameter_refusal_present(self):
        self.assertIn("WS2 refuses WS1 parameter", self.text)
        self.assertIn("function Assert-NotWs1Parameters", self.text)

    def test_mounted_image_refusal_present(self):
        self.assertIn("WS2 refuses to operate on", self.text)
        self.assertIn("function Assert-NotMountedImagePath", self.text)

    def test_whatif_performs_no_writes_marker_present(self):
        self.assertIn("WS2 preview: no log, manifest, or system writes performed.", self.text)

    def test_plan_hash_gate_present(self):
        self.assertIn("Plan hash mismatch", self.text)

    def test_phase_gate_markers_present(self):
        self.assertIn("Apply requires -PlanPath", self.text)
        self.assertIn("Plan requires an inventory file", self.text)

    def test_ir_warning_banner_present(self):
        self.assertIn("NOT a complete APT response", self.text)

    def test_no_tenant_contact_clause_present(self):
        self.assertIn("NEVER contacts, authenticates to, probes, or modifies tenant", self.text)


class TestWs2ParseHarness(unittest.TestCase):
    def test_parse_harness_exists_and_has_negative_control(self):
        self.assertTrue(WS2_PARSE_HARNESS.exists(), "WS2 parse harness must exist")
        harness = read_text(WS2_PARSE_HARNESS)
        self.assertIn("ParseFile", harness, "harness must parse with the Windows PowerShell parser")
        self.assertIn("ParseInput", harness, "harness must include a malformed-syntax negative control")
        self.assertIn("Invoke-EnrollmentRemediation.ps1", harness, "harness must target the WS2 script")
        self.assertIn("HardeningHelpers.psm1", harness, "harness must target the helper module")


if __name__ == "__main__":
    unittest.main()
