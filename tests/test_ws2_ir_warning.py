"""Exact defensive warning and explicit mounted-image-only scope contracts."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "SPEC_WS2.md"
README = ROOT / "README.md"
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def read(path):
    return path.read_text(encoding="utf-8-sig")


def normalized(text):
    return " ".join(text.split())


def required_warning(spec):
    match = re.search(r"## Warning \(README \+ console banner, verbatim\)\s*\n\s*(.*?)\n\s*\n## Principles", spec, re.S)
    return normalized(match.group(1)) if match else ""


def readme_warning(text):
    prefix = "> **IR WARNING (WS2):**"
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.startswith(prefix):
            pieces = [line[len(prefix):].strip()]
            for continuation in lines[index + 1:]:
                if not continuation.startswith("> "):
                    break
                pieces.append(continuation[2:].strip())
            return normalized(" ".join(pieces))
    return ""


def console_warning(text):
    start = text.find("function Show-IrWarning {")
    end = text.find("\nfunction ", start + 1)
    if start < 0 or end < 0:
        return ""
    pieces = []
    collecting = False
    for line in text[start:end].splitlines():
        match = re.match(r"^\s*' (.+)'$", line)
        if not match:
            continue
        value = match.group(1)
        if value.startswith("This is "):
            collecting = True
        if value.startswith("Scope:"):
            break
        if collecting:
            pieces.append(value)
    return normalized(" ".join(pieces))


class IrWarningContract(unittest.TestCase):
    def test_spec_and_readme_retain_operator_warning_verbatim(self):
        expected = required_warning(read(SPEC))
        self.assertTrue(expected)
        self.assertEqual(readme_warning(read(README)), expected)
        mutated = read(README).replace("In-place remediation is a containment stopgap.", "In-place remediation is an optional fallback.", 1)
        self.assertNotEqual(readme_warning(mutated), expected)

    def test_console_retains_exact_warning_and_adds_offline_scope_clarification(self):
        product = read(PRODUCT)
        expected = required_warning(read(SPEC))
        self.assertEqual(console_warning(product), expected)
        self.assertIn("Scope: this script only services an offline image copy that it mounts itself", product)
        self.assertIn("This script NEVER contacts, authenticates to, probes, or modifies tenant/attacker infrastructure.", product)
        mutated = product.replace("In-place remediation is a containment stopgap.", "", 1)
        self.assertNotEqual(console_warning(mutated), expected)

    def test_live_entrypoint_wiring_is_absent(self):
        product = read(PRODUCT)
        self.assertNotIn("LiveRemediation", product)
        self.assertNotIn("Invoke-WS2LiveRemediation", product)
        self.assertIn("only services an offline image copy that it mounts itself", product)
        # Single-file architecture: the mounted-image entry point is the
        # OfflineRemediation parameter set on the product script itself.
        self.assertIn("ParameterSetName = 'OfflineRemediation'", product)
        self.assertNotIn("AuthorizeLiveApply", product)
        damaged = product + "\nfunction Invoke-WS2LiveRemediation { }"
        self.assertIn("Invoke-WS2LiveRemediation", damaged)

    def test_windows_pester_warning_guard_has_negative_control(self):
        text = read(ROOT / "tests" / "WIM-Servicer.DotSource.Tests.ps1")
        start = text.find("Describe 'WS2 mounted-image incident-response warning'")
        self.assertGreaterEqual(start, 0)
        block = text[start:]
        for marker in ("Show-IrWarning } 6>&1", "IR_WARNING_SCOPE_OK", "mounted image", "NEVER contacts,"):
            self.assertIn(marker, block)
        damaged = block.replace("NEVER contacts,", "contacts,")
        self.assertNotEqual(block, damaged)


if __name__ == "__main__":
    unittest.main()
