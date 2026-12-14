"""Portable, exact wording guards for the operator-specified WS2 IR warning.

These checks compare the canonical console and README with SPEC_WS2; they do not
execute PowerShell or assert Windows runtime behavior.
"""
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / 'SPEC_WS2.md'
README = ROOT / 'README.md'
PRODUCT = ROOT / 'WIM-Servicer-0.1.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def normalized(text):
    return ' '.join(text.split())


def required_warning(spec):
    match = re.search(r'## Warning \(README \+ console banner, verbatim\)\s*\n\s*(.*?)\n\s*\n## Principles', spec, re.S)
    return normalized(match.group(1)) if match else ''


def readme_warning(text):
    prefix = '> **IR WARNING (WS2):**'
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.startswith(prefix):
            pieces = [line[len(prefix):].strip()]
            for continuation in lines[index + 1:]:
                if not continuation.startswith('> '):
                    break
                pieces.append(continuation[2:].strip())
            return normalized(' '.join(pieces))
    return ''


def console_warning(text):
    start = text.find('function Show-IrWarning {')
    end = text.find('\nfunction ', start + 1)
    if start < 0 or end < 0:
        return ''
    pieces = []
    collecting = False
    for line in text[start:end].splitlines():
        match = re.match(r"^\s*' (.+)'$", line)
        if not match:
            continue
        value = match.group(1)
        if value.startswith('This is '):
            collecting = True
        if value.startswith('This tool '):
            break
        if collecting:
            pieces.append(value)
    return normalized(' '.join(pieces))


class IrWarningExactContract(unittest.TestCase):
    def test_spec_warning_is_the_exact_requirement(self):
        self.assertEqual(required_warning(read(SPEC)),
                         'This is not a complete APT response. Use an authorized incident-response plan, '
                         'qualified forensic preservation before cleanup, out-of-band communications, and '
                         'credential/secret rotation. Local inventory may be incomplete or deceived because '
                         'the endpoint OS may be untrustworthy. For suspected nation-state compromise, '
                         'professional IR escalation and reimaging from trusted media are the default '
                         'recommendation. In-place remediation is a containment stopgap.')

    def test_readme_reproduces_exact_operator_warning(self):
        self.assertEqual(readme_warning(read(README)), required_warning(read(SPEC)))

    def test_console_reproduces_exact_operator_warning(self):
        self.assertEqual(console_warning(read(PRODUCT)), required_warning(read(SPEC)))

    def test_readme_case_or_paraphrase_mutation_is_rejected(self):
        expected = required_warning(read(SPEC))
        original = read(README)
        mutated = original.replace('This is not a complete APT response.', 'This is NOT a complete APT response.', 1)
        self.assertTrue(mutated != original, 'negative control must change warning case')
        self.assertNotEqual(readme_warning(mutated), expected)
        mutated = original.replace('In-place remediation is a containment stopgap.', 'In-place remediation is an optional fallback.', 1)
        self.assertTrue(mutated != original, 'negative control must change the final sentence')
        self.assertNotEqual(readme_warning(mutated), expected)

    def test_console_final_sentence_removal_is_rejected(self):
        expected = required_warning(read(SPEC))
        mutated = read(PRODUCT).replace('In-place remediation is a containment stopgap.', '', 1)
        self.assertTrue(mutated != read(PRODUCT), 'negative control must actually remove the final sentence')
        self.assertNotEqual(console_warning(mutated), expected)

    def test_separate_tenant_boundary_and_live_wiring_remain(self):
        readme = read(README)
        product = read(PRODUCT)
        self.assertIn('WS2 **never** contacts, authenticates to, probes, or modifies tenant / attacker infrastructure.', normalized(readme))
        boundary = 'NEVER contacts, authenticates to, probes, or modifies tenant/attacker'
        self.assertIn(boundary, product)
        self.assertIn('infrastructure. No counter-actions. No collection beyond local defense needs.', product)
        self.assertIn('\nShow-IrWarning\n', product)

    def test_authored_windows_console_capture_and_negative_control_are_present(self):
        text = read(ROOT / 'tests' / 'WIM-Servicer.DotSource.Tests.ps1')
        start = text.find("Describe 'WS2 exact IR console warning'")
        self.assertGreaterEqual(start, 0)
        block = text[start:]
        for marker in ('Show-IrWarning } 6>&1', '[System.StringComparison]::Ordinal',
                       'IR_WARNING_EXACT_OK', "'containment stopgap', 'optional fallback'",
                       'NEVER contacts, authenticates to, probes, or modifies tenant/attacker'):
            self.assertIn(marker, block)
        self.assertNotIn('Invoke-WS2LiveRemediation', block)
        damaged = block.replace('Show-IrWarning } 6>&1', 'Show-IrWarning }', 1)
        self.assertNotIn('Show-IrWarning } 6>&1', damaged)


if __name__ == '__main__':
    unittest.main()
