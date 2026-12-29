"""Round 34: Get-PolicyCatalog's default-off gates are explicitly boolean.

Each gate is a [switch]. The Where-Object predicate must emit a [bool], not a
SwitchParameter object, so the filter cannot depend on how the host coerces it.
Negative control: the pre-round-34 bare form is detected by the same check.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'WIM-Servicer-2.0.0.ps1'
GATES = [
    'EnableStoreAutoUpdateRestriction', 'EnableNetworkProtection', 'EnableBlockNtlm',
    'EnableCompatibilityPolicies', 'EnableBiometricPolicy', 'EnableNoAutoReboot',
    'EnableRemoteManagementWinRM', 'EnableUnsourcedCatalogueRows',
]


def _filter_block(text):
    start = text.index('# Honour catalogue defaults. Unsourced rows are opt-in')
    end = text.index('# Apply -Skip* filters', start)
    return text[start:end]


def _bare_gates(block):
    return [g for g in GATES if re.search(r'\{\s*\$' + g + r'\s*\}', block)]


class PolicyFilterBoolContract(unittest.TestCase):
    def test_every_default_off_gate_is_cast_to_bool(self):
        block = _filter_block(SCRIPT.read_text(encoding='utf-8-sig'))
        self.assertEqual(_bare_gates(block), [], 'bare [switch] output in the Where-Object predicate')
        for gate in GATES:
            self.assertRegex(block, r'\{\s*\[bool\]\$' + gate + r'\s*\}', gate)

    def test_negative_control_bare_form_is_detected(self):
        bare = "if ($_.CatalogueId -eq 'W1-0152') { $EnableStoreAutoUpdateRestriction }"
        self.assertEqual(_bare_gates(bare), ['EnableStoreAutoUpdateRestriction'])


if __name__ == '__main__':
    unittest.main()
