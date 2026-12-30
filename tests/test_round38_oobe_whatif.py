"""Round 38: Add-OfflineOobeUnattendAnswers reports a WhatIf preview as Planned.

Under -WhatIf, ShouldProcess returns false. Without an explicit WhatIf branch the
existing-file path reported 'Backup declined'. The backup chain must test
$WhatIfPreference before ShouldProcess. Negative control: the pre-fix chain is detected.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'WIM-Servicer-2.0.0.ps1'


def _backup_chain(text):
    start = text.index('function Add-OfflineOobeUnattendAnswers')
    body = text[start:text.index('# EnterpriseMgmt enrollment-task disable', start)]
    chain_start = body.index("$backupPath = Join-Path $EvidenceDirectory $backupName")
    # End at the post-chain WhatIf return, not at the first backup_path assignment (that one sits
    # inside the new WhatIf branch).
    return body[chain_start:body.index("WhatIf preview; merged answers computed but not written", chain_start)]


def _whatif_before_should_process(chain):
    return chain.find('elseif ($WhatIfPreference)') != -1 and \
        chain.find('elseif ($WhatIfPreference)') < chain.find('ShouldProcess')


class OobeWhatIfContract(unittest.TestCase):
    def test_whatif_branch_precedes_should_process_and_reports_planned(self):
        chain = _backup_chain(SCRIPT.read_text(encoding='utf-8-sig'))
        self.assertTrue(_whatif_before_should_process(chain))
        whatif = chain[chain.index('elseif ($WhatIfPreference)'):chain.index('elseif ($PSCmdlet.ShouldProcess')]
        self.assertIn("$result['result'] = 'Planned'", whatif)
        self.assertNotIn('WriteAllBytes', whatif)

    def test_negative_control_pre_fix_chain_is_detected(self):
        pre_fix = ("if (Test-Path -LiteralPath $backupPath -PathType Leaf) { }\n"
                   "elseif ($PSCmdlet.ShouldProcess($unattendPath, 'Back up')) { }\n"
                   "else { $result['result'] = 'NotApplicable' }\n")
        self.assertFalse(_whatif_before_should_process(pre_fix))


if __name__ == '__main__':
    unittest.main()
