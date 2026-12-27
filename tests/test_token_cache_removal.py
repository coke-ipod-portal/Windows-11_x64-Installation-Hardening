#!/usr/bin/env python3
"""28th increment: WAM/token-broker cache removal opt-in (2026-12-18).

Research for the standing spec section 10 end-state ("no tenant token cache
that survives the run") closed the per-user token-cache class that the 27th
increment deferred as credential-adjacent. This module pins the 28th-
increment contracts:

* -RemoveTokenCache (new default-off opt-in): target-guarded deletion of the
  four inventoried per-user surfaces - TokenBroker\\Cache *.tbres files
  (C-0068 SOURCED-THIRD-PARTY Microsoft staff Q&A), the OneAuth and
  IdentityCache folders (C-0069 SOURCED-THIRD-PARTY) and the bounded
  Microsoft.AAD.BrokerPlugin_*\\AC\\TokenBroker subtrees (C-0070
  SOURCED-THIRD-PARTY) - with the broker-directory paths documented by
  Microsoft FSLogix (C-0067 SOURCED). Token file contents are never opened,
  read, hashed or copied; the machine CloudAPCache stays inventory-only (no
  sourced safe-removal procedure), the BrokerPlugin package root,
  CloudExperienceHost and Credential Manager are never targets.
* Bounded redacted prestate snapshot (token-cache-prestate-<runid>.json:
  profile/surface/kind/length/last-write only - no content hashes) before any
  write, Remove-Item per target, readback refusing survivors, NotApplicable
  on a clean image, skipped line on a default run.
* KitchenSink/WhatIf/WS2-refusal/manifest/ws1Keys wiring and README/dossier
  documentation.

Negative controls: a detector scans the apply block for CloudAPCache,
package-root, hashing, dsregcmd, live-HKLM and network violations, and each
rule must fire on a doctored copy while the real block stays clean.
"""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'WIM-Servicer-2.0.0.ps1').read_text(encoding='utf-8')
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'
README = ROOT / 'README.md'
DOSSIER_JSON = ROOT / 'docs' / 'antimdm-artifact-dossier.json'
DOSSIER_MD = ROOT / 'docs' / 'antimdm-artifact-dossier.md'
DOSSIER_CSV = ROOT / 'docs' / 'antimdm-artifact-dossier.csv'
B1 = chr(92)            # one backslash
B2 = chr(92) * 2        # two backslashes (script literal convention)

TK_START = "# --- Opt-in WAM/token-broker cache removal"
WS1_STREAM = "# WS1 is the outer stream"
PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."

SWITCH = 'RemoveTokenCache'

EXPECTED_CLAIMS = {
    'C-0067': ('SOURCED', '2027-03-18'),
    'C-0068': ('SOURCED-THIRD-PARTY', '2027-03-18'),
    'C-0069': ('SOURCED-THIRD-PARTY', '2027-03-18'),
    'C-0070': ('SOURCED-THIRD-PARTY', '2027-03-18'),
}

SURFACES = (
    'AppData' + B1 + 'Local' + B1 + 'Microsoft' + B1 + 'TokenBroker' + B1 + 'Cache',
    'AppData' + B1 + 'Local' + B1 + 'Microsoft' + B1 + 'OneAuth',
    'AppData' + B1 + 'Local' + B1 + 'Microsoft' + B1 + 'IdentityCache',
)


def _slice(start, end):
    i = SRC.find(start)
    assert i != -1, "missing slice start: %s" % start
    j = SRC.find(end, i + len(start))
    assert j != -1, "missing slice end after %s" % end
    return SRC[i:j]


def _tk_block():
    return _slice(TK_START, WS1_STREAM)


_TARGET_TOKENS = ('Remove-Item', 'Targets.Add', 'Enqueue(', 'Join-Path',
                  'Get-ChildItem -LiteralPath')


def _violations(block):
    """Return every target-context safety violation in an apply block."""
    found = []
    for line in block.split('\n'):
        lowered = line.lower()
        is_target = any(tok in line for tok in _TARGET_TOKENS)
        if 'CloudAPCache' in line and is_target:
            found.append('CloudAPCache in target context: ' + line.strip()[:120])
        if ('Remove-Item' in line or 'Targets.Add' in line) and (
                'tkPkgDir' in line or 'tkPkgRoot' in line):
            found.append('BrokerPlugin package root/dir as delete target: ' + line.strip()[:120])
        if ('Remove-Item' in line or 'Targets.Add' in line) and 'BrokerPlugin' in line:
            if ('AC' + B1 + 'TokenBroker') not in line:
                found.append('BrokerPlugin target without AC\\TokenBroker scope: ' + line.strip()[:120])
        if 'Get-FileHash' in line or 'Get-FileHashSha256Hex' in line:
            found.append('content hashing of token files: ' + line.strip()[:120])
        if 'sha256' in lowered:
            found.append('sha256 reference in token-cache block: ' + line.strip()[:120])
        if 'dsregcmd' in line:
            found.append('dsregcmd in token-cache block: ' + line.strip()[:120])
        if 'HKLM' in line:
            found.append('live HKLM reference in token-cache block: ' + line.strip()[:120])
        if any(tok in line for tok in ('Invoke-WebRequest', 'Invoke-RestMethod',
                                       'Get-WmiObject', 'netsh')):
            found.append('network/live-query call in token-cache block: ' + line.strip()[:120])
        if 'Credential Manager' in line and is_target:
            found.append('Credential Manager in target context: ' + line.strip()[:120])
        if 'CloudExperienceHost' in line and is_target:
            found.append('CloudExperienceHost in target context: ' + line.strip()[:120])
    return found


class ClaimsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with CLAIMS.open(newline='', encoding='utf-8') as fh:
            cls.rows = list(csv.reader(fh))
        cls.by_id = {r[0]: r for r in cls.rows[1:]}

    def test_claims_present_with_labels_and_recheck(self):
        for cid, (label, recheck) in EXPECTED_CLAIMS.items():
            self.assertIn(cid, self.by_id, cid)
            row = self.by_id[cid]
            self.assertEqual(len(row), 11, cid)
            self.assertEqual(row[2], label, cid)
            self.assertEqual(row[10], recheck, cid)
            self.assertTrue(row[4].startswith('https://'), cid)
            self.assertEqual(row[7], '2026-12-18', cid)

    def test_claims_carry_key_supporting_excerpts(self):
        self.assertIn('Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy',
                      self.by_id['C-0067'][8])
        self.assertIn('TokenBroker', self.by_id['C-0067'][8])
        self.assertIn('TokenBroker' + B1 + 'Cache', self.by_id['C-0068'][8])
        self.assertIn('TBRES', self.by_id['C-0068'][8])
        self.assertIn('IdentityCache', self.by_id['C-0069'][8])
        self.assertIn('recreate clean versions', self.by_id['C-0069'][8])
        self.assertIn('AC' + B1 + 'TokenBroker' + B1 + 'Accounts',
                      self.by_id['C-0070'][8])

    def test_servicer_references_every_new_claim(self):
        for cid in EXPECTED_CLAIMS:
            self.assertIn(cid, SRC, cid)

    def test_manifest_claims_array_carries_all_four(self):
        self.assertIn("claims      = @('C-0067', 'C-0068', 'C-0069', 'C-0070', 'TOKENBROKER-PATH-001')",
                      SRC)


class ParamDeclarationContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        self.assertEqual(SRC.count('[switch] $%s,' % SWITCH), 1)
        assignments = [m.start() for m in re.finditer(
            r'\$%s = \$true' % SWITCH, SRC)]
        self.assertEqual(len(assignments), 1,
                         'only the KitchenSink expansion may assign the switch')
        kitchen = SRC.find('if ($KitchenSink) {')
        self.assertGreater(assignments[0], kitchen)
        pos = SRC.find('[switch] $%s,' % SWITCH)
        header = SRC[max(0, pos - 3200):pos]
        self.assertIn("ParameterSetName = 'OfflineImage'", header)

    def test_help_cites_claims_guards_and_opt_out(self):
        pos = SRC.find('[switch] $%s,' % SWITCH)
        header = SRC[max(0, pos - 3200):pos]
        for token in (
            'claims C-0067 SOURCED',
            'C-0068 SOURCED-THIRD-PARTY',
            'C-0069 SOURCED-THIRD-PARTY',
            'C-0070 SOURCED-THIRD-PARTY',
            'never opened, read, hashed or copied',
            'CloudAPCache (no sourced safe-removal procedure - inventory only)',
            'token-cache-prestate-<runid>.json',
            '-RemoveTokenCache:$false alongside -KitchenSink opts that one out',
            'Component reparse-point guards',
        ):
            self.assertIn(token, header, token)

    def test_comment_help_list_includes_the_switch(self):
        self.assertIn('-RemoveEnrollmentTaskCache,\n    -RemoveTokenCache,\n    -ExportCompressedCopy)',
                      SRC)


class KitchenWiringContract(unittest.TestCase):
    def test_kitchen_expansion_presence_guarded(self):
        needle = "if (-not $PSBoundParameters.ContainsKey('%s')) { $%s = $true }" % (
            SWITCH, SWITCH)
        self.assertIn(needle, SRC)

    def test_ws1_only_param_list(self):
        self.assertIn("'RemoveEnrollmentTaskCache', '%s', 'WorkingCopyPath'" % SWITCH,
                      SRC)

    def test_kitchen_status_log_list(self):
        self.assertIn('RemoveEnrollmentTaskCache, RemoveTokenCache, ExportCompressedCopy',
                      SRC)

    def test_ws2_refusal_prose_and_param_rejection(self):
        self.assertIn('and -RemoveTokenCache (28th increment, WAM/token-broker cache target-guarded)',
                      SRC)
        start = SRC.find('function Assert-NotWs1Parameters')
        self.assertGreater(start, 0)
        seg = SRC[start:start + 3000]
        self.assertIn("'%s'" % SWITCH, seg)


class WhatIfContract(unittest.TestCase):
    def test_disclosure_before_preview_terminal_and_oobe_write(self):
        token = 'Would remove WAM/token-broker cache residue'
        preview = SRC.find(PREVIEW_TERMINAL)
        self.assertGreater(preview, 0)
        pos = SRC.find(token)
        self.assertGreater(pos, 0, token)
        self.assertLess(pos, preview, token)
        kitchen = SRC.find('if ($KitchenSink) {')
        self.assertGreater(pos, kitchen, 'disclosure must be preview-reachable')
        oobe_write = SRC.find('SetOobeUnattendAnswers', preview)
        self.assertGreater(oobe_write, preview)
        self.assertLess(pos, oobe_write, token)
        self.assertIn(token, SRC[kitchen:preview],
                      'token missing from the preview-reachable slice')


class ApplyBlockContract(unittest.TestCase):
    def test_block_scoped_between_markers(self):
        self.assertLess(SRC.find(TK_START), SRC.find(WS1_STREAM))
        block = _tk_block()
        self.assertIn('if ($RemoveTokenCache) {', block)
        self.assertIn('Token cache removal skipped: opt-in switch not selected', block)

    def test_four_surfaces_exactly(self):
        block = _tk_block()
        for surface in SURFACES:
            self.assertIn(surface, block, surface)
        self.assertIn("-Filter '*.tbres'", block)
        self.assertIn("'AC'", block)
        self.assertIn("'TokenBroker'", block)
        self.assertIn('Microsoft.AAD.BrokerPlugin_*', block)

    def test_profile_redaction_and_redacted_readback(self):
        block = _tk_block()
        self.assertIn('Get-RedactedIdentifierValue', block)
        self.assertIn("-Value $tkProfile.Name -Kind 'Id'", block)
        self.assertIn("[string]$tkTarget.Profile + '\\'", block)
        # raw profile names never reach survivor/readback notes
        self.assertNotIn('$tkProfile.Name +', block)

    def test_reparse_component_and_subtree_guards(self):
        block = _tk_block()
        self.assertIn('path component is a reparse point; refusing to delete through a link',
                      block)
        # Directory targets pass the shared whole-tree link check first.
        for target in ('$tkAbs', '$tkAcToken'):
            self.assertIn('Get-ImageTreeDeleteBlocker -Path ' + target, block)
        self.assertIn('is a link; nothing is deleted through a link', SRC)
        self.assertIn('Users : path component is a reparse point', block)

    def test_bounded_caps(self):
        block = _tk_block()
        self.assertIn('more than 64 profile directories; completeness unprovable', block)
        self.assertIn('file cap reached; completeness unprovable', block)
        self.assertIn('cannot prove it holds no link', SRC)
        self.assertIn('Select-Object -First 17', block)

    def test_evidence_dir_gate_before_any_write(self):
        block = _tk_block()
        gate = block.find('Token cache evidence directory does not exist')
        gate2 = block.find('no evidence directory exists')
        snap = block.find('WriteAllText($tkSnapshotPath')
        self.assertTrue(0 <= gate < snap, (gate, snap))
        self.assertGreater(gate2, 0)

    def test_snapshot_metadata_only_before_delete(self):
        block = _tk_block()
        snap = block.find('WriteAllText($tkSnapshotPath')
        dele = block.find('Remove-Item -LiteralPath')
        self.assertTrue(0 <= snap < dele, (snap, dele))
        self.assertIn('token-cache-prestate-', block)
        for field in ('profile =', 'surface =', 'kind =', 'length =',
                      'last_write_utc ='):
            self.assertIn(field, block, field)
        self.assertIn('token file contents were never opened, read, hashed or copied',
                      block)

    def test_results_readback_and_skip(self):
        block = _tk_block()
        self.assertGreaterEqual(block.count("result = 'Blocked'"), 3)
        self.assertIn("result = 'NotApplicable'", block)
        self.assertIn("result = 'AppliedOffline'", block)
        self.assertIn('survived delete', block)
        self.assertIn('refusing to commit', block)
        self.assertIn('refusing to delete what cannot be fully enumerated', block)
        self.assertIn('Token cache removal skipped: opt-in switch not selected', SRC)

    def test_manifest_record_and_evidence_init(self):
        self.assertIn("catalogue_id = 'TOKEN-CACHE-REMOVE'", SRC)
        self.assertIn("hive        = 'FILE'", _manifest_slice())
        self.assertIn('still_needs_runtime_validation = $true', _manifest_slice())
        self.assertIn("$script:TokenCacheEvidence = $null", SRC)
        init = SRC.find('$script:TokenCacheEvidence = $null')
        self.assertLess(init, SRC.find(TK_START))

    def test_block_precedes_ws1_stream_anchor(self):
        self.assertLess(SRC.find(TK_START), SRC.find(WS1_STREAM))

    def test_every_non_comment_line_has_balanced_quotes(self):
        """CI parse-job regression (2026-12-18): two `-join ') + ');` throws
        shipped with a dropped `' '` separator, leaving an odd quote count that
        cascaded into MissingEndParenthesis/MissingEndCurlyBrace across the
        file. The Python suite cannot parse PowerShell, so this structural
        guard catches the class locally: every non-comment line in the apply
        block must carry an even number of single quotes (after `''` escape
        collapsing); the block contains no multi-line strings by design.
        """
        block = _tk_block()
        offenders = []
        for lineno, line in enumerate(block.split('\n'), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            if line.replace("''", "").count("'") % 2 == 1:
                offenders.append((lineno, stripped[:110]))
        self.assertEqual(offenders, [], offenders)


def _manifest_slice():
    i = SRC.find("catalogue_id = 'TOKEN-CACHE-REMOVE'")
    assert i != -1
    start = SRC.rfind('if ($null -ne $script:TokenCacheEvidence)', 0, i)
    assert start != -1
    end = SRC.find('if ($null -ne $script:OobeAnswersResult)', i)
    assert end != -1
    return SRC[start:end]


class NegativeControls(unittest.TestCase):
    def test_real_block_has_no_violations(self):
        self.assertEqual(_violations(_tk_block()), [])

    def test_detector_flags_cloudapcache_target_injection(self):
        block = _tk_block() + (
            "\n $tkTargets.Add(@{ Path = 'X" + B1 + "CloudAPCache'; Profile = 'p';"
            " Surface = 's'; Kind = 'Directory' })")
        self.assertTrue(_violations(block))

    def test_detector_flags_package_root_delete_injection(self):
        block = _tk_block() + (
            "\n Remove-Item -LiteralPath $tkPkgDir.FullName -Recurse -Force")
        self.assertTrue(_violations(block))

    def test_detector_flags_hashing_injection(self):
        block = _tk_block() + (
            "\n $h = Get-FileHash -LiteralPath $x -Algorithm SHA256")
        self.assertTrue(_violations(block))

    def test_detector_flags_dsregcmd_and_live_hklm_injections(self):
        self.assertTrue(_violations(_tk_block() + "\n dsregcmd /status"))
        self.assertTrue(_violations(
            _tk_block() + "\n reg.exe QUERY \"HKLM" + B2 + "SOFTWARE\""))

    def test_detector_flags_network_injection(self):
        self.assertTrue(_violations(_tk_block() + "\n netsh winhttp show proxy"))

    def test_static_no_live_or_network_calls_in_block(self):
        block = _tk_block()
        for token in ('dsregcmd', 'HKLM', 'Invoke-WebRequest', 'Invoke-RestMethod',
                      'Get-WmiObject', 'netsh', 'Remove-ItemProperty',
                      'Get-FileHash', 'SHA256'):
            self.assertNotIn(token, block, token)


class InventorySurfaceConsistency(unittest.TestCase):
    def test_removal_surfaces_exist_in_the_readonly_inventory(self):
        inv_start = SRC.find('function Get-OfflineTokenBrokerInventory')
        self.assertGreater(inv_start, 0)
        inv_end = SRC.find('function Get-OfflineEventLogInventory', inv_start)
        self.assertGreater(inv_end, inv_start)
        inventory = SRC[inv_start:inv_end]
        for surface in SURFACES:
            self.assertIn(surface, inventory, surface)
        self.assertIn('Microsoft.AAD.BrokerPlugin', inventory)
        # the machine cache stays inventory-only: it is inventoried in both
        # places but only the inventory mentions it as a located surface
        self.assertIn('CloudAPCache', inventory)


class ReadmeAndDossierContract(unittest.TestCase):
    def test_readme_switch_row_and_never_targeted_list(self):
        readme = README.read_text(encoding='utf-8')
        self.assertIn('| `-RemoveTokenCache` | switch |', readme)
        self.assertIn('never opened, read, hashed or copied', readme)
        self.assertIn('not restorable', readme)
        self.assertIn('CloudAPCache` (no sourced safe-removal procedure - inventory only)',
                      readme)

    def test_readme_kitchen_sink_lists_updated(self):
        readme = README.read_text(encoding='utf-8')
        needle = '`, `-RemoveEnrollmentTaskCache`, `-RemoveTokenCache`, `-ExportCompressedCopy`)'
        self.assertGreaterEqual(readme.count(needle), 2, readme.count(needle))

    def test_readme_apply_bullet_references_record_am087(self):
        readme = README.read_text(encoding='utf-8')
        self.assertIn('opt-in 28th-increment writer — `-RemoveTokenCache`', readme)
        self.assertIn('record `AM-087`', readme)

    def test_dossier_json_md_csv_carry_am087(self):
        import json
        dossier = json.loads(DOSSIER_JSON.read_text(encoding='utf-8'))
        self.assertEqual(len(dossier['entries']), 87)
        self.assertEqual(dossier['dispositions']['REMOVE'], 12)
        ids = [e['id'] for e in dossier['entries']]
        self.assertEqual(ids.count('AM-087'), 1)
        entry = dossier['entries'][ids.index('AM-087')]
        self.assertEqual(entry['disposition'], 'REMOVE')
        self.assertIn('-RemoveTokenCache', entry['mechanism'])
        md = DOSSIER_MD.read_text(encoding='utf-8')
        self.assertIn('| AM-087 |', md)
        with DOSSIER_CSV.open(newline='', encoding='utf-8') as fh:
            rows = list(csv.reader(fh))
        self.assertEqual(rows[-1][0], 'AM-087')
        self.assertEqual(len(rows), 88)


if __name__ == '__main__':
    unittest.main()
