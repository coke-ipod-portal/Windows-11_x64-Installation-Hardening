"""Spec section 12 specialize RunSynchronous staging contract (create-or-merge).

The helper must (a) follow the Microsoft Learn ADK unattend schema for the
specialize pass, (b) refuse every unsafe merge with DeferredBlocked BEFORE any
write, (c) back up and hash-verify what it does write, and (d) stay wired into
the emission so config and manifest record the real outcome.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / 'WIM-Servicer-0.2.0.ps1'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def fn_body(src, name):
    start = src.find('function %s {' % name)
    if start < 0:
        return None
    nxt = src.find('\nfunction ', start + 1)
    return src[start:nxt] if nxt > start else src[start:]


class TestSpecializeRunSynchronous(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = read(PRODUCT)
        cls.helper = fn_body(cls.src, 'New-SpecializeRunSynchronousEntry')
        fs = cls.src.find('function New-WimServicerFirstBootPayload {')
        fe = cls.src.find('\n# Main\n', fs)
        cls.emission = cls.src[fs:fe] if fe > fs else cls.src[fs:]

    def test_helper_exists_and_is_wired(self):
        self.assertIsNotNone(self.helper, 'New-SpecializeRunSynchronousEntry missing')
        self.assertIn(
            'New-SpecializeRunSynchronousEntry -WindowsDir $windowsDir -Command $specializeCommand',
            self.emission,
        )
        # Config and emission manifest carry the real staging outcome.
        self.assertIn(
            "$configObject['windows']['specialize_run_synchronous'] = $specializeConfigStatus",
            self.emission,
        )
        self.assertIn('specialize_run_synchronous = $preOobeResult', self.emission)
        self.assertIn("$actions += 'staged-specialize-entry'", self.emission)
        self.assertIn("$actions += 'specialize-deferred'", self.emission)

    def test_refusals_precede_every_write(self):
        # Every pre-write refusal branch must be reachable before the first write
        # invocation so a failed validation can never leave a partial merge on
        # disk. The $writeVerified scriptblock DEFINITION contains a WriteAllBytes
        # token; exclude that region and treat only call sites as writes.
        sb_start = self.helper.find('$writeVerified = {')
        self.assertGreater(sb_start, 0)
        sb_end = self.helper.find('return ($expected -eq $actual)', sb_start)
        self.assertGreater(sb_end, sb_start)
        write_tokens = (
            '[System.IO.File]::WriteAllBytes',
            'Copy-Item -LiteralPath',
            'New-Item -ItemType Directory',
            'Remove-Item -LiteralPath',
            '& $writeVerified',
        )
        positions = []
        for tok in write_tokens:
            idx = 0
            found = False
            while True:
                at = self.helper.find(tok, idx)
                if at < 0:
                    break
                found = True
                if not (sb_start <= at <= sb_end):
                    positions.append(at)
                idx = at + 1
            self.assertTrue(found, 'missing write token: %s' % tok)
        first_write = min(positions)
        self.assertGreater(first_write, sb_end)
        for marker in (
            'merge refused',
            'nothing written',
            'element-count invariant failed',
            'Path limit; entry not staged',
            'range is exhausted; merge refused',
            'count changed unexpectedly during merge; nothing written',
            'Path was lost during merge; nothing written',
            'staged-entry invariant failed after merge',
        ):
            with self.subTest(marker=marker):
                self.assertLess(self.helper.find(marker), first_write)
        # Readback verification necessarily runs after the write attempt and
        # restores the original bytes when the hash disagrees.
        readback = self.helper.find('post-write readback hash mismatch')
        self.assertGreater(readback, first_write)
        self.assertIn('original answer file restored', self.helper)

    def test_created_file_schema_matches_adk_specialize(self):
        # Microsoft Learn ADK unattend schema tokens for the specialize window.
        for tok in (
            'pass="specialize"',
            'name="Microsoft-Windows-Deployment"',
            'processorArchitecture="amd64"',
            'publicKeyToken="31bf3856ad364e35"',
            'language="neutral"',
            'versionScope="nonSxS"',
            'xmlns:wcm="',
            '$nsWcm = \'http://schemas.microsoft.com/WMIConfig/2002/State\'',
            'xmlns:xsi="',
            '$nsXsi = \'http://www.w3.org/2001/XMLSchema-instance\'',
            '<RunSynchronousCommand wcm:action="add">',
            '<Description>',
            '<Order>',
            '<Path>',
        ):
            with self.subTest(tok=tok):
                self.assertIn(tok, self.helper)

    def test_guards_backup_and_readback(self):
        # Path length guard: Learn documents the Path string type as max 259.
        self.assertIn('$Command.Length -gt 259', self.helper)
        self.assertIn('259-character RunSynchronousCommand Path limit', self.helper)
        # Order range guard: Learn documents Order as an integer 1..500.
        self.assertIn('$nextOrder -gt 500', self.helper)
        # Invocation uses %SystemRoot% (Microsoft's own Path samples use
        # environment references) rather than a hardcoded drive letter.
        self.assertIn(
            'specializeCommand = \'powershell.exe -NonInteractive -ExecutionPolicy Bypass -File "%SystemRoot%\\Setup\\Scripts\\WimServicer\\WimServicer-FirstBoot.ps1"',
            self.emission,
        )
        self.assertNotIn('C:\\Windows\\Setup\\Scripts', self.emission)
        # Backup convention matches the payload/config backups; written bytes
        # are hash-verified on readback.
        self.assertIn(".bak.' + $oldSha.Substring(0, 12)", self.helper)
        self.assertIn('post-write readback hash mismatch', self.helper)
        self.assertIn('Get-Sha256FileHex', self.helper)

    def test_refusal_contracts_are_specific(self):
        for tok in (
            'could not be parsed as XML; merge refused',
            'root is not {urn:schemas-microsoft-com:unattend}unattend; merge refused',
            'beyond RunSynchronous; merge refused',
            'count changed unexpectedly during merge; nothing written',
            'pre-existing RunSynchronousCommand Path was lost during merge; nothing written',
            'staged-entry invariant failed after merge',
        ):
            with self.subTest(tok=tok):
                self.assertIn(tok, self.helper)

    def test_emission_body_never_embeds_answer_file_path(self):
        # The emission function delegates entirely to the helper.
        self.assertNotIn('unattend.xml', self.emission)
        self.assertNotIn('merge validation is not implemented', self.emission)

    def test_planonly_runs_validations_before_any_write(self):
        """PlanOnly exists, is wired into the WhatIf plan, and its early
        returns precede every write token in the helper (plan truthfulness:
        a predicted outcome must be reached before any byte could move)."""
        helper = self.helper
        self.assertIn('[switch] $PlanOnly', helper)
        plan_positions = []
        idx = helper.find('if ($PlanOnly)')
        while idx >= 0:
            plan_positions.append(idx)
            idx = helper.find('if ($PlanOnly)', idx + 1)
        self.assertGreaterEqual(
            len(plan_positions), 2,
            "both the existing-file and created-file branches need a plan-only return")
        write_tokens = ('& $writeVerified', 'Copy-Item -LiteralPath $unattendPath',
                        'New-Item -ItemType Directory -Path $pantherDir',
                        'Remove-Item -LiteralPath $unattendPath')
        found = [helper.find(tok) for tok in write_tokens]
        found = [pos for pos in found if pos >= 0]
        self.assertTrue(found, "helper must still contain its write tokens")
        self.assertLess(
            min(plan_positions), min(found),
            "PlanOnly must return before the first write token")
        emission = self.emission
        self.assertIn(
            "New-SpecializeRunSynchronousEntry -WindowsDir $windowsDir -Command $specializeCommand -PlanOnly",
            emission)
        plan_pos = emission.find("First-boot payload emission plan")
        self.assertGreater(plan_pos, -1, "WhatIf plan header must exist")
        self.assertIn("Specialize RunSynchronous: $preOobeResult - $preOobeReason",
                      emission[plan_pos:])
        self.assertIn("PreOobeResult              = $preOobeResult", emission[plan_pos:])

    def test_limitreached_rows_are_deduplicated(self):
        """Every inventory that can hit a bound from two loop levels guards
        its LimitReached emission with -not $limitReached, so a nested break
        can never produce a duplicate row."""
        src = self.src
        self.assertGreaterEqual(
            src.count('if (-not $limitReached)'), 4,
            "ProgramData outer/grandchild + TokenBroker profile/tbres guards")
        for fn in ("Get-OfflineProgramDataProvisioningInventory",
                   "Get-OfflineTokenBrokerInventory"):
            body = fn_body(self.src, fn)
            self.assertIsNotNone(body, fn)
            self.assertGreaterEqual(body.count('if (-not $limitReached)'), 1, fn)
            idx = body.find('$limitReached = $true')
            while idx >= 0:
                guard = body.rfind('if (-not $limitReached)', 0, idx)
                self.assertGreater(guard, -1, "%s: unguarded limitReached set" % fn)
                idx = body.find('$limitReached = $true', idx + 1)

    def test_idempotent_refresh_contract(self):
        # Re-running the same RunId is a no-op; a changed RunId refreshes the
        # single WimServicer entry instead of accumulating duplicates.
        self.assertIn("Result = 'AlreadyStaged'", self.helper)
        self.assertIn('refreshed in place', self.helper)
        self.assertIn('$baselineOurs.Count -gt 0', self.helper)
        # The emission config must stay byte-stable across re-emissions: it records
        # a normalized window state, while the exact per-run outcome lives only in
        # the always-rewritten manifest. No-op/refusal actions are not material.
        self.assertIn("$specializeConfigStatus = if ($preOobeResult -eq 'StagedSpecialize' -or $preOobeResult -eq 'AlreadyStaged') { 'Staged' } else { $preOobeResult }", self.emission)
        self.assertIn("$configObject['windows']['specialize_run_synchronous'] = $specializeConfigStatus", self.emission)
        self.assertIn("'specialize-already-staged', 'specialize-deferred'", self.emission)
        self.assertNotIn("$configObject['windows']['specialize_run_synchronous'] = $preOobeResult", self.emission)


if __name__ == '__main__':
    unittest.main(verbosity=2)
