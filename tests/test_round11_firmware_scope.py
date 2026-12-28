"""Round 11 regression: firmware helpers used by product code must be defined in product scope.

The first-boot payload is a here-string (`$payloadTemplate = @'` ... `'@`). Functions that exist
only inside it are not visible to the product script. Before this fix, Initialize-NvramApi,
Enable-NvramPrivilege and Disable-NvramPrivilege were defined only inside the payload, so the
firmware delete path called undefined commands. Text-search tests passed because they matched
the payload copy. These tests check definitions OUTSIDE the template range.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"


def _product_lines():
    lines = SCRIPT.read_text(encoding="utf-8-sig").splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "$payloadTemplate = @'")
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "'@")
    outside = lines[:start] + lines[end + 1:]
    return lines, outside


class ProductScopeFirmwareHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines, cls.outside = _product_lines()
        cls.text_outside = "\n".join(cls.outside)

    def test_helpers_defined_outside_payload_template(self):
        for name in ("Initialize-NvramApi", "Enable-NvramPrivilege", "Disable-NvramPrivilege"):
            with self.subTest(name=name):
                self.assertRegex(self.text_outside, r"(?m)^function " + re.escape(name) + r" \{")

    def test_firmware_type_defined_outside_payload_template(self):
        self.assertIn("public static class WimServicerFirmware {", self.text_outside)

    def test_script_state_initialised_outside_payload_template(self):
        for var in ("NvramApiLoaded", "PrivilegeEnabled", "PrivTokenHandle", "FirmwareDeleteApiLoaded"):
            with self.subTest(var=var):
                self.assertRegex(self.text_outside, r"(?m)^\$script:" + var + r" = ")

    def test_state_initialised_before_first_read(self):
        # Reads of $script:FirmwareDeleteApiLoaded happen in Initialize-FirmwareDeleteApi; the
        # initialiser must come earlier in the file, or Set-StrictMode Latest throws.
        init = next(i for i, l in enumerate(self.outside) if l.startswith("$script:FirmwareDeleteApiLoaded = "))
        use = next(i for i, l in enumerate(self.outside) if l.startswith("function Initialize-FirmwareDeleteApi"))
        self.assertLess(init, use)

    def test_payload_template_text_unchanged_from_head(self):
        # Name kept for history. The baseline is pinned by hash, not by git history, so the test
        # also works on a shallow CI checkout. Round 13 (G-FNF-1, docs/spec-amendment-002.md,
        # operator-approved) permits exactly two edits to the template: the EFI-global
        # FORCED_NETWORK_FLAG classifier condition and one presence-only candidate. Reverting
        # those two edits (and spec amendment 003, bcdedit bounded wait) must reproduce the pre-change template (sha256 pinned below).
        import hashlib
        PRE_G_FNF1_TEMPLATE_SHA256 = "6501043327a6c508f7f78225a266238a4fb44436b6af6f0de3c741a47215269a"
        def template(text):
            ls = text.replace("\r\n", "\n").split("\n")
            s = next(i for i, l in enumerate(ls) if l.strip() == "$payloadTemplate = @'")
            e = next(i for i in range(s + 1, len(ls)) if ls[i] == "'@")
            return "\n".join(ls[s:e + 1])
        cur = template("\n".join(self.lines))
        cand = "            @{ Guid = '{8be4df61-93ca-11d2-aa0d-00e098032b8c}'; Name = 'FORCED_NETWORK_FLAG' },\n"
        new_cls = "    if ((@('{616e2ea6-af89-7eb3-f2ef-4e47368a657b}', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}') -contains $g) -and"
        old_cls = "    if (($g -eq '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}') -and"
        reverted = cur.replace(cand, "", 1).replace(new_cls, old_cls, 1)
        # Spec amendment 003 (F-R2-06, operator-approved): the bounded bcdedit wait is also reverted.
        bcd_new = ("            # Bounded wait (spec amendment 003, F-R2-06): -Wait has no timeout and would block first boot.\n"
                   "            $proc = Start-Process -FilePath $exe -ArgumentList $argList -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
                   "            if ($proc.WaitForExit(60000)) { $exitCode = $proc.ExitCode }\n"
                   "            else {\n"
                   "                try { $proc.Kill() } catch { }\n"
                   "                $exitCode = 'timeout'\n"
                   "            }\n")
        bcd_old = ("            $proc = Start-Process -FilePath $exe -ArgumentList $argList -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -WindowStyle Hidden -Wait -ErrorAction Stop\n"
                   "            $exitCode = $proc.ExitCode\n")
        self.assertEqual(reverted.count(bcd_new), 1)
        reverted = reverted.replace(bcd_new, bcd_old, 1)
        # F-R2-15 (operator decision: network-verify removed) is a third approved template change, so the
        # pre-G-FNF-1 hash above is no longer reproduced. This baseline is the reverted G-FNF-1/003 template
        # after F-R2-15. Historical equivalence to PRE_G_FNF1_TEMPLATE_SHA256 is not re-proven here (UNEXECUTED gap).
        POST_F_R2_15_REVERTED_SHA256 = "43d8fc1bdcc0d38fd6acfd2ed649742a8d9211b66211a2114ff3892760d1a425"  # re-baselined for amendment 005 (probe namespace, AUTOPILOT_MARKER) and 006 (ntdll naming comment)  # re-baselined for amendment 004 (on-target executor) and its A-001 reconciliation (fixes 3A); UNEXECUTED
        self.assertEqual(hashlib.sha256(reverted.encode("utf-8")).hexdigest(), POST_F_R2_15_REVERTED_SHA256)


class BackupTargetConsistency(unittest.TestCase):
    """B-1 (round 11 review): the .bak pre-check, plan message and backup write must name the same file.

    Static review first flagged a mismatch. Re-reading showed $ImageFile is reassigned to the
    working-copy path before the backup write, so all three target '<working copy>.bak'. These tests
    pin that ordering so a future edit cannot split them.
    """
    @classmethod
    def setUpClass(cls):
        cls.lines = SCRIPT.read_text(encoding="utf-8-sig").splitlines()

    def _line(self, needle, start=0):
        return next(i for i in range(start, len(self.lines)) if needle in self.lines[i])

    def test_plan_uses_working_copy_when_set(self):
        i = self._line("$plannedImage = $ImageFile")
        self.assertIn("$plannedImage = $script:WorkingCopyPathResolved", self.lines[i + 1])

    def test_precheck_and_backup_write_share_one_target(self):
        pre = self._line('Test-Path -LiteralPath "$plannedImage.bak"')
        reassign = self._line("$ImageFile = $script:WorkingCopyPathResolved", pre)
        backup = self._line('$backupPath = "$ImageFile.bak"', reassign)
        self.assertLess(pre, reassign)
        self.assertLess(reassign, backup)

    def test_working_copy_copied_before_backup_and_source_not_written(self):
        copy = self._line("[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)")
        backup = self._line('$backupPath = "$ImageFile.bak"')
        self.assertLess(copy, backup)

class RefusalBeforeOutputs(unittest.TestCase):
    """README step 3: an existing <working copy>.bak refuses before the working copy, log or journal exists."""
    @classmethod
    def setUpClass(cls):
        cls.lines = SCRIPT.read_text(encoding="utf-8-sig").splitlines()

    def _line(self, needle, start=0):
        return next(i for i in range(start, len(self.lines)) if needle in self.lines[i])

    def test_precheck_before_log_open_before_working_copy(self):
        pre = self._line('Test-Path -LiteralPath "$plannedImage.bak"')
        log = self._line("[System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew", pre)
        copy = self._line("[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)", log)
        self.assertLess(pre, log)
        self.assertLess(log, copy)

if __name__ == "__main__":
    unittest.main()
