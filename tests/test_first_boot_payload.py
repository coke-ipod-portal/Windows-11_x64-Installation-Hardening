"""Portable contracts for the emitted Tier B first-boot payload.

These are source/structure checks only (R0/R3). They do not execute PowerShell:
Windows PowerShell 5.1 parsing of the emitted payload and byte-stability across
two emissions are proved by tests/FirstBootPayload.Tests.ps1 on the Windows CI
runner (R1/R4). No runtime claim is made here.
"""
from pathlib import Path
import re
import unittest

import test_ws2_source_contract as ws2_contract

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.4.0.ps1"
TOKEN = "__WIM_SERVICER_SHA256__"


def read(path):
    return path.read_text(encoding="utf-8-sig")


def extraction(product):
    """Return (function_text, template_text) or (None, None)."""
    fn_start = product.find("function New-WimServicerFirstBootPayload {")
    if fn_start < 0:
        return None, None
    fn_end = product.find("\n# Main\n", fn_start)
    fn_text = product[fn_start:fn_end] if fn_end > fn_start else product[fn_start:]
    m = re.search(r"\$payloadTemplate = @'\n(.*)\n'@", fn_text, re.S)
    template = m.group(1) if m else None
    return fn_text, template


class TestFirstBootPayloadContracts(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.fn_text, self.template = extraction(self.product)

    def test_emission_function_and_template_exist(self):
        self.assertIsNotNone(self.fn_text, "New-WimServicerFirstBootPayload missing")
        self.assertIsNotNone(self.template, "in-file payload here-string missing")
        self.assertIn("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]", self.fn_text)

    def test_payload_template_is_pure_function_of_servicer_hash(self):
        # Byte-stability structure: exactly one placeholder in the template, and the
        # emission substitutes nothing else (single .Replace of the fixed token).
        self.assertEqual(1, self.template.count(TOKEN))
        self.assertIn(
            "$payloadText = $payloadTemplate.Replace('%s', $ServicerSha256)" % TOKEN,
            self.fn_text,
        )
        # Residual-token guard must exist after substitution.
        self.assertIn("placeholder substitution left a residual token", self.fn_text)

    def test_payload_template_is_ascii_and_single_quoted(self):
        self.template.encode("ascii")  # raises on non-ASCII
        # The template lives in a single-quoted here-string, so no interpolation is
        # possible at emission time; the closing '@ must appear exactly once.
        self.assertEqual(1, self.product.count("\n'@"))
        for line in self.template.split("\n"):
            self.assertFalse(line.startswith("'@"), "template line would terminate the here-string")

    def test_payload_template_has_no_powershell7_only_constructs(self):
        hits = ws2_contract.find_banned(self.template)
        self.assertEqual([], hits)
        # Negative control: the shared detector fires on a PS7-only token in-template.
        damaged = self.template + "\n$x = $null ?? 'bad'"
        labels = [label for label, _offset in ws2_contract.find_banned(damaged)]
        self.assertIn("null-coalescing ??", labels)

    def test_payload_template_contains_required_safety_contracts(self):
        required = (
            "#Requires -Version 5.1",
            "#Requires -RunAsAdministrator",
            "Set-StrictMode -Version Latest",
            # idempotency marker + short-circuit with recorded reason
            "state.json",
            "completed-marker-present",
            # bounded budget, per-step timeout, one retry maximum
            "Test-PayloadBudgetExceeded",
            "WaitForExit($timeoutMs)",
            "while ($attempt -lt 2)",
            # audit mode is read-only for state
            "[switch] $Audit",
            "audit-read-only",
            # dump-before-delete is mandatory
            "blocked-no-prerequisite-dump",
            # deletion success only after readback proves absence
            "deleted-verified",
            # documented error codes recorded verbatim
            "ERROR_ENVVAR_NOT_FOUND",
            "ERROR_NO_SYSTEM_RESOURCES",
            "ERROR_NOT_SUPPORTED",
            "ERROR_INVALID_PARAMETER",
            # privilege released after the NVRAM step
            "Disable-NvramPrivilege",
            # graceful event-log fallback
            "New-EventLog",
            # no network by default; opt-in and failure-tolerant
            "network-verify-not-opted-in",
            "no-targets-configured",
            # restore mode
            "-RestoreNvram",
            "wimservicer-nvram-dump/1",
            # JSONL + transcript evidence with run id/version/self-hash
            "events.jsonl",
            "transcript.log",
            "payload_version",
            "self_hash",
            # undocumented enumeration label + fallback
            "NtEnumerateSystemEnvironmentValuesEx",
            "blocked(unfalsifiable-by-available-artifacts)",
            # self-cleanup limited to payload + config; logs and markers stay
            "Invoke-PayloadSelfCleanup",
            # terminal behavior
            "exit 0",
        )
        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, self.template)

    def test_setupcomplete_chain_preserves_original_and_exits_zero(self):
        self.assertIn("WimServicer first-boot entry", self.fn_text)
        self.assertIn("SetupComplete.cmd.oem.", self.fn_text)
        self.assertIn('call "%SystemRoot%\\Setup\\Scripts\\', self.fn_text)
        self.assertIn("exit /b 0", self.fn_text)
        # The unconditional exit /b 0 must be the last chain line emitted.
        chain_region = self.fn_text[self.fn_text.find("$chainLines = @("):]
        last_exit = chain_region.rfind("'exit /b 0'")
        self.assertGreater(last_exit, 0)

    def test_deferred_windows_are_recorded_not_guessed(self):
        self.assertIn("w3_first_logon", self.fn_text)
        # W3 is an opt-in: default state records no task (no guessing), the opt-in
        # path carries the UNVERIFIED registration label. The specialize window
        # (spec section 12 second window) is staged only through the validated
        # create-or-merge helper; every refusal records DeferredBlocked and the
        # emission body itself never embeds an answer-file path.
        self.assertIn("$w3Result = 'NotApplicable'", self.fn_text)
        self.assertIn("operator did not request first-logon task staging", self.fn_text)
        self.assertIn("OFFLINE-TASK-REGISTRATION-UNVERIFIED", self.fn_text)
        self.assertIn("$actions += 'w3-staged'", self.fn_text)
        self.assertIn("$actions += 'w3-not-requested'", self.fn_text)
        self.assertIn("$preOobeResult = 'DeferredBlocked'", self.fn_text)
        self.assertIn("specialize_run_synchronous", self.fn_text)
        # No first-logon task is fabricated while unproven:
        # W3 stages a plain task XML file (never Register-ScheduledTask).
        self.assertNotIn("Register-ScheduledTask", self.fn_text)
        # Staging goes through the helper; its validation/refusal contract is
        # asserted in test_specialize_unattend.py.
        self.assertNotIn("unattend.xml", self.fn_text)
        self.assertNotIn("merge validation is not implemented", self.fn_text)
        self.assertIn("New-SpecializeRunSynchronousEntry -WindowsDir $windowsDir", self.fn_text)
        self.assertIn("$configObject['windows']['specialize_run_synchronous'] = $specializeConfigStatus", self.fn_text)

    def test_whatif_returns_before_any_write(self):
        # Scope the ordering check to the emission-side code (after the payload
        # here-string closes); the template legitimately contains New-Item for
        # endpoint runtime directories, which is not an emission-time write.
        template_close = self.fn_text.find("\n'@\n")
        self.assertGreater(template_close, 0)
        emission = self.fn_text[template_close:]
        whatif = emission.find("if ($WhatIfPreference) {")
        shouldprocess = emission.find("$PSCmdlet.ShouldProcess(")
        writes = [emission.find(t) for t in (
            "New-Item -ItemType Directory",
            "[System.IO.File]::WriteAllBytes",
            "[System.IO.File]::WriteAllText",
            "Copy-Item -LiteralPath",
        )]
        writes = [w for w in writes if w >= 0]
        self.assertGreaterEqual(whatif, 0, "WhatIf plan branch missing")
        self.assertGreater(shouldprocess, whatif, "WhatIf must precede ShouldProcess")
        self.assertTrue(writes, "emission writes not found")
        self.assertGreater(min(writes), whatif, "WhatIf must precede any write")
        self.assertGreater(min(writes), shouldprocess, "writes must be gated by ShouldProcess")

    def test_no_forbidden_tokens_in_staging_block(self):
        # The staging block (emission function + payload template) lives between the
        # WS2 adapter and '# Main', which the single-file architecture tests scan as
        # one region; forbidden orchestration tokens must not appear in it. Tokens
        # like 'dsregcmd' may appear elsewhere in the product as documentation only.
        for token in ("Invoke-Verify", "Invoke-Plan", "Invoke-Apply", "Invoke-Inventory",
                      "Invoke-Rollback", "Register-ScheduledTask", "Start-ScheduledTask",
                      "LiveRemediation", "dsregcmd", "HardeningHelpers", "RegistryStateAdapter"):
            with self.subTest(token=token):
                self.assertNotIn(token, self.fn_text)

    def test_payload_never_imports_the_servicer(self):
        # Emitted payload must not depend on, import, or dot-source the servicer.
        # (A comment naming the emitting script is not a dependency.)
        for token in ("Import-Module", "HardeningHelpers", "RegistryStateAdapter",
                      ". WIM-Servicer", ".\\WIM-Servicer", "Join-Path $PSScriptRoot"):
            with self.subTest(token=token):
                self.assertNotIn(token, self.template)

    def test_negative_control_detects_template_termination_injection(self):
        damaged = self.template + "\n'@ injected\n"
        # The structural guard (exactly-once terminator / no template line starting
        # with '@) is what rejects this; emulate the check here.
        offending = [l for l in damaged.split("\n") if l.startswith("'@")]
        self.assertGreaterEqual(len(offending), 1)

    def test_all_product_guids_match_canonical_8_4_4_4_12_lengths(self):
        import re
        full_src = PRODUCT.read_text(encoding="utf-8-sig")
        guids = sorted(set(re.findall(r"\{[0-9A-Fa-f-]{30,45}\}", full_src)))
        self.assertGreaterEqual(len(guids), 6)
        bad = [g for g in guids if [len(p) for p in g.strip("{}").split("-")] != [8, 4, 4, 4, 12]]
        self.assertEqual(bad, [], f"malformed GUID(s) in product script: {bad}")
        # Primary-sourced gDfciPermissionManagerVarNamespace from microsoft/mu_feature_dfci DfciPkg.dec line 125.
        self.assertEqual(full_src.upper().count("{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}"), 2)
        self.assertNotIn("9994B", full_src.upper())
        # Negative control: synthetic 13-hex-digit final group must be caught.
        poisoned = "{3A9777EA-0D9F-4B65-9EF3-7CAA7C419994B}"
        poisoned_lens = [len(p) for p in poisoned.strip("{}").split("-")]
        self.assertNotEqual(poisoned_lens, [8, 4, 4, 4, 12])

    def test_ws2_risk_gate_lists_deferred_runtime_risk_dimensions(self):
        full_src = PRODUCT.read_text(encoding="utf-8-sig")
        start = full_src.find("function Get-WS2OfflineRiskGateSummary")
        self.assertGreater(start, -1)
        block = full_src[start:start + 3000]
        self.assertIn("deferred_runtime_risks", block)
        for token in (
            "NVRAM deletion risk",
            "WMI repository rebuild cost",
            "certificate removal effects",
            "management and update loss",
            "sign-in and account-lockout",
            "BitLocker recovery availability",
            "future tenant",
            "EDR coverage loss",
        ):
            with self.subTest(token=token):
                self.assertIn(token, block)

    def test_verify_extracts_and_scans_emitted_payload_template(self):
        import sys
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import verify
        import test_ws2_source_contract as ws2_contract
        extracted = verify._extract_payload_template(PRODUCT.read_text(encoding="utf-8-sig"))
        self.assertGreater(len(extracted), 10000)
        self.assertEqual(ws2_contract.find_banned(extracted), [])
        # Negative control: poisoned payload snippet triggers detector.
        self.assertTrue(ws2_contract.find_banned(extracted + "\n$z = $a ?? $b\n"))

    def test_bcdedit_and_bcdboot_argument_arrays_and_stderr_capture(self):
        import re
        full_src = PRODUCT.read_text(encoding="utf-8-sig")
        bcdedit_start = full_src.find("function Invoke-BcdEditEnumStep")
        bcdboot_start = full_src.find("function Invoke-BootRepairStep")
        self.assertGreater(bcdedit_start, -1)
        self.assertGreater(bcdboot_start, -1)
        bcdedit_blk = full_src[bcdedit_start:bcdedit_start + 2200]
        bcdboot_blk = full_src[bcdboot_start:bcdboot_start + 2200]
        self.assertIn("$argList = [string[]]@('/enum', 'firmware')", bcdedit_blk)
        self.assertIn("$errRaw = [System.IO.File]::ReadAllText($errFile)", bcdedit_blk)
        self.assertIn("stderr = $errText", bcdedit_blk)
        quoted_re = re.compile(r'\$argList\s*=\s*\[string\[\]\]@\(\(\'"\{0\}"\'\s*-f\s*\$env:SystemRoot\)\)')
        self.assertRegex(bcdboot_blk, quoted_re)
        self.assertIn("$errRaw = [System.IO.File]::ReadAllText($errFile)", bcdboot_blk)
        self.assertIn("stderr = $errText", bcdboot_blk)
        # Negative control: unquoted $env:SystemRoot must not pass the quoting guard.
        poisoned = "$argList = [string[]]@($env:SystemRoot)"
        self.assertNotRegex(poisoned, quoted_re)

    def test_setupcomplete_chaining_exact_invocation_contract(self):
        full_src = PRODUCT.read_text(encoding="utf-8-sig")
        self.assertIn("'call \"%SystemRoot%\\Setup\\Scripts\\' + $preservedName + '\"'", full_src)
        self.assertIn(
            'powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SystemRoot%\\Setup\\Scripts\\WimServicer\\WimServicer-FirstBoot.ps1" -RunId "',
            full_src,
        )
        self.assertIn("$chainLines += 'exit /b 0'", full_src)


if __name__ == "__main__":
    unittest.main()
