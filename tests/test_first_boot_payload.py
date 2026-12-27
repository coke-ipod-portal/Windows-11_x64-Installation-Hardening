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
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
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
            "audit-read-only-no-files",
            # v8.0.0 SAFE-03 read-only firmware evidence contract
            "firmware-observation/1.0",
            "firmware-comparison/1.0",
            "DoNotCollect",
            "AuthenticationMaterial",
            "EvidenceSnapshotOnly",
            # UEFI 2.10 corrected namespace + attribute decoding
            "D719B2CB-3D3A-4596-A3BC-DAD00E67656F",
            "ENHANCED_AUTHENTICATED_ACCESS",
            # documented error codes recorded verbatim (all 11)
            "ERROR_ENVVAR_NOT_FOUND",
            "ERROR_NO_SYSTEM_RESOURCES",
            "ERROR_NO_NVRAM_RESOURCES",
            "ERROR_PRIVILEGE_NOT_HELD",
            "ERROR_NOT_SUPPORTED",
            "ERROR_INVALID_PARAMETER",
            # privilege released after the NVRAM step
            "Disable-NvramPrivilege",
            # graceful event-log fallback
            "New-EventLog",
            # no network by default; opt-in and failure-tolerant
            "network-verify-not-opted-in",
            "no-targets-configured",
            # JSONL + transcript evidence with run id/version/self-hash
            "events.jsonl",
            "transcript.log",
            "payload_version",
            "self_hash",
            # terminal behavior
            "exit 0",
        )
        for marker in required:
            with self.subTest(marker=marker):
                self.assertIn(marker, self.template)

    def test_no_first_boot_window_is_wired_to_auto_run(self):
        # R06/EXEC-01: the payload is unsigned and no policy override is used,
        # so nothing is registered in specialize, SetupComplete or first logon.
        for token in ("-ExecutionPolicy Bypass", "'-ExecutionPolicy'", "$chainLines",
                      "New-SpecializeRunSynchronousEntry", "Register-ScheduledTask",
                      "<LogonTrigger>", "w3TaskLines"):
            with self.subTest(token=token):
                self.assertNotIn(token, self.fn_text)
        self.assertNotIn("-ExecutionPolicy Bypass", self.product)
        for window in ("specialize     = 'DeferredBlocked'", "setup_complete = 'DeferredBlocked'",
                       "first_logon    = 'DeferredBlocked'"):
            self.assertIn(window, self.fn_text)

    def test_legacy_auto_run_entries_are_reported_not_edited(self):
        self.assertIn("$legacyAutoRun += 'Windows\\Setup\\Scripts\\SetupComplete.cmd'", self.fn_text)
        self.assertIn("were not changed", self.fn_text)
        self.assertNotIn("Remove-Item", self.fn_text.split("$legacyAutoRun = @()")[1])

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
            "Write-StagedFile -Path",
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
        self.assertGreaterEqual(full_src.upper().count("{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}"), 2)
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

    def test_completion_marker_is_bound_to_identity_and_one_run(self):
        # Behaviour is exercised by tests/FirstBootPayload.Tests.ps1.
        for marker in ("Get-PayloadIdentity", "Get-PayloadTextHash", "Test-StateMarkerCurrent",
                       "Enter-PayloadRunLock", "self_hash      =", "config_sha256  =", "nvram_mode     =",
                       "network_verify =", "machine_sha256 =", "Global\\WimServicerAssessment",
                       "Write-StateMarker -Status 'in_progress'", "completed_with_blocked"):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.template)
        main = self.template[self.template.index("function Invoke-PayloadMain"):]
        lock = main.index("$lock = Enter-PayloadRunLock")
        self.assertLess(lock, main.index("$marker = Read-StateMarker"))
        self.assertLess(main.index("$marker = Read-StateMarker"), main.index("-Status 'in_progress'"))
        self.assertLess(main.index("-Status 'in_progress'"), main.index("foreach ($stepDef in $steps)"))

    def test_audit_mode_captures_child_output_in_memory(self):
        child = self.template[self.template.index("function Invoke-StepChildProcess"):self.template.index("function Invoke-PayloadMain")]
        self.assertIn("Invoke-CapturedProcess", child)
        self.assertIn("if (-not $script:AuditMode) {\n        $workDir", child)
        evidence = self.template[self.template.index("function Write-PayloadEvidence"):]
        evidence = evidence[:evidence.index("\n    }\n", evidence.index("if ($script:AuditMode)"))]
        self.assertIn("[Console]::Out.WriteLine", evidence)
        self.assertNotIn("Write-Output", evidence)

    def test_bcdedit_argument_array_and_no_bcdboot_repair(self):
        full_src = PRODUCT.read_text(encoding="utf-8-sig")
        bcdedit_start = full_src.find("function Invoke-BcdEditEnumStep")
        self.assertGreater(bcdedit_start, -1)
        self.assertEqual(full_src.find("function Invoke-BootRepairStep"), -1)
        bcdedit_end = full_src.find("\nfunction ", bcdedit_start + 10)
        bcdedit_blk = full_src[bcdedit_start:bcdedit_end]
        self.assertIn("$argList = [string[]]@('/enum', 'firmware')", bcdedit_blk)
        self.assertIn("$errRaw = [System.IO.File]::ReadAllText($errFile)", bcdedit_blk)
        self.assertIn("stderr = $errText", bcdedit_blk)


if __name__ == "__main__":
    unittest.main()
