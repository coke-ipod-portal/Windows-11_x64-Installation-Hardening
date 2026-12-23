"""Portable source contracts for the post-setup verification kit.

Runtime behaviour (collector, reg.exe export parsing, verdicts, exit codes) is
exercised on Windows PowerShell 5.1 by tests/VerificationKit.Tests.ps1.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def body(name):
    start = SRC.index("function %s {" % name)
    # The emitter embeds a payload with its own functions, so it ends at Main.
    end = "\n# Main\n" if name == "New-WimServicerFirstBootPayload" else "\n}\n"
    return SRC[start:SRC.index(end, start)]


def collector_lines():
    """The single-quoted batch lines the servicer emits."""
    return re.findall(r"(?m)^\s+'((?:[^']|'')*)'\s*$", body("New-VerificationCmdText"))


class CollectorContract(unittest.TestCase):
    def test_uses_no_script_host(self):
        code = [line for line in collector_lines() if not line.startswith("rem ")]
        self.assertGreater(len(code), 20)
        for line in code:
            for banned in ("powershell", "pwsh", "wscript", "cscript", "mshta", "ExecutionPolicy"):
                self.assertNotIn(banned, line.lower())

    def test_only_reads_the_machine(self):
        code = "\n".join(collector_lines()).lower()
        for verb in ("reg.exe add", "reg.exe delete", "reg.exe import", "bcdedit.exe /set", "bcdedit.exe /delete"):
            self.assertNotIn(verb, code)
        self.assertIn("reg.exe export %2", code)
        self.assertIn("bcdedit.exe /enum all", code)

    def test_refuses_unelevated_wow64_and_reused_folders(self):
        code = "\n".join(collector_lines())
        for marker in ("fltmc.exe", "PROCESSOR_ARCHITEW6432", 'if exist "%OUT%"', "shift /1"):
            self.assertIn(marker, code)


class EvaluatorContract(unittest.TestCase):
    def test_only_explicit_matches_count_as_matched(self):
        text = body("Test-VerificationEvidence")
        self.assertIn("$_.status -eq 'Match'", text)
        self.assertIn("$status = 'NotCollected'", text)
        self.assertIn("$results.Count -eq 0) { $overall = 'Incomplete' }", text)

    def test_schema_agrees_between_emitter_and_evaluator(self):
        schema = "wimservicer-verify-config/3"
        self.assertIn(schema, body("Test-VerificationEvidence"))
        self.assertIn(schema, body("New-WimServicerFirstBootPayload"))

    def test_export_parser_handles_escapes_continuations_and_bad_input(self):
        parser = body("ConvertFrom-RegistryExportText") + body("Read-RegistryExportString")
        for marker in ("Windows Registry Editor Version 5.00", "Unterminated string",
                       "$continued = $segment.EndsWith('\\')", "Not a version 5.00 registry export."):
            self.assertIn(marker, parser)


class ExpectedValueContract(unittest.TestCase):
    def test_offline_control_sets_map_to_the_running_one(self):
        self.assertIn("'SYSTEM\\CurrentControlSet\\'", body("ConvertTo-VerificationRows"))

    def test_unquotable_paths_are_refused(self):
        self.assertIn("cannot be quoted safely", body("ConvertTo-VerificationRows"))
        self.assertIn("Get-VerificationCollectionKeys -Rows $verifyRows", body("New-WimServicerFirstBootPayload"))

    def test_nested_phase_covers_writes_outside_the_evidence_rows(self):
        self.assertIn("$verifyValues += @($Context.AdditionalVerifyValues)", body("Invoke-Ws1NestedWs2Phases"))
        for source in ("RemoteManagementServicesEvidence", "MdmPlatformServicesEvidence",
                       "WpbtEvidence", "WorkplacePageHideEvidence"):
            context = SRC[SRC.index("AdditionalVerifyValues      = @("):][:1400]
            self.assertIn(source, context)

    def test_changed_files_are_backed_up_and_read_back(self):
        writer = body("Write-StagedFile")
        self.assertIn(".bak.", writer)
        self.assertIn("Readback mismatch", writer)


if __name__ == "__main__":
    unittest.main()
