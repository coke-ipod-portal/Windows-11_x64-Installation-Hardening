"""Amendment 004 executor helpers: source contracts that name each payload helper and pin its allow-list.

Runtime behaviour (delete, read-back, MDM state) is UNEXECUTED here: it needs a physical UEFI machine.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _fn(name):
    i = SRC.index("function " + name + " {")
    return SRC[i:SRC.index("\nfunction ", i + 1)]


def _pairs(text):
    return sorted(set(re.findall(r"Namespace = '(\{[^}]+\})'; Name = '([A-Za-z_]+)'", text)))


class Amendment004Executor(unittest.TestCase):
    def test_payload_allow_list_matches_host_allow_list(self):
        host = _pairs(_fn("Get-FirmwareDeleteAllowList"))
        payload = _pairs(_fn("Get-FirmwareDeleteAllowListPayload"))
        self.assertEqual(host, payload)
        self.assertEqual(len(host), 9)  # amendment 005 addendum: AUTOPILOT_MARKER

    def test_state_probe_treats_error_203_as_absent_and_never_returns_values(self):
        body = _fn("Get-FirmwareVariableStatePayload")
        self.assertIn("$err -eq 203", body)
        self.assertIn("$buf = New-Object byte[] 16384", body)
        self.assertNotIn("Value =", body)  # no value bytes in the returned state

    def test_write_api_is_loaded_once_and_sets_last_error(self):
        body = _fn("Initialize-FirmwareWriteApi")
        self.assertIn("SetLastError = true", body)
        self.assertIn("if ($script:FirmwareWriteApiLoaded) { return $true }", body)
        self.assertIn("catch { return $false }", body)

    def test_uefi_and_mdm_checks_fail_closed(self):
        # A-001 3.2 (amendment 005 namespace): empty-name probe; only ERROR_ENVVAR_NOT_FOUND (Absent) passes.
        uefi = _fn("Test-PayloadFirmwareUefi")
        self.assertIn("-Namespace '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}' -Name ''", uefi)  # amendment 005
        self.assertIn("return ($probe.State -eq 'Absent')", uefi)
        self.assertNotIn("8BE4DF61", uefi)
        # A-001 3A: both enrolment keys, any subkey or value refuses, unreadable refuses.
        mdm = _fn("Test-TargetMdmEnrollmentAbsent")
        self.assertIn("SOFTWARE\\Microsoft\\Enrollments", mdm)
        self.assertIn("SOFTWARE\\Microsoft\\Provisioning\\OMADM\\Accounts", mdm)
        self.assertIn("($key.SubKeyCount -ne 0) -or ($key.ValueCount -ne 0)", mdm)
        self.assertIn("catch { return $false }", mdm)

    def test_audit_refuses_and_read_back_covers_every_named_variable(self):
        body = _fn("Invoke-FirmwareDeviceLinkDeleteStep")
        self.assertIn("if ($script:AuditMode) { return [ordered]@{ status = 'blocked'; detail = 'refused-under-audit' } }", body)
        # Read-back iterates the full pre-run population, not only the variables that were present.
        self.assertIn("foreach ($p in $pre) {\n            $s = Get-FirmwareVariableStatePayload", body)
        self.assertNotIn("foreach ($p in $plan) {\n            $s = Get-FirmwareVariableStatePayload", body)

    def test_executor_reads_targets_from_the_staged_config_only(self):
        body = _fn("Invoke-FirmwareDeviceLinkDeleteStep")
        self.assertIn("$script:ConfigObject.firmware_delete", body)
        self.assertIn("$allow = @(Get-FirmwareDeleteAllowListPayload)", body)


if __name__ == "__main__":
    unittest.main()
