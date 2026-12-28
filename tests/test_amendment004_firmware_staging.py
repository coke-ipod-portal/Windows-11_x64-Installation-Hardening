"""Spec amendment 004 pins: firmware deletion is staged into the first-boot payload, never run on the host.

Source contracts only. The on-target executor is implemented but its runtime behaviour is UNEXECUTED here
and is a human gate (physical hardware, recorded pre/post observation).
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class Amendment004Staging(unittest.TestCase):
    def test_host_refuses_deletion_without_staging(self):
        self.assertIn("if ($DeleteDeviceLinkFirmware -and (-not $StageFirstBootPayload)) {", SRC)
        self.assertIn("firmware deletion runs on the target device only. Add -StageFirstBootPayload", SRC)

    def test_host_block_validates_only(self):
        i = SRC.index("# Amendment 004: the host runs no firmware call.")
        block = SRC[i:i + 500]
        self.assertIn("$script:FirmwareDeleteTargets = Resolve-FirmwareDeleteScope -Names $FirmwareDeleteScope", block)
        self.assertNotIn("Invoke-FirmwareVariableDeletion -Targets", block)

    def test_context_and_emitter_carry_targets(self):
        self.assertIn("FirmwareDeleteTargets          = $(if ($DeleteDeviceLinkFirmware -and $StageFirstBootPayload)", SRC)
        self.assertIn("$emitParams['FirmwareDeleteTargets'] = @($Context.FirmwareDeleteTargets)", SRC)
        self.assertIn("[object[]] $FirmwareDeleteTargets = @()", SRC)

    def test_step_is_appended_only_when_targets_exist(self):
        self.assertIn("if ($fwDeleteTargets.Count -gt 0) {", SRC)
        self.assertIn("id = 'firmware_device_link_delete'; type = 'firmware_device_link_delete'", SRC)
        self.assertIn("authority = 'operator-spec-amendment-004'", SRC)

    def test_on_target_executor_contract(self):
        # Source contract only. Runtime behaviour is UNEXECUTED (physical-machine human gate).
        i = SRC.index("function Invoke-FirmwareDeviceLinkDeleteStep {")
        body = SRC[i:SRC.index("\nfunction ", i + 1)]
        self.assertNotIn("executor-not-implemented-amendment-004", SRC)
        order = [
            "elevation-required",
            "target-not-in-allow-list:",
            "Enable-NvramPrivilege",
            "Test-PayloadFirmwareUefi",
            "Test-TargetMdmEnrollmentAbsent",
            "unreadable-before-write:",
            "authenticated-append-or-time-attribute:",
            "Initialize-FirmwareWriteApi",
            "SetFirmwareEnvironmentVariableEx($p.Name",
            "read-back-not-absent:",
        ]
        pos = [body.index(x) for x in order]
        self.assertEqual(pos, sorted(pos), "refusals must precede the first write, read-back last")
        self.assertIn("finally { Disable-NvramPrivilege }", body)
        self.assertIn("$attrs = [uint32]([uint32]$p.Attributes -band [uint32]0x7)", body)
        self.assertNotIn("Convert]::ToBase64", body)  # value bytes are never recorded

    def test_auto_run_stays_deferred(self):
        self.assertIn("specialize     = 'DeferredBlocked'", SRC)
        self.assertIn("first_logon    = 'DeferredBlocked'", SRC)

    def test_switch_matrix_harness_matches_the_staged_contract(self):
        # CI parse (run 52303009732) failed: the harness still expected a host-side firmware run.
        H = (ROOT / "tests" / "switch-matrix-powershell51.ps1").read_text(encoding="utf-8")
        self.assertIn("'fw:delete-without-stage' 'Refuse'", H)
        self.assertIn("'fw:valid-single' 'Pass' ([ordered]@{ DeleteDeviceLinkFirmware = $true; AuthorizeFirmwareDelete = $true; StageFirstBootPayload = $true", H)
        self.assertNotIn("Would run the A-001 firmware component", H)

    def test_allow_list_unchanged_by_amendment(self):
        for name in ("DeviceLinkBlob", "DeviceLinkUtc", "DeviceLinkJwtCompressed", "FORCED_NETWORK_FLAG"):
            with self.subTest(name=name):
                self.assertIn("Name = '" + name + "'", SRC)


if __name__ == "__main__":
    unittest.main()
