"""Round 2 pins for operator decisions recorded in the 2026-12 turn.

1. -TargetReleaseVersionInfo has no format ValidateScript (pinned in test_round2_target_release_no_format_check.py).
2. -KitchenSink keeps -DisableRemoteManagementServices (WinRM Start=4): operator answered "yes".
3. -StageFirstBootPayload stays read-only: no firmware write API in the staged payload (SAFE-03).
Source contracts only; runtime behaviour is UNEXECUTED here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class OperatorDecisions(unittest.TestCase):
    def test_kitchen_sink_keeps_remote_management_services_off(self):
        self.assertIn("if (-not $PSBoundParameters.ContainsKey('DisableRemoteManagementServices')) { $DisableRemoteManagementServices = $true }", SRC)

    def test_staged_payload_has_no_firmware_write_api(self):
        s = SRC.index("    $payloadTemplate = @'")
        e = SRC.index("\n'@", s)
        payload = SRC[s:e]
        self.assertIn("NO SetFirmwareEnvironmentVariableEx", payload)
        # Amendment 004: the only payload write call sits in the executor; everything else stays read-only.
        outside = payload
        for name in ("Invoke-FirmwareDeviceLinkDeleteStep", "Initialize-FirmwareWriteApi"):
            start = outside.find("function " + name + " {")
            self.assertGreater(start, 0, name)
            nxt = outside.find("\nfunction ", start + 1)
            body = outside[start:nxt] if nxt > 0 else outside[start:]
            if name == "Invoke-FirmwareDeviceLinkDeleteStep":
                self.assertEqual(body.count("SetFirmwareEnvironmentVariableEx($p.Name"), 1, "executor must hold the single payload write")
            else:
                # Declaration only (the C# DllImport), never a call.
                self.assertEqual(body.count("SetFirmwareEnvironmentVariableEx(string"), 1)
                self.assertNotIn("SetFirmwareEnvironmentVariableEx($", body)
            outside = outside[:start] + (outside[nxt:] if nxt > 0 else "")
        self.assertNotIn("SetFirmwareEnvironmentVariable(", payload)
        self.assertNotIn("SetFirmwareEnvironmentVariableEx(", outside.replace("NO SetFirmwareEnvironmentVariableEx", ""))


if __name__ == "__main__":
    unittest.main()
