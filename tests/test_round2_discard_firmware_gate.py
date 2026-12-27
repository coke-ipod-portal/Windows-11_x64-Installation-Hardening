"""Round 2 pin (F-R2-08): -Discard never performs the firmware-delete component.

A discard run promises nothing persists. Explicit firmware authority with -Discard is refused;
-KitchenSink alone is disarmed for a discard run. Source contract only; PowerShell 5.1 behaviour
is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class DiscardFirmwareGate(unittest.TestCase):
    def test_discard_with_explicit_firmware_authority_is_refused(self):
        i = SRC.index("if ($Discard -and $DeleteDeviceLinkFirmware) {")
        block = SRC[i:i + 700]
        self.assertIn("if ($AuthorizeFirmwareDelete -or", block)
        self.assertIn("throw 'Refused: -Discard cannot be combined with -DeleteDeviceLinkFirmware.", block)

    def test_kitchensink_is_disarmed_for_discard_before_the_firmware_block(self):
        gate = SRC.index("if ($Discard -and $DeleteDeviceLinkFirmware) {")
        firmware = SRC.index("# A-001 section 3, authority and scope.")
        self.assertLess(gate, firmware)
        self.assertIn("$DeleteDeviceLinkFirmware = $false", SRC[gate:firmware])


if __name__ == "__main__":
    unittest.main()
