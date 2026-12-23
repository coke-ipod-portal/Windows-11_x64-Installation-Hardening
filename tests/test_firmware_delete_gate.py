"""A-001 firmware-delete authority gate: source contracts (run on any host).

These tests read the product text only. They never execute PowerShell and never
touch firmware. Behavioural checks live in tests/FirmwareDeleteGate.Tests.ps1 (Windows CI).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_bytes().decode("utf-8")

ALLOW = [
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkId"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkJwtCompressed"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkJwtLastWrite"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkCreationTimeUtc"),
    ("{616e2ea6-af89-7eb3-f2ef-4e47368a657b}", "FORCED_NETWORK_FLAG"),
]


def _allow_block():
    m = re.search(r"function Get-FirmwareDeleteAllowList \{.*?return @\((.*?)\n    \)\n\}", PRODUCT, re.S)
    assert m, "allow-list block missing"
    return m.group(1)


class FirmwareDeleteGateContract(unittest.TestCase):
    def test_allow_list_is_exactly_the_five_a001_variables(self):
        block = _allow_block()
        entries = re.findall(r"Namespace = '([^']+)'; Name = '([^']+)'", block)
        self.assertEqual(sorted(entries), sorted(ALLOW))

    def test_older_unverified_names_are_not_in_allow_list(self):
        block = _allow_block()
        self.assertNotIn("DeviceLinkBlob", block)
        self.assertNotIn("DeviceLinkUtc", block)

    def test_resolver_is_exact_case_and_duplicate_safe(self):
        m = re.search(r"function Resolve-FirmwareDeleteScope \{(.*?)\n\}\n", PRODUCT, re.S)
        self.assertIsNotNone(m)
        body = m.group(1)
        self.assertIn("-ceq", body)  # case-sensitive match
        self.assertIn("duplicate", body)
        self.assertIn("allow-list", body)
        self.assertIn("empty", body)

    def test_gate_runs_before_servicing_banner(self):
        gate = PRODUCT.find("if ($DeleteDeviceLinkFirmware) {")
        banner = PRODUCT.find("Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.'")
        self.assertGreater(gate, 0)
        self.assertGreater(banner, gate, "authority gate must precede any servicing work")

    def test_gate_refuses_without_authorize_and_scope_and_never_executes(self):
        start = PRODUCT.find("if ($DeleteDeviceLinkFirmware) {")
        end = PRODUCT.find("Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.'", start)
        gate = PRODUCT[start:end]
        self.assertIn("-AuthorizeFirmwareDelete", gate)
        self.assertIn("-FirmwareDeleteScope", gate)
        self.assertIn("Resolve-FirmwareDeleteScope", gate)
        self.assertIn("throw 'Refused: firmware-variable deletion execution is not implemented", gate)
        for forbidden in ("SetFirmwareEnvironmentVariable", "GetFirmwareEnvironmentVariable", "Mount-", "Remove-"):
            self.assertNotIn(forbidden, gate)

    def test_kitchen_sink_never_supplies_delete_authority(self):
        start = PRODUCT.find("if ($KitchenSink) {")
        self.assertGreater(start, 0)
        end = PRODUCT.find("if ($DeleteDeviceLinkFirmware) {", start)
        self.assertGreater(end, start)
        window = PRODUCT[start:end]
        for name in ("DeleteDeviceLinkFirmware", "AuthorizeFirmwareDelete", "FirmwareDeleteScope"):
            self.assertNotIn(name, window, f"-KitchenSink must not set {name}")

    def test_no_native_firmware_write_in_product(self):
        # A-001 authorises the write only once its execution step is built and tested;
        # this slice adds no native call.
        self.assertNotIn("SetFirmwareEnvironmentVariableEx(", PRODUCT)
        self.assertNotIn("SetFirmwareEnvironmentVariable(", PRODUCT)

    def test_product_keeps_bom_and_has_help_for_new_switches(self):
        self.assertTrue(PRODUCT.startswith("\ufeff"))
        for name in ("DeleteDeviceLinkFirmware", "AuthorizeFirmwareDelete", "FirmwareDeleteScope"):
            self.assertIn(name, PRODUCT)


if __name__ == "__main__":
    unittest.main()
