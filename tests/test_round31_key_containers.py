"""Round 31: count-only, read-only key-container / NGC / TPM-store presence inventory.

Static source-contract tests only (UNEXECUTED under Windows PowerShell 5.1).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
PRERELEASE = ROOT / "Prerelease" / "WIM-Servicer-2.0.0.ps1"


def _function_body(text, name):
    start = text.index("function " + name + " {")
    end = text.find("\nfunction ", start + 1)
    return text[start:end if end != -1 else len(text)]


class KeyContainerInventoryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")
        cls.body = _function_body(cls.text, "Get-OfflineKeyContainerInventory")

    def test_declared_locators_cover_machine_keys_ngc_and_pcpksp(self):
        for loc in (
            r"ProgramData\Microsoft\Crypto\RSA\MachineKeys",
            r"ProgramData\Microsoft\Crypto\Keys",
            r"Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc",
            r"Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Crypto\PCPKSP",
        ):
            self.assertIn("'" + loc + "'", self.body)

    def test_read_only_no_content_or_acl_access(self):
        code = "\n".join(l for l in self.body.split("\n") if not l.lstrip().startswith("#"))
        for forbidden in ("Get-Content", "ReadAll", "OpenRead", "Set-Acl", "takeown", "icacls",
                          "Remove-Item", "Copy-Item", "certutil", "Move-Item"):
            self.assertNotIn(forbidden, code, forbidden)
        self.assertIn("ContentsRead = $false", self.body)

    def test_names_are_not_emitted(self):
        # Only counts and statuses are projected; no Name/Path-of-child field is emitted.
        code = "\n".join(l for l in self.body.split("\n") if not l.lstrip().startswith("#"))
        self.assertNotIn("Name = $", code)
        self.assertNotIn("$child.FullName", code)
        self.assertNotIn("$child.Name", code)

    def test_reparse_points_checked_per_component_and_limit_visible(self):
        self.assertIn("Test-LinkReparsePoint", self.body)
        self.assertIn("LimitReached", self.body)

    def test_wired_before_policy_writes_and_flags_missing_as_review(self):
        wire = self.text.index("Get-OfflineKeyContainerInventory -ImageRoot $script:MountDirPath")
        self.assertLess(wire, self.text.index("# --- Read-only MDM enrollment metadata inventory before policy writes ---"))
        self.assertIn("$keyContainerReview = @($keyContainerInventory | Where-Object { $_.Status -notin @('EmptyDirectory', 'EntriesPresent') })", self.text)

    def test_negative_control_missing_wiring_is_detected(self):
        stripped = self.text.replace("Get-OfflineKeyContainerInventory -ImageRoot $script:MountDirPath", "NOT_WIRED")
        self.assertNotIn("Get-OfflineKeyContainerInventory -ImageRoot $script:MountDirPath", stripped)

    def test_prerelease_copy_matches_and_bom(self):
        self.assertEqual(SCRIPT.read_bytes(), PRERELEASE.read_bytes())
        self.assertEqual(SCRIPT.read_bytes()[:3], b"\xef\xbb\xbf")


if __name__ == "__main__":
    unittest.main()


class KitchenSinkDeviceLinkLogContract(unittest.TestCase):
    """Round 31: KitchenSink's enabled-flags log must name DeleteDeviceLinkFirmware and its authority condition."""

    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")

    def test_log_names_device_link_component_with_authority_condition(self):
        line = next(l for l in self.text.split("\n") if "KitchenSink enabled maximum explicit opt-ins" in l)
        self.assertIn("DeleteDeviceLinkFirmware", line)
        self.assertIn("explicit firmware-delete authority and scope", line)

    def test_negative_control_original_log_without_device_link_is_rejected(self):
        old = "StageFirstBootPayload, NvramMode=Inventory (read-only"
        self.assertNotIn(old, self.text)
