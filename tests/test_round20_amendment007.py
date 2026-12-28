"""Spec amendment 007 (operator-approved 2026-12-22): source-contract pins for the
Autopilot policy-cache key subtrees (item 1), IME Windows\\IMECache (item 2),
Entra device-identity and Device Management CA certificates and CA intermediates
(items 3 and 5), and the already-present DeviceLinkBlob/DeviceLinkUtc firmware
allow-list entries (item 4). PowerShell is UNEXECUTED here; CI's parse job checks
syntax only."""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
CLAIMS = ROOT / "state" / "CLAIMS.csv"


def _between(start: str, end: str) -> str:
    a = SCRIPT.index(start)
    b = SCRIPT.index(end, a)
    return SCRIPT[a:b]


class PolicyKeySubtrees(unittest.TestCase):
    def setUp(self) -> None:
        self.blk = _between("# --- Opt-in Autopilot policy-cache key removal", "# --- Opt-in Intune Management Extension removal")

    def test_three_documented_keys_are_the_only_targets(self) -> None:
        for key in ("AutopilotPolicyCache", "AutopilotPolicy", "AutopilotSettings"):
            self.assertIn("'Microsoft\\Provisioning\\" + key + "'", self.blk)
        self.assertNotIn("Diagnostics", self.blk.split("$apkKeys =")[1].split(")")[0])

    def test_snapshot_is_written_before_any_delete(self) -> None:
        snap = self.blk.index("WriteAllText($apkSnapshotPath")
        delete = self.blk.index("Remove-OfflineRegistrySubtree -HiveName")
        self.assertLess(snap, delete)

    def test_blocked_scan_refuses_and_readback_checks_survivors(self) -> None:
        self.assertIn("pre-delete scan blocked", self.blk)
        self.assertIn("key survived delete", self.blk)
        self.assertIn("refusing to commit", self.blk)

    def test_helper_is_defined_and_used(self) -> None:
        self.assertIn("function Get-OfflineRegistrySubtreeRecords {", SCRIPT)
        self.assertGreaterEqual(SCRIPT.count("Get-OfflineRegistrySubtreeRecords -HiveName"), 2)
        helper = _between("function Get-OfflineRegistrySubtreeRecords {", "function Remove-OfflineRegistrySubtree {")
        self.assertIn("subtree walk cap reached", helper)
        self.assertIn("'REG-KEY-EMPTY'", helper)

    def test_manifest_record_is_emitted(self) -> None:
        self.assertIn("catalogue_id = 'AUTOPILOT-POLICY-KEY-REMOVE'", SCRIPT)
        self.assertIn("claims      = @('C-0073')", SCRIPT)


class ImeCacheDirectory(unittest.TestCase):
    def test_imecache_is_in_the_ime_directory_set(self) -> None:
        self.assertIn("'ProgramData\\Microsoft\\IntuneManagementExtension', 'Windows\\IMECache')", SCRIPT)

    def test_imecache_uses_the_tree_blocker_and_readback(self) -> None:
        start = SCRIPT.index("# --- Opt-in Intune Management Extension removal")
        blk = SCRIPT[start:start + 9000]
        self.assertIn("Get-ImageTreeDeleteBlocker -Path $imeDirAbs", blk)


class CertificateScope(unittest.TestCase):
    def setUp(self) -> None:
        self.blk = _between("# --- Opt-in MDM enrollment-certificate removal", "        else {\n            Write-StatusLog 'MDM enrollment")

    def test_no_dead_stub_left_in_readback(self) -> None:
        self.assertNotIn("if ($false) {", self.blk)

    def test_ca_intermediates_matched_by_subject_only_in_ca_roots(self) -> None:
        self.assertIn("$mdmCertRoot -like '*\\CA\\Certificates'", self.blk)
        self.assertIn("$mdmCertParsed.Subject", self.blk.replace("[string]$mdmCertParsed.Subject", "$mdmCertParsed.Subject"))

    def test_readback_uses_the_same_rule(self) -> None:
        self.assertIn("$mdmCertSurvivorMatch", self.blk)
        self.assertIn("$mdmCertSurvivorSubject", self.blk)


class FirmwareAllowListAlreadyCovers(unittest.TestCase):
    def test_devicelinkblob_and_utc_are_in_the_allow_list(self) -> None:
        m = re.search(r"function Get-FirmwareDeleteAllowList \{(.*?)\n\}", SCRIPT, re.S)
        self.assertIsNotNone(m)
        body = m.group(1)
        self.assertIn("Name = 'DeviceLinkBlob'", body)
        self.assertIn("Name = 'DeviceLinkUtc'", body)


class AmendmentAndClaims(unittest.TestCase):
    def test_amendment_007_records_all_five_items(self) -> None:
        text = (ROOT / "docs" / "spec-amendment-007.md").read_text(encoding="utf-8")
        for item in ("AutopilotPolicyCache", "Windows\\IMECache", "MS-Organization-Access",
                     "DeviceLinkBlob", "Device Management Device CA"):
            self.assertIn(item, text)
        self.assertIn("supersedes", text)

    def test_claims_c0072_to_c0074_registered(self) -> None:
        rows = {r["id"]: r for r in csv.DictReader(CLAIMS.open(encoding="utf-8", newline=""))}
        for cid in ("C-0072", "C-0073", "C-0074"):
            self.assertIn(cid, rows)
            self.assertEqual(rows[cid]["label"], "SOURCED-THIRD-PARTY")


if __name__ == "__main__":
    unittest.main()
