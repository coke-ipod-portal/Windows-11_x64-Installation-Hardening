"""Stress round 12 (end-to-end residue): the Autopilot profile-residue opt-in (-RemoveAutopilotProfileResidue,
C04) now also removes the exact-name Autopilot cache files under Windows\\ServiceState (claim C-0071,
SOURCED-THIRD-PARTY). Each target is parent-walked with a reparse guard, hashed before delete (a file that
cannot be hashed blocks the scan), snapshotted, deleted, and read back. Source-contract pins; the PowerShell
runs only in CI's parse job and on the physical-test gate (UNEXECUTED here)."""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
CLAIMS = ROOT / "state" / "CLAIMS.csv"


def _block() -> str:
    a = SCRIPT.index("# --- Opt-in Autopilot profile residue removal")
    b = SCRIPT.index("# --- Opt-in Intune Management Extension removal")
    return SCRIPT[a:b]


class ServiceStateCacheContract(unittest.TestCase):
    def test_exact_names_and_parents_are_listed(self) -> None:
        blk = _block()
        for leaf in ("AutopilotDDSZTDFile.json", "CachedHash.txt", "CachedTpmEkPub.txt", "AutopilotTagPoliciesFile.json"):
            self.assertIn("'" + leaf + "'", blk)
        self.assertIn("'ServiceState', 'wmansvc'", blk)
        self.assertIn("'ServiceState', 'Autopilot'", blk)

    def test_reparse_hash_and_readback_guards_present(self) -> None:
        blk = _block()
        self.assertIn("Test-LinkReparsePoint -Item $apCacheDirItem", blk)
        self.assertIn("Test-LinkReparsePoint -Item $apCacheItem", blk)
        self.assertIn("could not be hashed for the prestate snapshot", blk)
        self.assertIn("file survived delete", blk)
        self.assertIn("$apCacheTargets.Count -eq 0", blk)

    def test_no_wildcard_delete(self) -> None:
        blk = _block()
        self.assertNotRegex(blk, r"Remove-Item[^\n]*-Path\s+[^\n]*\*")
        self.assertNotRegex(blk, r"Remove-Item[^\n]*\*\.json")

    def test_claim_c0071_registered(self) -> None:
        rows = list(csv.DictReader(CLAIMS.open(encoding="utf-8", newline="")))
        match = [r for r in rows if r["id"] == "C-0071"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["label"], "SOURCED-THIRD-PARTY")
        self.assertIn("ServiceState", match[0]["claim"])

    def test_help_text_discloses_cache_targets(self) -> None:
        self.assertIn("ServiceState cache files are also deleted", SCRIPT)


if __name__ == "__main__":
    unittest.main()
