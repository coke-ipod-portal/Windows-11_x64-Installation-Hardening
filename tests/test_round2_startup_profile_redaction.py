"""Round 2 pin (F-R2-05): Get-OfflineStartupFolderInventory redacts profile names before returning.

Profile names are restricted identifiers. Records are written to the status log, so the
profile name and its path segment must not reach the output. Source contract only;
PowerShell 5.1 behaviour is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class StartupProfileRedaction(unittest.TestCase):
    def _fn(self):
        start = SRC.index("function Get-OfflineStartupFolderInventory {")
        end = SRC.index("\nfunction Test-OfflineHiveNamePresent", start)
        return SRC[start:end]

    def test_exit_redacts_profile_before_return(self):
        fn = self._fn()
        self.assertIn("Get-RedactedIdentifierValue -Value $profileName -Kind 'Id'", fn)
        self.assertIn("$record.Profile = $redactedProfile", fn)
        self.assertIn("return $redactedRecords.ToArray()", fn)
        self.assertNotIn("return $results.ToArray()", fn)

    def test_common_profile_label_is_not_redacted(self):
        self.assertIn("$profileName -ne 'Common'", self._fn())


if __name__ == "__main__":
    unittest.main()
