"""Round 13 pin: Mount-OfflineHive rejects an unexpected hive name before reg.exe LOAD runs.

Source contract only. Behaviour on Windows PowerShell 5.1 is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class HiveNameOrder(unittest.TestCase):
    def test_name_check_precedes_load(self):
        start = SRC.index("function Mount-OfflineHive {")
        end = SRC.index("\nfunction ", start + 10)
        fn = SRC[start:end]
        check = fn.index("-notin @($script:SystemHiveName, $script:SoftwareHiveName, $script:DefaultUserHiveName)")
        load = fn.index("@('LOAD', ")
        self.assertLess(check, load)

    def test_default_user_flag_is_initialised(self):
        self.assertIn("$script:DefaultUserHiveLoaded = $false", SRC)


if __name__ == "__main__":
    unittest.main()
