"""Stress round 1 (WS2 output path safety): a path directly under a drive root that holds
Windows\\System32 must be refused unless that root is the live system drive. The previous
loop broke at the drive root before checking it. Source-contract check only; runtime is
UNEXECUTED here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _fn(name: str) -> str:
    m = re.search(r"^function " + re.escape(name) + r" \{(.*?)^\}", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


class MountRootContract(unittest.TestCase):
    def test_root_is_checked_before_any_break(self) -> None:
        body = _fn("Assert-NotMountedImagePath")
        self.assertIn("Windows\\System32", body)
        self.assertIn("$isLiveSystemRoot", body)
        self.assertNotIn("-and -not [string]::Equals($full, $pathRoot", body)

    def test_live_system_root_is_the_only_exemption(self) -> None:
        body = _fn("Assert-NotMountedImagePath")
        self.assertIn("GetFolderPath('Windows')", body)
        self.assertIn("if (-not $isLiveSystemRoot) { throw", body)


if __name__ == "__main__":
    unittest.main()
