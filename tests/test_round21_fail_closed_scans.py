"""Round 21 (section review, fail-closed pre-delete scans).

The enrollment deep-link handler (ms-device-enrollment) is removed with a recursive
`reg.exe DELETE /f`. Its pre-delete snapshot walk previously ignored ReadError and
LimitReached records and stopped silently at its caps, so the prestate could be partial
while the delete still ran. The IME agent-directory walk stopped silently at 256
directories. Both must now refuse before any write. PowerShell is UNEXECUTED here: these
are source-contract checks; the runtime behaviour is an R7 physical-test gate.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _uri_block() -> str:
    a = SCRIPT.index("# Fail closed (amendment 007 review)")
    b = SCRIPT.index("            if (-not $uriPresent) {", a)
    return SCRIPT[a:b]


class UriHandlerScanFailsClosed(unittest.TestCase):
    def test_walk_no_longer_stops_silently_at_its_caps(self) -> None:
        blk = _uri_block()
        self.assertNotIn("$uriTree.Count -lt 256", blk)
        self.assertIn("walk cap reached with keys remaining", blk)

    def test_read_errors_and_limit_records_block(self) -> None:
        blk = _uri_block()
        self.assertGreaterEqual(blk.count("'ReadError' -or"), 2)
        self.assertGreaterEqual(blk.count("'LimitReached'"), 2)
        self.assertIn("child key inaccessible during pre-delete scan", blk)

    def test_refusal_happens_before_any_write(self) -> None:
        a = SCRIPT.index("if ($uriScanBlocked.Count -gt 0) {")
        delete = SCRIPT.index("'DELETE', \"HKLM\\$($script:SoftwareHiveName)\\$uriKeyPath\"", a)
        snap = SCRIPT.index("WriteAllText($uriPrestatePath", a)
        self.assertLess(a, snap)
        self.assertLess(snap, delete)
        self.assertIn("refusing to delete without a complete snapshot", SCRIPT[a:a + 600])


class ImeDirectoryWalkFailsClosed(unittest.TestCase):
    def test_directory_cap_blocks_instead_of_truncating(self) -> None:
        self.assertNotIn("if ($imeDirVisited -gt 256) { $imeFilesTruncated = $true; break }", SCRIPT)
        self.assertIn("snapshot walk visited-cap reached with directories remaining", SCRIPT)


if __name__ == "__main__":
    unittest.main()
