"""Round 2 pin: Get-OfflineHostsFileInventory must read the hosts file to completion.

FileStream.Read may return fewer bytes than requested, so a single call can hide a
watched hostname. Source contract only; PowerShell 5.1 behaviour is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class HostsFileFullRead(unittest.TestCase):
    def _fn(self):
        start = SRC.index("function Get-OfflineHostsFileInventory {")
        end = SRC.index("\nfunction ", start + 10)
        return SRC[start:end]

    def test_read_loops_until_buffer_full_or_eof(self):
        fn = self._fn()
        self.assertIn("while ($read -lt 524288)", fn)
        self.assertIn("$stream.Read($buffer, $read, (524288 - $read))", fn)
        self.assertIn("if ($chunk -le 0) { break }", fn)

    def test_single_unlooped_read_is_gone(self):
        self.assertNotIn("$read = $stream.Read($buffer, 0, 524288)", self._fn())


if __name__ == "__main__":
    unittest.main()
