"""Round 2 pin (F-R2-11, operator decision): -KitchenSink always forces the backup.

Explicit -Backup:$false with -KitchenSink is refused; KitchenSink sets Backup unconditionally,
including with -Discard. Source contract only; PowerShell 5.1 behaviour is UNEXECUTED here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class KitchenSinkBackup(unittest.TestCase):
    def test_explicit_backup_false_is_refused_with_kitchensink(self):
        i = SRC.index("if ($PSBoundParameters.ContainsKey('Backup') -and -not $Backup)")
        self.assertIn("Refused: -KitchenSink always creates the .bak backup", SRC[i:i + 300])

    def test_kitchensink_forces_backup_unconditionally(self):
        block_start = SRC.index("if ($KitchenSink) {")
        window = SRC[block_start:block_start + 1200]
        self.assertIn("        $Backup = $true\n", window)
        self.assertNotIn("if (-not $PSBoundParameters.ContainsKey('Backup')) { $Backup = $true }", window)


if __name__ == "__main__":
    unittest.main()
