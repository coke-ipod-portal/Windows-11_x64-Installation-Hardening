"""Round 13 pin (F-R2-03): Remove-OfflineRegistrySubtree refuses KeyPath values that would resolve to the hive root.

Source contract only. Behaviour on Windows PowerShell 5.1 is UNEXECUTED here (human gate).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class SubtreeDeleteGuard(unittest.TestCase):
    def _fn(self):
        start = SRC.index("function Remove-OfflineRegistrySubtree {")
        end = SRC.index("\nfunction ", start + 10)
        return SRC[start:end]

    def test_guard_precedes_shouldprocess_and_delete(self):
        fn = self._fn()
        guard = fn.index("F-R2-03")
        should = fn.index("ShouldProcess(")
        delete = fn.index("[WimServicerHiveDelete]::DeleteTree(")
        self.assertLess(guard, should)
        self.assertLess(should, delete)

    def test_guard_rejects_empty_and_separator_anchored_paths(self):
        fn = self._fn()
        self.assertIn("[string]::IsNullOrWhiteSpace($KeyPath)", fn)
        self.assertIn("$KeyPath.StartsWith('\\')", fn)
        self.assertIn("$KeyPath.EndsWith('\\')", fn)
        self.assertIn("$KeyPath.Contains('\\\\')", fn)


if __name__ == "__main__":
    unittest.main()
