"""Round 12 regression pin for F-R1-01 (post-commit mount-state read).

Static source checks only. Execution on Windows PowerShell 5.1 is UNEXECUTED
here; the runtime behaviour requires a physical Windows 11 test (human gate).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _block(start_marker: str, end_marker: str) -> str:
    start = SRC.index(start_marker)
    end = SRC.index(end_marker, start)
    return SRC[start:end]


class CommitPostcheckContract(unittest.TestCase):
    def setUp(self):
        self.region = _block("# F-R1-01: a failed post-unmount read", "    finally {\n        if ($script:SystemHiveLoaded)")

    def test_post_unmount_read_is_guarded_by_try(self):
        self.assertIn("try { $mountStillListed = (Get-DismMountedImageInfoText)", self.region)
        self.assertIn("catch { $mountStateError = $_.Exception.Message }", self.region)

    def test_unknown_state_is_journaled_not_thrown_early(self):
        self.assertIn("-Observed 'MountStateUnknown'", self.region)
        # The fail-closed throw for a confirmed residue must stay.
        self.assertIn("DISM still lists '$mountPath' after unmount", self.region)

    def test_unknown_state_throws_only_after_record_publication(self):
        apply_pub = SRC.index("Operation 'PublishTransactionRecord' -RecordType 'PostconditionVerified'")
        throw_at = SRC.index("could not be verified after unmount", apply_pub)
        self.assertGreater(throw_at, apply_pub)
        self.assertLess(throw_at, SRC.index("    finally {", throw_at))

    def test_unknown_state_error_carries_a_recognised_marker(self):
        block = _block("if ($mountStateUnknown) {", "    finally {")
        self.assertRegex(block, r"\(\$unknownMarker\)\"")
        for marker in ("ApplyFailed", "RollbackFailed", "PhaseGate"):
            self.assertIn(marker, block)
            self.assertIn(marker, SRC)

    def test_mount_directory_not_removed_when_state_unknown(self):
        self.assertRegex(SRC, r"-not \$mountResidue -and -not \$mountStateUnknown -and \(Test-Path")

    def test_unknown_state_message_is_true_for_every_phase(self):
        block = _block("if ($mountStateUnknown) {", "    finally {")
        self.assertNotIn("record was published", block)


if __name__ == "__main__":
    unittest.main()
