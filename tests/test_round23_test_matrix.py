"""Round 23: test-matrix and T0 parse-screen contracts.

Static only. No PowerShell runtime is executed. The parse screen needs the optional
tree-sitter-powershell package; when it is absent the screen tests are skipped (UNEXECUTED),
never reported as passing.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import test_matrix as tm  # noqa: E402

try:
    import parse_screen as ps  # noqa: E402
    import tree_sitter_powershell  # noqa: F401,E402
    HAVE_T0 = True
except ImportError:
    ps = None
    HAVE_T0 = False


class TestMatrixContract(unittest.TestCase):
    def test_committed_matrix_is_current(self) -> None:
        data = tm.build()
        text = json.dumps(data, indent=2, sort_keys=True) + "\n"
        self.assertEqual((ROOT / "state" / "TEST_MATRIX.json").read_text(encoding="utf-8"), text)

    def test_every_switch_has_a_known_parameter_set(self) -> None:
        data = tm.build()
        for row in data["switches"]:
            self.assertNotEqual(row["parameter_sets"], ["(unknown)"], row["switch"])
            self.assertTrue(set(row["parameter_sets"]) <= {"OfflineImage", "OfflineRemediation", "SnapshotComparison", "VerificationEvidence"}, row["switch"])

    def test_counts_match_the_script(self) -> None:
        data = tm.build()
        self.assertEqual(data["summary"]["switch_count"], len(data["switches"]))
        self.assertEqual(data["summary"]["function_count"], len(data["functions"]))
        self.assertEqual(data["summary"]["exhaustive_switch_combinations"], 2 ** data["summary"]["switch_count"])
        self.assertFalse(data["summary"]["exhaustive_generated"])

    def test_runtime_rows_are_never_marked_executed(self) -> None:
        data = tm.build()
        self.assertTrue(all(r["runtime_status"] == "UNEXECUTED" for r in data["switches"] + data["functions"]))

    def test_duplicate_switch_is_rejected(self) -> None:
        block = tm.param_block(tm.SCRIPT.read_text(encoding="utf-8-sig"))
        dup = block.replace("[switch] $Backup,", "[switch] $Backup,\n    [switch] $Backup,", 1)
        with self.assertRaises(ValueError):
            tm.switches(dup)


@unittest.skipUnless(HAVE_T0, "tree-sitter-powershell not installed: T0 UNEXECUTED")
class TestParseScreen(unittest.TestCase):
    def test_script_has_no_new_error_nodes(self) -> None:
        found = ps.signatures(ps.SCRIPT.read_bytes())
        base = json.loads(ps.BASELINE.read_text(encoding="utf-8"))["signatures"]
        new = {k: v for k, v in found.items() if v > base.get(k, 0)}
        self.assertEqual(new, {})

    def test_negative_control_injected_break_is_detected(self) -> None:
        source = ps.SCRIPT.read_text(encoding="utf-8-sig")
        broken = source.replace("    $loaded = ConvertFrom-SnapshotDocument", "    $loaded = ConvertFrom-SnapshotDocument ((", 1)
        self.assertNotEqual(broken, source)
        found = ps.signatures(broken.encode("utf-8"))
        base = json.loads(ps.BASELINE.read_text(encoding="utf-8"))["signatures"]
        new = {k: v for k, v in found.items() if v > base.get(k, 0)}
        self.assertTrue(new, "the screen must flag an injected syntax break")


if __name__ == "__main__":
    unittest.main()
