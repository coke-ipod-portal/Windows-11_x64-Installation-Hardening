"""Round 22: the switch-matrix generator is derived from the script's own parameter block.

Checks parity with the script, the exhaustive-combination arithmetic, determinism of the
committed outputs, and that no planned case is recorded as executed. These are static
checks; they do not execute any case (UNEXECUTED under Windows PowerShell 5.1).
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import switch_matrix as sm  # noqa: E402


class SwitchMatrixContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = sm.SCRIPT.read_text(encoding="utf-8-sig")
        cls.names = sm.switches(cls.text)

    def test_switch_count_matches_declared_block(self) -> None:
        self.assertEqual(len(self.names), 50)
        self.assertEqual(len(set(self.names)), len(self.names))

    def test_exhaustive_space_is_reported_not_generated(self) -> None:
        summary, cases = sm.build(self.text)
        self.assertEqual(summary["exhaustive_combinations_2_pow_n"], 2 ** 50)
        self.assertFalse(summary["exhaustive_generated"])
        self.assertEqual(summary["planned_cases"], 1 + 50 + 1225)
        self.assertEqual(len(cases), summary["planned_cases"])

    def test_every_planned_case_is_unexecuted(self) -> None:
        _, cases = sm.build(self.text)
        self.assertTrue(all(c["status"] == "UNEXECUTED" for c in cases))
        summary, _ = sm.build(self.text)
        self.assertEqual(summary["executed_cases"], 0)

    def test_pair_cases_cover_every_pair_once(self) -> None:
        _, cases = sm.build(self.text)
        pairs = [tuple(c["arguments"]) for c in cases if c["kind"] == "pair-on"]
        self.assertEqual(len(pairs), len(set(pairs)))
        self.assertEqual(len(pairs), 50 * 49 // 2)

    def test_committed_outputs_are_current(self) -> None:
        summary_text, lines = sm.render(self.text)
        self.assertEqual((ROOT / "state" / "switch_matrix_summary.json").read_text(encoding="utf-8"), summary_text)
        self.assertEqual((ROOT / "state" / "switch_matrix_cases.jsonl").read_text(encoding="utf-8"), lines)
        summary = json.loads(summary_text)
        self.assertEqual(summary["script_sha256"], sm.hashlib.sha256(self.text.encode("utf-8")).hexdigest().upper())

    def test_duplicate_switch_is_rejected(self) -> None:
        synthetic = self.text.replace("[switch] $Backup,", "[switch] $Backup,\n    [switch] $Backup,", 1)
        with self.assertRaises(ValueError):
            sm.switches(synthetic)


if __name__ == "__main__":
    unittest.main()
