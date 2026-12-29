"""Round 28: static contract tests for tools/switch_matrix.py.

Static parameter-set classification only. Nothing here executes the script
under Windows PowerShell 5.1; every planned case is UNEXECUTED.
"""
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "switch_matrix.py"


def _load():
    spec = importlib.util.spec_from_file_location("switch_matrix", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SM = _load()


class SwitchMatrixContract(unittest.TestCase):
    def setUp(self):
        self.summary, self.records = SM.build()

    def test_top_level_switch_count_matches_declarations(self):
        # 50 top-level [switch] declarations (grep of the param block agrees).
        self.assertEqual(self.summary["top_level_switch_count"], 50)
        self.assertEqual(len(self.summary["switch_names"]), 50)

    def test_planned_cases_are_default_single_and_pair_only(self):
        n = 50
        self.assertEqual(self.summary["planned_default"], 1)
        self.assertEqual(self.summary["planned_single_on"], n)
        self.assertEqual(self.summary["planned_pair_on"], n * (n - 1) // 2)
        self.assertEqual(self.summary["planned_cases"], 1 + n + n * (n - 1) // 2)
        self.assertEqual(self.summary["planned_cases"], 1276)
        self.assertEqual(len(self.records), 1276)

    def test_exhaustive_space_counted_not_generated_and_nothing_executed(self):
        self.assertEqual(self.summary["exhaustive_combinations_2_pow_n"], 2 ** 50)
        self.assertFalse(self.summary["exhaustive_generated"])
        self.assertEqual(self.summary["executed_cases"], 0)
        self.assertTrue(all(r["execution_status"] == "UNEXECUTED" for r in self.records))

    def test_committed_outputs_match_regeneration(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), "--check"],
            capture_output=True, text=True, cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_negative_control_disjoint_parameter_sets_are_rejected(self):
        # Synthetic param block: two switches restricted to different parameter
        # sets must not be statically bindable together (set-conflict).
        text = (
            "[CmdletBinding(DefaultParameterSetName = 'A')]\nparam(\n"
            "    [Parameter(Mandatory = $false, ParameterSetName = 'A')]\n"
            "    [switch] $OnlyA,\n"
            "    [Parameter(Mandatory = $false, ParameterSetName = 'B')]\n"
            "    [switch] $OnlyB,\n"
            "    [switch] $AnySet\n)\n"
        )
        default_set, params = SM.parse_param_block(text)
        self.assertEqual(default_set, "A")
        by = {p["name"]: p for p in SM.switches_of(params)}
        self.assertEqual(sorted(by), ["AnySet", "OnlyA", "OnlyB"])
        all_sets = SM.parameter_sets_of(params)
        self.assertEqual(SM.admitted_sets([by["OnlyA"], by["OnlyB"]], all_sets), [])
        self.assertEqual(SM.admitted_sets([by["OnlyA"], by["AnySet"]], all_sets), ["A"])


if __name__ == "__main__":
    unittest.main()
