"""Stress round 1 (PS 5.1): ConvertTo-Json defaults to depth 2 on Windows PowerShell 5.1,
silently truncating nested objects. Every call site in the product must name -Depth
explicitly. Source-contract check only; runtime behaviour is UNEXECUTED here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class JsonDepthContract(unittest.TestCase):
    def test_every_convertto_json_names_depth(self) -> None:
        bad = []
        for n, line in enumerate(SCRIPT.splitlines(), 1):
            if line.lstrip().startswith("#") or "ConvertTo-Json" not in line:
                continue
            # a single-value string conversion (-InputObject ([string]...)) carries no nesting
            if "-InputObject ([string]" in line:
                continue
            if not re.search(r"ConvertTo-Json[^\n]*-Depth\s+\d+", line):
                bad.append(n)
        self.assertEqual(bad, [], f"ConvertTo-Json without -Depth at lines {bad}")

    def test_task_and_default_hive_log_lines_use_depth(self) -> None:
        self.assertIn("\"Task inventory record: \" + ($taskItem | ConvertTo-Json -Compress -Depth 4))", SCRIPT)
        self.assertIn("(not loaded or validated): \" + ($defaultHiveCandidate | ConvertTo-Json -Compress -Depth 4))", SCRIPT)


if __name__ == "__main__":
    unittest.main()
