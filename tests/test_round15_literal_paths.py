"""Stress round 6b (PS 5.1): every path-accepting cmdlet call in the product must use
-LiteralPath, so that bracket or wildcard characters in a path are never interpreted.
Help text is excluded. Source-contract only; runtime behaviour is UNEXECUTED here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
CMDLETS = ("Remove-Item", "Get-Item", "Get-ChildItem", "Get-Content", "Resolve-Path", "Get-Acl")


class LiteralPathContract(unittest.TestCase):
    def test_path_cmdlets_use_literal_path(self) -> None:
        bad = []
        for n, line in enumerate(SCRIPT.splitlines(), 1):
            if line.lstrip().startswith("#") or "HelpMessage" in line:
                continue
            code = re.sub(r"'[^']*'", "''", line)  # ignore cmdlet names inside single-quoted messages
            for c in CMDLETS:
                if re.search(r"\b" + c + r"\b", code) and "-LiteralPath" not in code:
                    bad.append((n, c))
        self.assertEqual(bad, [], f"path cmdlets without -LiteralPath: {bad}")


if __name__ == "__main__":
    unittest.main()
