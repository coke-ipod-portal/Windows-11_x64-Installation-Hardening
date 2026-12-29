"""Stress round 1 (egress block list): Test-EgressBlockAddress accepted IPv6 literals with
too many groups or empty or over-wide groups, which would be emitted as RA6= firewall
literals that BFE rejects at runtime. The IPv6 branch now checks the group count (7 with
'::', 8 without) and that each explicit group is 1 to 4 hex digits. Source-contract check;
the Pester cases run on CI (PS 5.1). Runtime behaviour is UNEXECUTED here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
PESTER = (ROOT / "tests" / "WS2.Remediation.Tests.ps1").read_text(encoding="utf-8-sig")


def _fn(name: str) -> str:
    m = re.search(r"^function " + re.escape(name) + r" \{(.*?)^\}", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


class Ipv6GroupContract(unittest.TestCase):
    def test_group_count_and_width_are_checked(self) -> None:
        body = _fn("Test-EgressBlockAddress")
        self.assertIn("if ($groups.Count -gt 7) { return $false }", body)
        self.assertIn("if ($groups.Count -ne 8) { return $false }", body)
        self.assertIn("'^[0-9A-Fa-f]{1,4}$'", body)

    def test_pester_pins_malformed_and_valid_literals(self) -> None:
        self.assertIn("refuses malformed IPv6 literals (group count, group width, stray colons)", PESTER)


if __name__ == "__main__":
    unittest.main()
