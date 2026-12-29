"""Round 24: Users-profile cap and machine-entry cap in Get-OfflineTokenBrokerInventory.

Source-contract checks (no PowerShell runtime is available here: UNEXECUTED). They assert the
overflow is observed and recorded as LimitReached rather than silently dropped, and that the
machine-path count above the cap is not reported as a complete Present count.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"


def function_body(text: str, name: str) -> str:
    start = text.index("function " + name + " {")
    depth = 0
    for k in range(text.index("{", start), len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[start:k + 1]
    raise ValueError(name)


class TokenBrokerLimitContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")
        cls.body = function_body(cls.text, "Get-OfflineTokenBrokerInventory")

    def test_profile_overflow_is_requested_and_recorded(self) -> None:
        self.assertIn("Select-Object -First ($MaximumProfiles + 1)", self.body)
        self.assertIn("if ($allProfiles.Count -gt $MaximumProfiles)", self.body)
        self.assertIn("Stopped after $MaximumProfiles profile directories", self.body)

    def test_machine_count_above_cap_is_a_limit(self) -> None:
        self.assertIn("if ($machineChildren.Count -gt $MaximumEntries)", self.body)
        self.assertIn("remaining entries were not counted", self.body)

    def test_token_contents_are_never_read(self) -> None:
        for forbidden in ("Get-Content", "ReadAllBytes", "ReadAllText", "Copy-Item", "Get-FileHash"):
            self.assertNotIn(forbidden, self.body, forbidden)

    def test_script_encoding_unchanged(self) -> None:
        raw = SCRIPT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", raw)


if __name__ == "__main__":
    unittest.main()
