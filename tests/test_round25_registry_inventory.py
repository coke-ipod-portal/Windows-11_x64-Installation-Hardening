"""Round 25: registry inventory limit propagation (Autopilot hint probe).

Source-contract checks only (PowerShell 5.1 execution is UNEXECUTED in this sandbox).
A truncated value list must never be reported as proof that AutopilotDevicePrepHint is absent.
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


class AutopilotHintLimitContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")
        cls.body = function_body(cls.text, "Get-OfflineAutopilotInventory")

    def test_truncated_value_list_is_not_reported_as_absent(self) -> None:
        self.assertIn("absence not proven", self.body)
        self.assertIn("$hintStatus = 'LimitReached'", self.body)
        self.assertIn("$_.Status -eq 'LimitReached'", self.body)

    def test_hint_probe_still_stores_names_not_data(self) -> None:
        self.assertNotIn("ValueData", self.body)
        self.assertNotIn(".Data", self.body)

    def test_script_bom_and_lf_preserved(self) -> None:
        raw = SCRIPT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", raw)


if __name__ == "__main__":
    unittest.main()
