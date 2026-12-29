"""Round 26: Services subkey cap on the offline inventory path.

Source-contract checks only (PowerShell 5.1 execution is UNEXECUTED in this sandbox).
The offline reader must allow the 2048-service cap plus one probe row, otherwise every
typical device reports LimitReached for the Services key.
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


class ServicesCapContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8-sig")

    def test_services_key_gets_probe_cap_on_offline_path(self) -> None:
        self.assertIn(r"if ($KeyPath -match '^ControlSet\d{3}\\Services$') { $MaximumSubKeys = 2049 }", self.text)

    def test_probe_cap_matches_service_inventory_limit(self) -> None:
        self.assertIn("[ValidateRange(1, 8192)][int] $MaximumServices = 2048", self.text)
        self.assertIn("$MaximumSubKeys = 2049", self.text)

    def test_script_bom_and_lf_preserved(self) -> None:
        raw = SCRIPT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", raw)



class EnrollmentStateIncompleteContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.body = function_body(SCRIPT.read_text(encoding="utf-8-sig"), "Get-OfflineEnrollmentStateInventory")

    def test_incomplete_entry_is_failed_not_clean(self) -> None:
        self.assertIn("$entryIncomplete = @($valueRecords | Where-Object", self.body)
        self.assertIn("if ($entryIncomplete) { $entriesFailed++; continue }", self.body)
        # The failure must still make the detection Partial.
        self.assertIn("if ($entriesFailed -gt 0) {\n        $detectionStatus = 'Partial'", self.body)


class HostsFileContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.body = function_body(SCRIPT.read_text(encoding="utf-8-sig"), "Get-OfflineHostsFileInventory")

    def test_truncated_unflagged_host_is_not_absent(self) -> None:
        self.assertIn("if ($truncated -and $flagged -eq 0) { $rowStatus = 'LimitReached'", self.body)
        self.assertIn("absence not proven", self.body)

    def test_utf16_hosts_file_is_searched(self) -> None:
        self.assertIn("$flatText = $text.Replace([string][char]0, '')", self.body)
        self.assertIn("$flatText.IndexOf($watchedHost", self.body)


if __name__ == "__main__":
    unittest.main()
