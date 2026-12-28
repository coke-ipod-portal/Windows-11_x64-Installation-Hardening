"""Amendment 006: the singular ntdll spelling is allowed only in comment lines;
the plural export is named as undocumented; no code calls either export."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
SINGULAR = "NtEnumerateSystemEnvironmentValueEx"
PLURAL = "NtEnumerateSystemEnvironmentValuesEx"


class Amendment006Naming(unittest.TestCase):
    def test_singular_only_on_comment_lines(self) -> None:
        for n, line in enumerate(SCRIPT.splitlines(), 1):
            if SINGULAR in line:
                self.assertTrue(line.lstrip().startswith("#"), f"line {n} is code: {line.strip()[:120]}")

    def test_plural_named_and_labelled_undocumented(self) -> None:
        self.assertIn(PLURAL, SCRIPT)
        self.assertIn("undocumented", SCRIPT.lower())

    def test_no_code_or_pinvoke_declares_either_export(self) -> None:
        # Existing ntdll import (NtDeleteKey, registry tree delete) is unrelated; only the enumeration exports are checked.
        self.assertIsNone(re.search(r"extern\s+\S+\s+NtEnumerateSystemEnvironmentValue", SCRIPT))
        for name in (SINGULAR, PLURAL):
            for line in SCRIPT.splitlines():
                if name in line and not line.lstrip().startswith("#"):
                    self.fail(f"{name} appears in code: {line.strip()[:120]}")


if __name__ == "__main__":
    unittest.main()
