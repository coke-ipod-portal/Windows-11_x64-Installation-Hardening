"""Spec amendment 003 pin (F-R2-06): the first-boot payload's bcdedit step is bounded on the non-audit path.

Start-Process -Wait has no timeout. The step must use WaitForExit(ms), kill on timeout, and report 'timeout'.
Source contract only; PowerShell 5.1 behaviour is UNEXECUTED here (human gate).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


class BcdeditBoundedWait(unittest.TestCase):
    def _fn(self):
        start = SRC.index("function Invoke-BcdEditEnumStep {")
        end = SRC.index("\nfunction Invoke-PolicyVerifyStep {", start)
        return SRC[start:end]

    def test_no_start_process_wait_in_bcdedit_step(self):
        self.assertIsNone(re.search(r"Start-Process[^\n]*-Wait\b", self._fn()))

    def test_bounded_wait_kills_and_reports_timeout(self):
        fn = self._fn()
        self.assertIn("$proc.WaitForExit(60000)", fn)
        self.assertIn("$proc.Kill()", fn)
        self.assertIn("$exitCode = 'timeout'", fn)

    def test_no_start_process_wait_anywhere_in_product(self):
        self.assertIsNone(re.search(r"Start-Process[^\n]*-Wait\b", SRC))


if __name__ == "__main__":
    unittest.main()
