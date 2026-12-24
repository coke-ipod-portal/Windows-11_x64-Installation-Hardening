"""Round 9 (R-1): Invoke-NativeCommand must clear $global:LASTEXITCODE before the
native call, so a process that fails to start cannot inherit a stale exit code.

Source-contract tests only. The PowerShell 5.1 behaviour is UNEXECUTED in this
sandbox; it is recorded as a human/CI gate in docs/stress-test-round9.md.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
START = "function Invoke-NativeCommand {"
END = "function Get-DismAppxPackageName {"
RESET = "$global:LASTEXITCODE = $null"
INVOKE = "& $FilePath @ArgumentList 2>&1 | Tee-Object"
NULL_GUARD = "if ($null -eq $code) { throw"


def function_body(text: str) -> str:
    start = text.index(START)
    return text[start: text.index(END, start)]


def check_reset_before_invoke(body: str) -> list[str]:
    """Return a list of contract violations for one function body."""
    problems = []
    if body.count(RESET) != 1:
        problems.append("reset count != 1")
    if body.count(INVOKE) != 1:
        problems.append("invoke count != 1")
    if RESET in body and INVOKE in body and body.index(RESET) > body.index(INVOKE):
        problems.append("reset after invoke")
    if NULL_GUARD not in body:
        problems.append("null guard missing")
    return problems


class NativeExitCodeReset(unittest.TestCase):
    def setUp(self):
        self.text = PRODUCT.read_bytes().decode("utf-8-sig")

    def test_product_resets_exit_code_before_native_call(self):
        self.assertEqual(check_reset_before_invoke(function_body(self.text)), [])

    def test_reset_precedes_invoke_in_source_order(self):
        body = function_body(self.text)
        self.assertLess(body.index(RESET), body.index(INVOKE))

    def test_negative_control_missing_reset_is_rejected(self):
        body = function_body(self.text).replace(RESET, "")
        self.assertIn("reset count != 1", check_reset_before_invoke(body))

    def test_negative_control_reset_after_invoke_is_rejected(self):
        # Move the reset line to just after the invoke line.
        body = function_body(self.text).replace(RESET + "\n", "", 1)
        line_end = body.index("\n", body.index(INVOKE)) + 1
        bad = body[:line_end] + "        " + RESET + "\n" + body[line_end:]
        self.assertIn("reset after invoke", check_reset_before_invoke(bad))

    def test_negative_control_missing_null_guard_is_rejected(self):
        body = function_body(self.text).replace(NULL_GUARD, "if ($false) { throw")
        self.assertIn("null guard missing", check_reset_before_invoke(body))


if __name__ == "__main__":
    unittest.main()
