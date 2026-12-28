"""Round 13 pin: a second run in the same PowerShell session must not re-declare firmware types.

Source contract only. Behaviour on Windows PowerShell 5.1 is UNEXECUTED here (human gate).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def _product_fn(name):
    # The payload here-string also contains copies of these functions; take the product copy,
    # which is the one that follows the product-scope anchor.
    anchor = SRC.index("$script:FirmwareDeleteApiLoaded = $false\n\n")
    start = SRC.index("function " + name + " {", anchor)
    end = SRC.index("\nfunction ", start + 10)
    return SRC[start:end]


class FirmwareTypeGuard(unittest.TestCase):
    def test_helper_exists_and_scans_loaded_assemblies(self):
        self.assertRegex(SRC, r"function Find-LoadedFirmwareType \{")
        self.assertIn("[AppDomain]::CurrentDomain.GetAssemblies()", SRC)
        self.assertIn("$asm.GetType($TypeName, $false)", SRC)

    def test_nvram_api_reuses_loaded_type_before_add_type(self):
        fn = _product_fn("Initialize-NvramApi")
        guard = fn.index("Find-LoadedFirmwareType -TypeName 'WimServicerFirmware'")
        add = fn.index("Add-Type -TypeDefinition")
        self.assertLess(guard, add)
        self.assertIn("GetMethod('GetFirmwareEnvironmentVariableEx')", fn)

    def test_delete_api_reuses_loaded_type_before_add_type(self):
        fn = _product_fn("Initialize-FirmwareDeleteApi")
        guard = fn.index("Find-LoadedFirmwareType -TypeName 'WimServicerFirmwareDelete'")
        add = fn.index("Add-Type -TypeDefinition")
        self.assertLess(guard, add)
        self.assertIn("GetMethod('SetFirmwareEnvironmentVariableEx')", fn)

    def test_no_write_api_is_added_by_this_change(self):
        # Host A-001 delete type plus the amendment 004 payload executor type; no third write declaration.
        self.assertEqual(len(re.findall(r"SetFirmwareEnvironmentVariableEx\(string", SRC)), 2)


if __name__ == "__main__":
    unittest.main()
