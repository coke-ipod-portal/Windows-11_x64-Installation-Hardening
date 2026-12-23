"""Contract tests for read-only golden vs captured image shape classification."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _extract_fn(text: str, name: str) -> str:
    lines = text.splitlines(keepends=True)
    header = re.compile(rf"^function {re.escape(name)} \{{")
    end = re.compile(r"^(?:function [A-Za-z0-9_-]+ \{|# Main\s*$)")
    capturing = False
    in_here = None
    out = []
    for line in lines:
        s = line.rstrip("\r\n")
        if in_here is not None:
            if capturing:
                out.append(line)
            if s == in_here:
                in_here = None
            continue
        if not capturing:
            if header.match(s):
                capturing = True
                out.append(line)
        else:
            if end.match(s):
                break
            out.append(line)
        if s.endswith("@'"):
            in_here = "'@"
        elif s.endswith('@"'):
            in_here = '"@'
    return "".join(out)


class TestImageShapeClassification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _read(PRODUCT)
        cls.fn = _extract_fn(cls.src, "Get-OfflineImageShapeClassification")
        cls.ws2 = _extract_fn(cls.src, "Invoke-WS2OfflineRemediation")
        cls.main = cls.src[cls.src.find("# Main\n"):]

    def test_classifier_exists_and_handles_golden_and_captured(self) -> None:
        self.assertTrue(self.fn, "Get-OfflineImageShapeClassification missing")
        for tok in (
            "'golden'",
            "'captured'",
            "'indeterminate'",
            "SignalCount",
            "Evidence",
            "Confidence",
            "ReadWarningCount",
            "enrollment-subkeys-present",
            "provisioning-package-present",
            "enterprisemgmt-task-present",
            "cdj-aad-subkeys-present",
            "workplacejoin-subkeys-present",
            "omadm-accounts-subkeys-present",
            "autopilot-settings-subkeys-present",
            "autopilot-esp-tracking-present",
            "autopilot-diagnostics-present",
            "autopilot-tsm-present",
            "cloud-domain-joininfo-present",
            "programdata-provisioning-package-present",
            "tokenbroker-surface-present",
            "mdm-eventlog-channel-present",
        ):
            with self.subTest(token=tok):
                self.assertIn(tok, self.fn)

    def test_classifier_is_read_only_and_emits_no_raw_identifiers(self) -> None:
        for forbidden_write in ("Set-ItemProperty", "New-ItemProperty", "Remove-Item", "reg.exe", "WriteAllText", "WriteAllBytes"):
            with self.subTest(forbidden=forbidden_write):
                self.assertNotIn(forbidden_write, self.fn)
        # Never calls Get-OfflineRegistryKeySnapshot (which reads value data).
        self.assertNotIn("Get-OfflineRegistryKeySnapshot", self.fn)
        self.assertIn("PSObject.Properties", self.fn)

    def test_read_warning_downgrades_confidence_on_golden(self) -> None:
        # Negative control against overclaiming absence when a surface failed to read.
        self.assertIn("'low-read-warnings'", self.fn)
        self.assertIn("'no-indicators-found'", self.fn)
        self.assertIn("'ReadError'", self.fn)
        self.assertIn("'EnumerationError'", self.fn)

    def test_wired_into_both_ws1_and_ws2(self) -> None:
        self.assertIn("Get-OfflineImageShapeClassification", self.main)
        self.assertIn("image_shape", self.main)
        self.assertIn("Get-OfflineImageShapeClassification", self.ws2)
        self.assertIn("'ImageShape'", self.ws2)
        self.assertIn("image shape=$($imageShape.Shape)", self.ws2)

    def test_ps51_bom_and_lf_only(self) -> None:
        raw = PRODUCT.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM missing")
        self.assertNotIn(b"\r", raw, "CR byte found in LF-only script")


if __name__ == "__main__":
    unittest.main()
