"""Round 13 pin: deferral parameter bounds match the vendored ADMX (primary source in this repo)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
ADMX = (ROOT / "vendor/admx/staging_WindowsUpdate.admx.txt").read_text(encoding="utf-8", errors="replace")


class DeferRanges(unittest.TestCase):
    def _admx_bounds(self, value_name):
        m = re.search(r'valueName="%s" minValue="(\d+)" maxValue="(\d+)"' % value_name, ADMX)
        self.assertIsNotNone(m, value_name)
        return int(m.group(1)), int(m.group(2))

    def _param_range(self, name):
        m = re.search(r"\[ValidateRange\((\d+), (\d+)\)\]\s*\n\s*\[int\] \$%s\b" % name, SRC)
        self.assertIsNotNone(m, name)
        return int(m.group(1)), int(m.group(2))

    def test_feature_bounds_match_admx(self):
        self.assertEqual(self._param_range("DeferFeatureDays"), self._admx_bounds("DeferFeatureUpdatesPeriodInDays"))

    def test_quality_bounds_match_admx(self):
        self.assertEqual(self._param_range("DeferQualityDays"), self._admx_bounds("DeferQualityUpdatesPeriodInDays"))


if __name__ == "__main__":
    unittest.main()
