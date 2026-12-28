"""Round 2 pin (F-R2-10): -EgressBlockListPath is scoped to the two sets that consume it.

Before this fix the parameter had no ParameterSetName, so it bound silently in the read-only
VerificationEvidence and SnapshotComparison sets and was ignored. Source contract only;
PowerShell 5.1 binding behaviour is UNEXECUTED here (human gate).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")


def param_attributes_for(name):
    lines = SRC.split("\n")
    start = lines.index("param(")
    attrs = []
    for line in lines[start + 1:]:
        s = line.strip()
        if s.startswith("[Parameter"):
            attrs.append(s)
        m = re.match(r"\[(?:switch|string|int|string\[\]|object\[\]|bool)\]\s*\$(\w+)", s)
        if m:
            if m.group(1) == name:
                return attrs
            attrs = []
    raise AssertionError(name + " not found")


class ParameterSetScope(unittest.TestCase):
    def test_egress_block_list_is_bound_only_to_remediation_and_image_sets(self):
        attrs = param_attributes_for("EgressBlockListPath")
        sets = sorted(set(re.findall(r"ParameterSetName = '(\w+)'", " ".join(attrs))))
        self.assertEqual(sets, ["OfflineImage", "OfflineRemediation"])

    def test_log_path_remains_shared_by_design(self):
        # F-R2 review: the earlier version compared a list with its own filter and could never fail.
        attrs = param_attributes_for("LogPath")
        self.assertGreater(len(attrs), 0, "LogPath must carry at least one [Parameter] attribute")
        self.assertFalse(any("ParameterSetName" in a for a in attrs), attrs)


if __name__ == "__main__":
    unittest.main()
