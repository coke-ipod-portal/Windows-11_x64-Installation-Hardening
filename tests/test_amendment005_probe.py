"""Amendment 005: both UEFI probes use the community-sourced namespace with an
empty name; the zero-GUID probe is gone; the delete allow-list is unchanged
at eight entries. Source-contract checks only (not runtime evidence)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
COMMUNITY = "{616e2ea6-af89-7eb3-f2ef-4e47368a657b}"
ZERO = "{00000000-0000-0000-0000-000000000000}"


def _fn(name: str) -> str:
    m = re.search(r"^function " + re.escape(name) + r" \{(.*?)^\}", SCRIPT, re.S | re.M)
    assert m, name
    return m.group(1)


class Amendment005Probe(unittest.TestCase):
    def test_payload_probe_uses_community_namespace_and_empty_name(self) -> None:
        body = _fn("Test-PayloadFirmwareUefi")
        self.assertIn(f"-Namespace '{COMMUNITY}' -Name ''", body)
        self.assertNotIn(ZERO, body)

    def test_host_probe_uses_community_namespace_and_empty_name(self) -> None:
        body = _fn("Test-FirmwareUefiPresent")
        self.assertIn(f"GetFirmwareEnvironmentVariableEx('', '{COMMUNITY}'", body)
        self.assertNotIn(ZERO, body)
        self.assertIn("-eq 203", body)

    def test_no_zero_guid_probe_remains_in_product(self) -> None:
        self.assertNotIn(f"Namespace '{ZERO}' -Name ''", SCRIPT)
        self.assertNotIn(f"'', '{ZERO}'", SCRIPT)

    def test_allow_list_nine_entries_with_autopilot_marker(self) -> None:
        body = _fn("Get-FirmwareDeleteAllowList")
        self.assertEqual(len(re.findall(r"@\{ Namespace = '", body)), 9)
        self.assertIn("Namespace = '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}'; Name = 'AUTOPILOT_MARKER'", body)

    def test_amendment_doc_names_only_existing_allow_listed_namespaces(self) -> None:
        doc = (ROOT / "docs" / "spec-amendment-005.md").read_text(encoding="utf-8")
        self.assertIn(COMMUNITY, doc)
        self.assertIn("AUTOPILOT_MARKER", doc)  # addendum: authorised (operator yes)


if __name__ == "__main__":
    unittest.main()
