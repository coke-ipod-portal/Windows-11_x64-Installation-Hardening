"""Source and data contracts for the read-only class sweep (spec 11-12, 14.3).

Runtime behaviour is exercised by tests/WS2.ClassSweep.Tests.ps1 (fake registry)
and tests/ws2-transaction-e2e.ps1 (mounted synthetic image) on Windows CI.
"""
import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PRODUCT = (REPO / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8-sig")
REGISTRY = json.loads((REPO / "catalog" / "classes.json").read_text(encoding="utf-8"))["classes"]
PROBES = json.loads((REPO / "catalog" / "probes.json").read_text(encoding="utf-8"))["classes"]

# Anything here would turn the sweep into a writer.
WRITERS = (
    "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "New-Item ", "Remove-Item", "Set-Content",
    "Add-Content", "Out-File", "WriteAllText", "WriteAllBytes", "CreateNew", "SetValue(", "CreateSubKey(",
    "DeleteSubKey", "DeleteValue(", "SetAccessControl", "Mount-OfflineHive", "Dismount-OfflineHive",
    "/Mount-Image", "/Unmount-Image", "/Add-", "/Remove-", "/Disable-", "/Enable-", "$script:RegExe",
)


def function_text(name):
    start = re.search(rf"(?m)^function {re.escape(name)} \{{", PRODUCT)
    assert start, name
    end = re.search(r"(?m)^\}", PRODUCT[start.end():])
    return PRODUCT[start.start(): start.end() + end.end()]


def sweep_block():
    return PRODUCT[PRODUCT.index("function Read-ClassProbeCatalog"): PRODUCT.index("function Invoke-WS2OfflineRemediation")]


class ProbeMapContract(unittest.TestCase):
    def test_every_declared_locator_has_probes_or_a_reason(self):
        self.assertEqual([c["Id"] for c in PROBES], [c["Id"] for c in REGISTRY])
        for row, entry in zip(REGISTRY, PROBES):
            self.assertEqual([x["Locator"] for x in entry["Locators"]], row["Locators"], row["Id"])
            for locator in entry["Locators"]:
                self.assertNotEqual("Probes" in locator, "Gap" in locator, f"{row['Id']}: {locator['Locator']}")

    def test_engine_handles_every_probe_kind_and_setting(self):
        engine = sweep_block()
        probes = [p for c in PROBES for loc in c["Locators"] for p in loc.get("Probes", [])]
        for kind in {p["Kind"] for p in probes}:
            self.assertIn(f"'{kind}'", engine, kind)
        for setting in {key for p in probes for key in p} - {"Kind"}:
            self.assertRegex(engine, rf"Get-SweepSetting \$[Pp]robe '{setting}'|\$[Pp]robe\.{setting}\b", setting)

    def test_no_probe_reads_a_hive_that_is_not_loaded(self):
        hives = {p.get("Hive", "SOFTWARE") for c in PROBES for loc in c["Locators"] for p in loc.get("Probes", []) if "Key" in p}
        self.assertLessEqual(hives, {"SOFTWARE", "SYSTEM"})


class SweepSourceContract(unittest.TestCase):
    def test_the_sweep_never_writes(self):
        block = sweep_block()
        for token in WRITERS:
            self.assertNotIn(token, block, token)
        self.assertNotRegex(block, r"OpenSubKey\([^)]*\$true")

    def test_dism_listings_are_read_only_and_taken_before_the_hives_load(self):
        self.assertIn("foreach ($query in @('/Get-ProvisionedAppxPackages', '/Get-Features'))", function_text("Get-WS2ImageDismQuery"))
        owner = function_text("Invoke-WS2ImageTransaction")
        self.assertLess(owner.index("Get-WS2ImageDismQuery"), owner.index("Mount-OfflineHive -HiveName $script:SystemHiveName"))

    def test_inventory_hash_covers_members_and_coverage_but_no_observation_time(self):
        runner = function_text("Invoke-WS2OfflineRemediation")
        sweep_at = runner.index("Invoke-OfflineClassSweep")
        hash_at = runner.index("$invHash = Get-Sha256StringHex")
        self.assertLess(sweep_at, hash_at)
        self.assertIn("foreach ($part in @('Members', 'Relationships', 'Coverage', 'Summary', 'Termination'))", runner[:hash_at])
        self.assertIn('-NotePropertyName "Class$part"', runner[:hash_at])
        observed = runner.index("$observed = [System.DateTime]::UtcNow")
        self.assertGreater(observed, hash_at)

    def test_residual_reasons_are_codes_not_exception_text(self):
        # Residual reasons are hashed into the plan and shown in the report.
        self.assertNotRegex(sweep_block(), r"\$(reason|code) = \[string\]\$_\.Exception\.Message")
        self.assertIn("Problem = Get-SweepReasonCode -Message $_.Exception.Message", function_text("Get-SweepChildMap"))

    def test_only_positive_evidence_is_attributed(self):
        sweep = function_text("Invoke-OfflineClassSweep")
        self.assertNotIn("'unrelated'", sweep)
        values = set(re.findall(r"\.Attribution = '([a-z-]+)'", sweep))
        self.assertEqual(values, {"linked", "possibly-linked"})
        self.assertIn("Evidence = ''; ClassId = ''; MemberId = ''; Attribution = 'unknown'", function_text("Get-SweepRecord"))


if __name__ == "__main__":
    unittest.main()
