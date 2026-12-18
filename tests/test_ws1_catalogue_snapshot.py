"""Portable contracts for an explicit, immutable WS1 catalogue snapshot."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.7.0.ps1"


def body(source, name, next_name):
    start = source.find(f"function {name} {{")
    end = source.find(f"\nfunction {next_name} {{", start)
    return source[start:end] if start >= 0 and end > start else ""


def param_stanza(source, name):
    start = source.find("param(\n")
    end = source.find("\n)\n\nSet-StrictMode -Version Latest", start)
    if start < 0 or end < 0:
        return ""
    for stanza in re.split(r",\n\n", source[start + len("param(\n"):end]):
        if re.search(r"\$" + re.escape(name) + r"\s*(?:=[^\n]*)?\s*$", stanza.strip(), re.M):
            return stanza
    return ""


def snapshot_wiring(source):
    main = source.split("# Main\n", 1)[-1]
    capture = "$script:CatalogueSnapshot = Read-OfflineCatalogueSnapshot -Path $CataloguePath"
    call = "@(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)"
    return (main.count(capture) == 1 and main.count(call) == 2
            and main.index(capture) < main.index(call) < main.rindex(call)
            and "catalogue_path            = $catPath" in main
            and "catalogue_sha256          = $catHash" in main
            and "catalogue_schema_version  = $catSchema" in main
            and "Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'" not in main)


class CatalogueSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_catalogue_parameter_is_offline_only_and_ws2_refuses_it(self):
        stanza = param_stanza(self.source, "CataloguePath")
        self.assertIn("ParameterSetName = 'OfflineImage'", stanza)
        self.assertNotIn("ParameterSetName = 'LiveRemediation'", stanza)
        self.assertIn("[Alias('CatalogPath')]", stanza)
        refusal = body(self.source, "Assert-NotWs1Parameters", "Assert-NotMountedImagePath")
        self.assertIn("'CataloguePath'", refusal)
        self.assertIn("'CatalogPath'", refusal)
        damaged = self.source.replace("'CataloguePath', 'CatalogPath'", "'RemovedCataloguePath'", 1)
        self.assertNotEqual(damaged, self.source)
        self.assertNotIn("'CataloguePath'", body(damaged, "Assert-NotWs1Parameters", "Assert-NotMountedImagePath"))

    def test_snapshot_reads_hashes_and_parses_the_same_bytes(self):
        helper = body(self.source, "Read-OfflineCatalogueSnapshot", "Get-PolicyCatalog")
        for marker in (
            "Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'",
            "Get-FileSystemProviderPath -Path $catalogueFile",
            "$catalogueFile = [System.IO.Path]::GetFullPath($catalogueFile)",
            "Assert-NoReparsePointPath -Path $catalogueFile -Label 'CataloguePath'",
            "Test-Path -LiteralPath $catalogueFile -PathType Leaf",
            "$bytes = [System.IO.File]::ReadAllBytes($catalogueFile)",
            "$digest = $sha.ComputeHash($bytes)",
            "$text = $utf8.GetString($bytes, $offset, $bytes.Length - $offset)",
            "CataloguePath must not contain only whitespace",
            "$trimmedText[0] -ne",
            "$catalogueJson = $text | ConvertFrom-Json -ErrorAction Stop",
            "Document = $catalogueJson",
            "Sha256 = $hash",
        ):
            self.assertIn(marker, helper)
        self.assertNotIn("Get-Content", helper)
        damaged = helper.replace("$digest = $sha.ComputeHash($bytes)", "$digest = $sha.ComputeHash([byte[]]@())", 1)
        self.assertNotEqual(damaged, helper)
        self.assertNotIn("$digest = $sha.ComputeHash($bytes)", damaged)

    def test_plan_apply_and_manifest_share_the_captured_snapshot(self):
        self.assertTrue(snapshot_wiring(self.source))
        main = self.source.split("# Main\n", 1)[-1]
        for marker in ("$catPath = $script:CatalogueSnapshot.Path", "$catHash = $script:CatalogueSnapshot.Sha256", "$catSchema = $script:CatalogueSnapshot.SchemaVersion"):
            self.assertIn(marker, main)
        loader = body(self.source, "Get-PolicyCatalog", "New-HardeningRunId")
        self.assertIn("$catalogueFile = $Snapshot.Path", loader)
        self.assertIn("$catalogueJson = $Snapshot.Document", loader)
        fallback = "$Snapshot = $script:CatalogueSnapshot"
        self.assertIn(fallback, loader)
        self.assertNotIn(fallback, loader.replace(fallback, "$Snapshot = $null", 1))
        self.assertIn("is missing 'settings'", loader)
        self.assertIn("declares a non-integer schema_version", loader)
        self.assertIn("'settings' must be an array", loader)
        assignment = "$script:CatalogueSelectedCount = $catalog.Count"
        self.assertNotIn("$script:CatalogueSelectedCount = 0", loader)
        self.assertIn(assignment, loader)
        self.assertGreater(loader.index(assignment), loader.index("foreach ($effectiveRow in $catalog)"))
        damaged = self.source.replace("@(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)", "@(Get-PolicyCatalog)", 1)
        self.assertNotEqual(damaged, self.source)
        self.assertFalse(snapshot_wiring(damaged))
        damaged_count = loader.replace(assignment, "$script:CatalogueSelectedCount = 0", 1)
        self.assertNotEqual(damaged_count, loader)
        self.assertNotIn(assignment, damaged_count)

    def test_windows_mocked_snapshot_and_context_negative_controls_are_authored(self):
        pester = (ROOT / "tests/WIM-Servicer.DotSource.Tests.ps1").read_text(encoding="utf-8-sig")
        for marker in ("CATALOGUE_SNAPSHOT_MOCK_OK", "$default = Read-OfflineCatalogueSnapshot", "Get-PolicyCatalog -Snapshot $snapshot", "CataloguePath must name a .json file", "CataloguePath must not contain only whitespace", "A top-level array was accepted", "Offline-policy catalogue not found", "A directory named .json was accepted", "A catalogue object without settings", "declares schema_version 2", "A string schema_version was accepted", "A non-array settings member was accepted", "A reparse-point catalogue leaf was not refused", "$script:CatalogueSelectedCount -ne $first.Count", "$script:CatalogueSelectedCount -ne $second.Count", "Implicit catalogue load did not reuse the captured snapshot", "WS2 refuses WS1 parameter '-CataloguePath'"):
            self.assertTrue(marker in pester, marker)
        self.assertTrue("-Phase Inventory -CataloguePath" in pester or "'-Phase', 'Inventory', '-CataloguePath'" in pester)
        harness = (ROOT / "tests/preview-powershell51.ps1").read_text(encoding="utf-8-sig")
        for marker in ("CataloguePath = $catalogueCopy", "catalogue_path", "catalogue_sha256", "catalogue_schema_version", "Catalogue preview accepted the custom path and hash without output.", "Catalogue reparse ancestor refused without modifying the target.", "Custom catalogue after manifest run"):
            self.assertTrue(marker in harness, marker)


if __name__ == "__main__":
    unittest.main()
