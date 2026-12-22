"""Portable contracts for WS1 preview's strict native-DISM boundary."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def index_body(source):
    start = source.find("function Resolve-ImageIndex {")
    end = source.find("\nfunction Get-ServicerFileHash", start)
    return source[start:end] if start >= 0 and end > start else ""


def preview_guard_is_valid(source):
    body = index_body(source)
    guard = "if ($WhatIfPreference) {"
    refusal = "if ($RequestedIndex -lt 1) { throw 'Preview requires -Index with a positive value; native DISM enumeration is suppressed.' }"
    native = "Get-ImageIndexList -WimPath $WimPath | Out-Host"
    preview_return = "return $RequestedIndex"
    if not all(marker in body for marker in (guard, refusal, native, preview_return)):
        return False
    preview_start = body.index(guard)
    native_start = body.index(native)
    preview = body[preview_start:native_start]
    return (preview.index(refusal) < preview.index(preview_return) < native_start - preview_start
            and "Invoke-NativeCommand" not in preview and "Read-Host" not in preview)


class Ws1PreviewNoNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_preview_returns_before_native_index_inspection(self):
        self.assertTrue(preview_guard_is_valid(self.source))
        self.assertIn("Test-ImageIndexValid -WimPath $WimPath -ImageIndex $RequestedIndex", index_body(self.source))
        damaged = self.source.replace("if ($WhatIfPreference) {\n        if ($RequestedIndex -lt 1)", "if ($false) {\n        if ($RequestedIndex -lt 1)", 1)
        self.assertNotEqual(damaged, self.source)
        self.assertFalse(preview_guard_is_valid(damaged))

    def test_preview_requires_explicit_index_and_documents_deferred_dism(self):
        body = index_body(self.source)
        self.assertIn("Preview requires -Index with a positive value", body)
        self.assertIn("native DISM index/metadata validation is deferred", body)
        main = self.source.split("# Main\n", 1)[1]
        self.assertIn("Preview: no native DISM command is invoked", main)
        self.assertIn("Resolve-ImageIndex -WimPath $ImageFile -RequestedIndex $Index -WhatIf:$WhatIfPreference", main)
        self.assertNotIn("Native DISM /Get-ImageInfo may write its default diagnostic log", main)
        harness = (ROOT / "tests/preview-powershell51.ps1").read_text(encoding="utf-8-sig")
        for marker in ("Get-NativeDismLogSnapshot", "Preview requires -Index with a positive value; native DISM enumeration is suppressed.", "Zero-index preview failed closed without native DISM", "Assert-NativeDismLogUnchanged -Before $nativeLogBefore -After $nativeLogAfter"):
            self.assertIn(marker, harness)
        damaged = body.replace("if ($RequestedIndex -lt 1)", "if ($false)", 1)
        self.assertNotEqual(damaged, body)
        self.assertNotIn("if ($RequestedIndex -lt 1)", damaged)

    def test_real_discard_fixture_invocations_supply_distinct_working_copies(self):
        harness = (ROOT / 'tests/preview-powershell51.ps1').read_text(encoding='utf-8-sig')
        blocks = re.findall(r'-Parameters \(\[ordered\]@\{(.*?)\}\)', harness, re.S)
        discard = [block for block in blocks if 'Discard = $true' in block]
        self.assertGreaterEqual(len(discard), 6)
        for block in discard:
            self.assertIn('WorkingCopyPath =', block)
        for name in ('mountGuardCopy', 'scratchGuardCopy', 'scratchCleanupCopy'):
            self.assertIn(f'WorkingCopyPath = ${name}', harness)
        paths = re.findall(r"\$(mountGuardCopy|scratchGuardCopy|scratchCleanupCopy) = Join-Path \$workRoot '([^']+)'", harness)
        self.assertEqual(len(paths), 3)
        self.assertEqual(len({path for _, path in paths}), 3)

    def test_windows_path_and_diagnostic_checks_tolerate_console_wrapping(self):
        harness = (ROOT / 'tests/preview-powershell51.ps1').read_text(encoding='utf-8-sig')
        for marker in (
            "ComparableOutput = ($output -replace '\\s+', ' ')",
            "GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)",
            "($Text -replace '\\s', '')",
            'Test-ServicerPathInOutput -Text $cataloguePreview.Output -Path $catalogueCopy',
            'Test-ServicerPathInOutput -Text $workingCopyPreview.Output -Path $workingCopyPath',
            'Test-ServicerPathEquals -Actual $envelope.image_file -Path $manifestWorkingCopyPath',
            'Test-ServicerPathEquals -Actual $envelope.catalogue_path -Path $catalogueCopy',
            '$envelope.image_file -cne $manifestCopyExpected',
            'foreach ($candidate in @($Path, (Get-ServicerExpectedPath -Path $Path)))',
            '(Test-Path -LiteralPath $mountGuardCopy)',
            'Get-FileHash -LiteralPath $scratchGuardCopy',
            'Get-FileHash -LiteralPath $scratchCleanupCopy',
        ):
            self.assertIn(marker, harness)
        damaged = harness.replace("ComparableOutput = ($output -replace '\\s+', ' ')", 'ComparableOutput = $output', 1)
        self.assertNotEqual(damaged, harness)
        self.assertNotIn("ComparableOutput = ($output -replace '\\s+', ' ')", damaged)


if __name__ == "__main__":
    unittest.main()
