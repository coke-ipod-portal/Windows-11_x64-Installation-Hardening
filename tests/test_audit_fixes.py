"""Regression tests for confirmed audit fixes (items #4-#9 and parser negative control)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-0.4.0.ps1"
PARSE_WS2 = ROOT / "tests" / "parse-ws2-powershell51.ps1"


def _read_utf8(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _extract_top_level_fn(text: str, fn_name: str) -> str:
    lines = text.splitlines(keepends=True)
    header = re.compile(rf"^function {re.escape(fn_name)} \{{")
    end = re.compile(r"^(?:function [A-Za-z0-9_-]+ \{|# Main\s*$)")
    capturing = False
    in_here: str | None = None
    out: list[str] = []
    for line in lines:
        stripped = line.rstrip("\r\n")
        if in_here is not None:
            if capturing:
                out.append(line)
            if stripped == in_here:
                in_here = None
            continue
        if not capturing:
            if header.match(stripped):
                capturing = True
                out.append(line)
        else:
            if end.match(stripped):
                break
            out.append(line)
        if stripped.endswith("@'"):
            in_here = "'@"
        elif stripped.endswith('@"'):
            in_here = '"@'
    return "".join(out)


class TestAuditFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _read_utf8(PRODUCT)
        cls.main_at = cls.src.find("# Main\n")
        assert cls.main_at > 0

    def test_tier_b_params_scoped_to_offline_image_parameterset(self) -> None:
        param_block = self.src[: self.src.find("\n)\n\nSet-StrictMode -Version Latest")]
        for name in ("StageFirstBootPayload", "NvramMode", "StageFirstLogonTask"):
            with self.subTest(param=name):
                m = re.search(
                    rf"\[Parameter\([^\]]*ParameterSetName = 'OfflineImage'[^\]]*\)\]\s*(?:\[[^\]]+\]\s*)*\${name}\b",
                    param_block,
                )
                self.assertIsNotNone(m, f"${name} must declare ParameterSetName = 'OfflineImage'")

    def test_nested_ws2_emit_contract_and_risk_gate_wiring(self) -> None:
        fn = _extract_top_level_fn(self.src, "Invoke-Ws1NestedWs2Phases")
        self.assertNotIn("$emit.chain", fn)
        self.assertIn("$emit.SetupCompleteAction", fn)
        self.assertIn("Result -eq 'Declined'", fn)
        self.assertIn("Result -eq 'AlreadyStaged'", fn)
        self.assertIn("OfflineRecoverySourceAvailable", fn)
        self.assertIn("OfflineRecoverySourceAvailable = $nestedRecoveryOk", self.src[self.main_at :])

    def test_dismount_offline_hive_clears_loaded_flags(self) -> None:
        fn = _extract_top_level_fn(self.src, "Dismount-OfflineHive")
        self.assertEqual(fn.count("$script:SystemHiveLoaded = $false"), 2)
        self.assertEqual(fn.count("$script:SoftwareHiveLoaded = $false"), 2)
        self.assertEqual(fn.count("$script:DefaultUserHiveLoaded = $false"), 2)

    def test_ws2_offline_remediation_hardening(self) -> None:
        fn = _extract_top_level_fn(self.src, "Invoke-WS2OfflineRemediation")
        # No unguarded WriteAllText overwrites; uses CreateNew helper.
        self.assertNotIn("[System.IO.File]::WriteAllText(", fn)
        self.assertIn("[System.IO.FileMode]::CreateNew", fn)
        self.assertEqual(fn.count("Refusing to overwrite existing evidence file:"), 3)
        # ImageRoot normalized consistently with TrimEnd('\').
        self.assertIn("[System.IO.Path]::GetFullPath($ImageRoot).TrimEnd('\\')", fn)
        # Plan validation precedes hive mounting.
        plan_pos = fn.find("if ($actualPlanHash.ToLowerInvariant() -ne $PlanHash.ToLowerInvariant())")
        mount_pos = fn.find("Mount-OfflineHive -HiveName $script:SystemHiveName")
        self.assertGreater(plan_pos, 0)
        self.assertGreater(mount_pos, plan_pos, "PlanPath/PlanHash checks must run before Mount-OfflineHive")
        # Verify skips the 11 expensive inventories.
        self.assertIn("if ($Phase -in @('Inventory', 'Plan', 'Apply')) {", fn)
        # Apply counts only ShouldProcess-approved writes and records prior value snapshot.
        self.assertIn("$wroteCount++", fn)
        self.assertIn("wrote $wroteCount of $($results.Count)", fn)
        self.assertIn("BeforeKind = [string]$before.ActualKind", fn)
        # Function returns exit code instead of calling exit directly.
        self.assertIsNone(re.search(r"(?m)^\s*exit\b", fn))
        self.assertIn("return $phaseExitCode", fn)
        self.assertIn("$ws2Exit = Invoke-WS2OfflineRemediation -BoundParameters $offlineParameters @offlineParameters", self.src[self.main_at :])
        self.assertIn("exit ([int]$ws2Exit)", self.src[self.main_at :])

    def test_pe_header_reader_checks_stream_bounds(self) -> None:
        idx = self.src.find("$archStream.Position = 0x3C")
        window = self.src[max(0, idx - 260) : idx + 360]
        self.assertIn("$archStream.Length -lt 0x40", window)
        self.assertIn("$peOffset -gt ($archStream.Length - 6)", window)

    def test_manifest_phase_alignment_and_default_user_hive_flag(self) -> None:
        manifest_fn = _extract_top_level_fn(self.src, "Write-EvidenceManifest")
        self.assertIn("FirstBootStaging", manifest_fn)
        self.assertIn("-and -not $script:DefaultUserHiveLoaded)) `", self.src[self.main_at :])
        # Source recovery hash computed once and reused in finally.
        self.assertIn("$script:SourceRecoveryVerified = $nestedRecoveryOk", self.src[self.main_at :])
        self.assertIn("if ($null -ne $script:SourceRecoveryVerified)", self.src[self.main_at :])

    def test_nvram_cleanup_and_payload_self_cleanup_and_w3_report(self) -> None:
        fn = _extract_top_level_fn(self.src, "New-WimServicerFirstBootPayload")
        self.assertIn("if ($planned.Count -gt 0 -and $satisfied -eq 0) { $nvramStatus = 'blocked' }", fn)
        self.assertIn("elseif ($satisfied -gt 0 -and $blocked -gt 0) { $nvramStatus = 'partial' }", fn)
        self.assertIn("$satisfied = $deleted + $alreadyAbsent", fn)
        self.assertIn("return [ordered]@{ status = $nvramStatus;", fn)
        self.assertIn("if ($failedCount -eq 0 -and $timeoutCount -eq 0)", fn)
        self.assertIn("self-cleanup skipped: retaining payload/config for diagnostics", fn)
        self.assertIn("$reportedW3 = [string]$cfg.windows.w3_first_logon", fn)

    def test_parse_ws2_negative_control_preserves_bom_and_drops_real_marker(self) -> None:
        text = _read_utf8(PARSE_WS2)
        self.assertIn("$markerToDrop = 'function Assert-NotWs1Parameters'", text)
        self.assertIn("New-Object System.Text.UTF8Encoding($true)", text)
        self.assertIn("expected marker not found", text)
        self.assertNotIn("WS2 refuses WS1 parameter", text)


if __name__ == "__main__":
    unittest.main()
