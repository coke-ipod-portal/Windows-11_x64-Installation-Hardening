"""Regression tests for confirmed audit fixes (items #4-#9 and parser negative control)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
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
        for name in ("StageFirstBootPayload", "NvramMode"):
            with self.subTest(param=name):
                m = re.search(
                    rf"\[Parameter\([^\]]*ParameterSetName = 'OfflineImage'[^\]]*\)\]\s*(?:\[[^\]]+\]\s*)*\${name}\b",
                    param_block,
                )
                self.assertIsNotNone(m, f"${name} must declare ParameterSetName = 'OfflineImage'")

    def test_nested_ws2_emit_contract_and_risk_gate_wiring(self) -> None:
        fn = _extract_top_level_fn(self.src, "Invoke-Ws1NestedWs2Phases")
        self.assertNotIn("$emit.chain", fn)
        self.assertNotIn("SetupCompleteAction", fn)
        self.assertIn("auto-run DeferredBlocked", fn)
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
        # The runner is handed a mounted image and a verified plan: it never
        # mounts or loads a hive itself (spec 3.4).
        for token in ("Mount-OfflineHive", "Dismount-OfflineHive", "/Mount-Image", "/Unmount-Image"):
            self.assertNotIn(token, fn)
        # Plan validation precedes the working copy, the mount and hive loading.
        owner = _extract_top_level_fn(self.src, "Invoke-WS2ImageTransaction")
        gate = _extract_top_level_fn(self.src, "Read-WS2ReviewedPlan")
        self.assertIn("if ($actualPlanHash.ToLowerInvariant() -ne $PlanHash.ToLowerInvariant())", gate)
        plan_pos = owner.find("Read-WS2ReviewedPlan -PlanPath")
        copy_pos = owner.find("[System.IO.File]::Copy($source, $working, $false)")
        mount_pos = owner.find("Mount-OfflineHive -HiveName $script:SystemHiveName")
        self.assertTrue(0 < plan_pos < copy_pos < mount_pos)
        # Verify skips the 11 expensive inventories.
        self.assertIn("if ($Phase -in @('Inventory', 'Plan', 'Apply')) {", fn)
        # Apply counts only ShouldProcess-approved writes and records prior value snapshot.
        self.assertIn("$wroteCount++", fn)
        self.assertIn("wrote $wroteCount of $($results.Count)", fn)
        self.assertIn("BeforeKind = [string]$before.ActualKind", fn)
        # Function returns exit code instead of calling exit directly.
        self.assertIsNone(re.search(r"(?m)^\s*exit\b", fn))
        self.assertIn("return $phaseExitCode", fn)
        self.assertIn("$ws2Exit = Invoke-WS2ImageTransaction -BoundParameters $offlineParameters", self.src[self.main_at :])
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

    def test_nvram_readonly_v8_and_payload_without_self_cleanup(self) -> None:
        fn = _extract_top_level_fn(self.src, "New-WimServicerFirstBootPayload")
        self.assertIn("function Invoke-NvramInventoryStep {", fn)
        self.assertIn("CandidateListOnly", fn)
        self.assertIn("DoNotCollect", fn)
        inv = fn[fn.index("function Invoke-NvramInventoryStep {"):]
        inv = inv[:inv.find("\nfunction ", 10)] if inv.find("\nfunction ", 10) > 0 else inv
        self.assertNotIn("SetFirmwareEnvironmentVariableEx(", inv)
        self.assertNotIn("NtEnumerateSystemEnvironmentValuesEx(", fn)
        # Operator-run payload: it never deletes itself or the config the collector needs.
        self.assertNotIn("Invoke-PayloadSelfCleanup", fn)
        self.assertNotIn("[System.IO.File]::Delete(", fn)
        self.assertIn("auto_run             = 'DeferredBlocked'", fn)

    def test_parse_ws2_negative_control_preserves_bom_and_drops_real_marker(self) -> None:
        text = _read_utf8(PARSE_WS2)
        self.assertIn("$markerToDrop = 'function Assert-NotWs1Parameters'", text)
        self.assertIn("New-Object System.Text.UTF8Encoding($true)", text)
        self.assertIn("expected marker not found", text)
        self.assertNotIn("WS2 refuses WS1 parameter", text)


if __name__ == "__main__":
    unittest.main()
