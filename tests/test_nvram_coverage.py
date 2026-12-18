"""Portable contracts for UEFI NVRAM discovery, contents dump, and removal (R0/R3).

Source/structure checks only: they do not execute PowerShell or touch firmware.
The record parser itself is proved on synthetic buffers by
tests/FirstBootPayload.Tests.ps1 (R4, Windows CI); runtime firmware behavior is
never claimed here.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-0.8.0.ps1"


def read(path):
    return path.read_text(encoding="utf-8-sig")


def function_body(product, name):
    """Slice from `function <name> {` up to the next top-level `function `."""
    start = product.find("function %s {" % name)
    if start < 0:
        return None
    nxt = product.find("\nfunction ", start + 1)
    return product[start:nxt] if nxt > start else product[start:]


class TestNvramDiscoveryParser(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.conv = function_body(self.product, "ConvertFrom-NtEnumBuffer")
        self.enum = function_body(self.product, "Get-NvramEnumeration")

    def test_converter_exists_and_documents_wdk_layout(self):
        self.assertIsNotNone(self.conv, "ConvertFrom-NtEnumBuffer must exist")
        self.assertIn("VARIABLE_NAME_AND_VALUE", self.conv)
        self.assertIn("NVRAM-ENUM-VALUES-007", self.conv)

    def test_converter_reads_fields_at_documented_offsets(self):
        # WDK/phnt layout: ValueOffset@4, ValueLength@8, Attributes@12,
        # VendorGuid@16, Name@32, Value@ValueOffset.
        for needle in (
            "[BitConverter]::ToUInt32($Buffer, $pos)",
            "[BitConverter]::ToUInt32($Buffer, $pos + 4)",
            "[BitConverter]::ToUInt32($Buffer, $pos + 8)",
            "[BitConverter]::ToUInt32($Buffer, $pos + 12)",
            "[Array]::Copy($Buffer, $pos + 16, $guidBytes, 0, 16)",
            "$nameStart = $pos + 32",
            "$valueStart = $pos + [int]$valueOffset",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.conv)

    def test_converter_bounds_checks_every_variable_region(self):
        self.assertIn("NVRAM record header out of bounds", self.conv)
        self.assertIn("NVRAM record value offset below header size", self.conv)
        self.assertIn("NVRAM record name bounds inverted", self.conv)
        self.assertIn("NVRAM record value out of bounds", self.conv)

    def test_enumeration_uses_information_class_2_for_values(self):
        # Class 2 (SystemEnvironmentValueInformation) returns name+guid+
        # attributes+value; class 1 is names-only and cannot support contents
        # capture. Both the sizing call and the data call must use class 2.
        self.assertIsNotNone(self.enum)
        calls = re.findall(
            r"NtEnumerateSystemEnvironmentValuesEx\(\[uint32\](\d+)", self.enum
        )
        self.assertGreaterEqual(len(calls), 2, "sizing call + data call expected")
        self.assertEqual(set(calls), {"2"}, "every NtEnumerate call must use class 2")

    def test_enumeration_retries_buffer_growth_bounded(self):
        self.assertIn("$tried -lt 4", self.enum)
        self.assertIn("if ($used -le $size) { break }", self.enum)
        self.assertIn("$size -le 33554432", self.enum)

    def test_enumeration_parse_failure_falls_back_to_probes(self):
        # A bad parse must degrade to the curated probe list, never abort.
        self.assertIn("nt-threw:", self.enum)
        self.assertIn("candidate-probe", self.enum)
        self.assertIn("Fallback", self.enum)
        self.assertIn("absence_provable", self.enum)


class TestNvramContentsDump(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.dump = function_body(self.product, "Invoke-NvramDumpStep")

    def test_dump_is_mandatory_before_any_delete(self):
        cleanup = function_body(self.product, "Invoke-NvramCleanupStep")
        self.assertIn("blocked-no-prerequisite-dump", cleanup)
        self.assertIn("dump-before-delete is mandatory", cleanup)

    def test_dump_captures_per_variable_contents_and_hashes(self):
        self.assertIsNotNone(self.dump)
        self.assertIn("sha256         = Get-ValueSha256Hex -Bytes $v.value", self.dump)
        self.assertIn("size           = @($v.value).Length", self.dump)
        self.assertIn(".bin'", self.dump)
        self.assertIn("[System.IO.File]::WriteAllBytes($binPath, $bytes)", self.dump)
        self.assertIn("classification = Get-NvramClassification", self.dump)
        self.assertIn(".sha256", self.dump)

    def test_dump_json_carries_schema_run_and_self_hash(self):
        for needle in (
            "wimservicer-nvram-dump/1",
            "run_id",
            "payload_version",
            "self_hash",
            "servicer_sha256",
            "generated_utc",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.dump)

    def test_dump_audit_mode_writes_nothing(self):
        self.assertIn("if ($script:AuditMode)", self.dump)
        self.assertIn("audit-read-only", self.dump)
        # The audit return happens before any directory or file write.
        audit_at = self.dump.find("audit-read-only")
        write_at = self.dump.find("Ensure-PayloadDirectory")
        self.assertGreater(audit_at, 0)
        self.assertLess(audit_at, write_at, "audit must return before any write")

    def test_existing_dump_is_preserved_not_overwritten(self):
        self.assertIn("existing-preserved", self.dump)
        self.assertIn("dump-exists-preserved", self.dump)


class TestNvramRemoval(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.remove = function_body(self.product, "Remove-NvramVariableEntry")
        self.cleanup = function_body(self.product, "Invoke-NvramCleanupStep")
        self.classify = function_body(self.product, "Get-NvramClassification")
        self.decide = function_body(self.product, "Get-NvramDeletionDecision")

    def test_delete_uses_zero_length_set_with_recorded_attributes(self):
        self.assertIsNotNone(self.remove)
        self.assertIn(
            "SetFirmwareEnvironmentVariableEx([string]$Entry.name, [string]$Entry.guid, $null, [uint32]0, $attributes)",
            self.remove,
        )
        self.assertIn("$attributes = [uint32]$Entry.attributes", self.remove)

    def test_delete_success_requires_readback_proving_absence(self):
        self.assertIn("GetFirmwareEnvironmentVariableEx", self.remove)
        self.assertIn("if ($readErr -eq 203)", self.remove)
        self.assertIn("outcome = 'deleted-verified'", self.remove)
        self.assertIn("outcome = 'blocked'", self.remove)
        self.assertIn("outcome = 'delete-not-confirmed'", self.remove)
        # Success is never reported from the set-call alone.
        self.assertNotIn("outcome = 'deleted'", self.remove)

    def test_cleanup_skips_firmware_write_for_proven_absent_variables(self):
        self.assertIsNotNone(self.cleanup)
        self.assertIn("outcome = 'already-absent'", self.cleanup)
        self.assertIn("already absent", self.cleanup)
        self.assertIn("never as a", self.cleanup)

    def test_cleanup_status_counts_already_absent_as_satisfied(self):
        self.assertIn("$satisfied = $deleted + $alreadyAbsent", self.cleanup)
        self.assertIn("and $satisfied -eq 0", self.cleanup)
        self.assertIn("already-absent=' + $alreadyAbsent", self.cleanup)
        self.assertIn("outcome -ne 'already-absent'", self.cleanup)

    def test_cleanup_re_enumerates_and_classifies_each_variable(self):
        self.assertIn("$enum = Get-NvramEnumeration", self.cleanup)
        self.assertIn("Get-NvramClassification -Name $v.name -GuidText $v.guid", self.cleanup)
        self.assertIn("Get-NvramDeletionDecision -Classification $class -Mode $mode", self.cleanup)

    def test_cleanup_records_honest_blocked_and_partial_statuses(self):
        self.assertIn("$nvramStatus = 'blocked'", self.cleanup)
        self.assertIn("$nvramStatus = 'partial'", self.cleanup)
        self.assertIn("never a simulated success", self.cleanup)

    def test_audit_cleanup_plans_without_deleting(self):
        self.assertIn("audit-planned", self.cleanup)
        self.assertIn("if ($script:AuditMode)", self.cleanup)

    def test_classification_defaults_to_unknown_keep(self):
        self.assertIsNotNone(self.classify)
        # Last decision path: unknown variables are retained.
        tail = self.classify.rsplit("return", 1)[-1]
        self.assertIn("'unknown'", tail)

    def test_classification_covers_boot_critical_secure_boot_and_candidates(self):
        for needle in (
            "'boot-critical'",
            "'secure-boot'",
            "'enrollment-candidate'",
            "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
            "{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}",
            "DfciSettingsCurrent",
            "DfciPermissionCurrent",
            "DfciIdentityCurrent",
            "DfciDeviceIdentifier",
            "^Boot[0-9A-F]{4}$",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.classify)

    def test_deletion_decision_matrix(self):
        self.assertIsNotNone(self.decide)
        self.assertIn("if ($Mode -eq 'Off') { return $false }", self.decide)
        self.assertIn(
            "if ($Classification -eq 'enrollment-candidate') { return $true }",
            self.decide,
        )
        self.assertIn(
            "if ($Classification -eq 'secure-boot' -and $Mode -eq 'Aggressive') { return $true }",
            self.decide,
        )
        self.assertIn("return $false", self.decide)

    def test_aggressive_mode_requires_explicit_ack(self):
        self.assertIn("nvram_aggressive_ack", self.product)
        self.assertIn(
            "$script:NvramModeEffective -eq 'Aggressive' -and -not $script:AggressiveAck",
            self.product,
        )

    def test_default_mode_is_enrollment_only(self):
        self.assertIn("[string] $NvramMode = 'EnrollmentOnly',", self.product)


class TestNvramWiringAndRestore(unittest.TestCase):
    def setUp(self):
        self.product = read(PRODUCT)
        self.restore = function_body(self.product, "Invoke-NvramRestoreMode")
        self.bcdedit = function_body(self.product, "Invoke-BcdEditEnumStep")

    def test_step_order_dump_then_cleanup_then_bcdedit(self):
        dump_at = self.product.find("[ordered]@{ id = 'nvram_dump'; type = 'nvram_dump' }")
        clean_at = self.product.find(
            "[ordered]@{ id = 'nvram_cleanup'; type = 'nvram_cleanup' }"
        )
        bcd_at = self.product.find("[ordered]@{ id = 'bcdedit_enum'; type = 'bcdedit_enum' }")
        self.assertGreater(dump_at, 0)
        self.assertGreater(clean_at, dump_at)
        self.assertGreater(bcd_at, clean_at)

    def test_restore_verifies_companion_hash_and_per_variable_readback(self):
        self.assertIsNotNone(self.restore)
        self.assertIn("dump sha256 mismatch", self.restore)
        self.assertIn("restore refused: dump not found", self.restore)
        self.assertIn("restore blocked (bin missing)", self.restore)
        self.assertIn("SetFirmwareEnvironmentVariableEx([string]$e.name, [string]$e.guid, $bytes", self.restore)
        self.assertIn("restore verified:", self.restore)

    def test_bcdedit_enum_is_read_only_evidence(self):
        self.assertIsNotNone(self.bcdedit)
        self.assertIn("never parsed into deletions", self.bcdedit)
        self.assertIn("'/enum', 'firmware'", self.bcdedit)
        body = self.bcdedit
        self.assertNotIn("/delete", body)
        self.assertNotIn("bcdedit.exe /delete", self.product)


if __name__ == "__main__":
    unittest.main()
