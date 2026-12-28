"""Read-only UEFI/NVRAM firmware evidence contracts (v8.0.0 SAFE-03/FW-01..FW-25).

Replaces the superseded V5 dump/delete/restore contract tests. Static checks on
WIM-Servicer-2.0.0.ps1 (no PowerShell execution in this Linux sandbox; runtime
Pester coverage lives in tests/FirstBootPayload.Tests.ps1 for Windows CI).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"


def read_payload():
    src = PRODUCT.read_text(encoding="utf-8-sig")
    m = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", src)
    assert m, "payloadTemplate here-string missing"
    return src, m.group(1)


def cut_fn(text, name):
    """Remove one top-level function (amendment 004 executor). Cut at the next top-level function, not at '}'."""
    start = text.find("function " + name + " {")
    if start < 0:
        return text
    nxt = text.find("\nfunction ", start + 1)
    return text[:start] + (text[nxt:] if nxt >= 0 else "")


def fn_body(text, name):
    m = re.search(rf"(?s)function {re.escape(name)} \{{.*?\n\}}", text)
    return m.group(0) if m else None


class TestV8ReadOnlyNvramContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src, cls.payload = read_payload()

    def test_default_mode_is_off_and_v5_modes_removed(self):
        self.assertIn("[ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]", self.src)
        self.assertIn("[string] $NvramMode = 'Off',", self.src)
        self.assertIn("[ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]", self.payload)
        self.assertIn("[string] $NvramMode = 'Off',", self.payload)
        for retired in ("'EnrollmentOnly'", "'Aggressive'", "ConfirmNvramAggressiveDeletion"):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, self.src)

    def test_no_destructive_firmware_or_undocumented_ntdll_apis(self):
        for banned in (
            "SetFirmwareEnvironmentVariableEx(",
            "SetFirmwareEnvironmentVariable(",
            "NtEnumerateSystemEnvironmentValuesEx(",
            "Set-SecureBootUEFI",
            "bcdboot.exe",
            "wimservicer-nvram-dump/1",
            "wimservicer-nvram-restore/1",
        ):
            with self.subTest(banned=banned):
                # Allow prose comments explaining removal; ban executable call sites.
                payload_read_only = cut_fn(cut_fn(self.payload, "Invoke-FirmwareDeviceLinkDeleteStep"), "Initialize-FirmwareWriteApi")
                code_lines = [l for l in payload_read_only.splitlines() if not l.lstrip().startswith("#") and not l.lstrip().startswith("authentication")]
                self.assertFalse(any(banned in l for l in code_lines), f"forbidden call site found: {banned}")

    def test_uefi210_secdb_namespace_bug_fixed(self):
        cls_fn = fn_body(self.payload, "Get-NvramClassification")
        self.assertIsNotNone(cls_fn)
        self.assertIn("D719B2CB-3D3A-4596-A3BC-DAD00E67656F", cls_fn)
        sec_db_idx = cls_fn.index("$g -eq $secDbGuid")
        sec_db_block = cls_fn[sec_db_idx:sec_db_idx + 400]
        for name in ("db", "dbx", "dbt", "dbr"):
            self.assertIn(f"'{name}'", sec_db_block)
        global_block = cls_fn[:sec_db_idx]
        self.assertNotIn("'db', 'dbx'", global_block)
        self.assertIn("'PK', 'KEK', 'dbDefault'", global_block)

    def test_sensitive_and_auth_material_excluded_from_collection(self):
        cls_fn = fn_body(self.payload, "Get-NvramClassification")
        self.assertIn("DeviceLinkJwtCompressed", cls_fn)
        self.assertIn("AuthenticationMaterial", cls_fn)
        self.assertIn("DfciIdentityCurrent", cls_fn)
        self.assertIn("SensitivePayload", cls_fn)
        self.assertIn("DoNotCollect", cls_fn)
        inv_fn = fn_body(self.payload, "Invoke-NvramInventoryStep")
        self.assertIn("if ($cls.policy -eq 'DoNotCollect')", inv_fn)
        self.assertIn("NotQueriedDoNotCollect", inv_fn)
        self.assertIn("raw_binary_dumps = $false", inv_fn)

    def test_uefi210_attributes_and_win32_error_coverage(self):
        attr_fn = fn_body(self.payload, "Get-UefiAttributeNames")
        self.assertIsNotNone(attr_fn)
        self.assertIn("ENHANCED_AUTHENTICATED_ACCESS", attr_fn)
        self.assertIn("APPEND_WRITE(unexpected-from-GetVariable)", attr_fn)
        self.assertIn("AUTHENTICATED_WRITE_ACCESS(deprecated)", attr_fn)
        self.assertIn("4294967040", attr_fn)  # safe PS 5.1 uint32 mask 0xFFFFFF00
        err_fn = fn_body(self.payload, "Get-Win32ErrorInfo")
        for sym in (
            "ERROR_INVALID_FUNCTION",
            "ERROR_ACCESS_DENIED",
            "ERROR_NOT_SUPPORTED",
            "ERROR_INVALID_PARAMETER",
            "ERROR_INSUFFICIENT_BUFFER",
            "ERROR_ENVVAR_NOT_FOUND",
            "ERROR_NOT_ALL_ASSIGNED",
            "ERROR_PRIVILEGE_NOT_HELD",
            "ERROR_NO_SYSTEM_RESOURCES",
            "ERROR_TIMEOUT",
            "ERROR_NO_NVRAM_RESOURCES",
        ):
            self.assertIn(sym, err_fn)

    def test_step_wiring_and_dbr_caveat_documented(self):
        self.assertIn("id = 'nvram_inventory'; type = 'nvram_inventory'", self.src)
        self.assertIn("id = 'nvram_recovery_assessment'; type = 'nvram_recovery_assessment'", self.src)
        self.assertIn("omits dbr", self.payload)
        self.assertIn("firmware_catalogue_sha256", self.src)

    def test_compare_and_lifecycle_verify_contracts(self):
        cmp_fn = fn_body(self.payload, "Invoke-NvramCompareStep")
        self.assertIsNotNone(cmp_fn)
        self.assertIn("SnapshotHashMismatch", cmp_fn)
        self.assertIn("IncompatibleTarget", cmp_fn)
        self.assertIn("RevisionChanged", cmp_fn)
        self.assertIn("CrossPlatformComparison", cmp_fn)
        lc_fn = fn_body(self.payload, "Invoke-NvramLifecycleVerifyStep")
        self.assertIsNotNone(lc_fn)
        self.assertIn("RemovalOutcomeInconclusive", lc_fn)
        self.assertIn("RemovalVerifiedWithinScope", lc_fn)
        self.assertIn("ResidualStateObserved", lc_fn)
        self.assertIn("StateReappeared", lc_fn)
        # A string "false" casts to $true, so only a JSON boolean may count.
        self.assertIn("$ev.authorized_operation_completed -is [bool]", lc_fn)


if __name__ == "__main__":
    unittest.main()
