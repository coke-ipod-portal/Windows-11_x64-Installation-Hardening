"""Function-coverage gate and per-function edge/error contracts.

Research (2026-12-15, generic public sources): function-coverage quality
gates (SOURCED, dille.name 2017: "create quality gates ... 100% function
coverage"), Pester mock/verification patterns (SOURCED, pester.dev docs on
mocking), and the community "three tests per function: happy path, edge
case, error condition" habit (UNVERIFIED lead) motivated a durable gate:
every function defined in WIM-Servicer-2.0.0.ps1 must be referenced by the
test corpus, and previously-unreferenced functions receive explicit
happy/edge/error source contracts here.

These are static source contracts (VERIFIED-LOCAL), not PowerShell runtime
tests; R1/R2/R4 remain the runtime rungs and Pester covers behavior in CI.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
TESTS_DIR = ROOT / "tests"

FUNCTION_RE = re.compile(r"(?im)^[ \t]*function\s+([A-Za-z][\w-]*)")


def product_functions(product_text):
    """All function definitions in the servicer, in source order, unique."""
    seen = []
    for name in FUNCTION_RE.findall(product_text):
        if name not in seen:
            seen.append(name)
    return seen


def test_corpus_text():
    parts = []
    for path in sorted(TESTS_DIR.iterdir()):
        if path.suffix in (".py", ".ps1"):
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def uncovered_functions(product_text, corpus_text):
    return [n for n in product_functions(product_text) if n not in corpus_text]


def function_body(product_text, name):
    """Source of one function: definition through the line before the next
    top-level function definition (or EOF)."""
    match = re.search(r"(?im)^[ \t]*function\s+" + re.escape(name) + r"\b", product_text)
    if match is None:
        raise AssertionError("function not found in product: " + name)
    nxt = re.search(r"(?im)^[ \t]*function\s+", product_text[match.end():])
    end = match.end() + nxt.start() if nxt else len(product_text)
    return product_text[match.start():end]


class TestFunctionCoverageGate(unittest.TestCase):
    """Every product function must be referenced somewhere in tests/."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")
        self.corpus = test_corpus_text()

    def test_every_product_function_is_referenced_by_the_test_corpus(self):
        missing = uncovered_functions(self.product, self.corpus)
        self.assertEqual(
            [], missing,
            "product functions with no test-corpus reference (add a contract "
            "test or an explicit documented exemption): " + ", ".join(missing),
        )

    def test_coverage_gate_flags_an_unreferenced_function(self):
        # Negative control: injecting a brand-new function must be flagged.
        # The sentinel is assembled at runtime so this file's own source does
        # not contain the literal name (self-reference would mask the flag).
        sentinel = "Never" + "-Referenced-" + "Sentinel"
        damaged = self.product + "\nfunction %s {\n    return $null\n}\n" % sentinel
        self.assertIn(sentinel, uncovered_functions(damaged, self.corpus))
        # Negative control: removing the only reference to a real function
        # from the corpus must flag that function.
        thinned = self.corpus.replace("Assert-WindowsHost", "Absent-Name-Substitute")
        self.assertIn("Assert-WindowsHost", uncovered_functions(self.product, thinned))

    def test_coverage_gate_is_meaningful_over_the_whole_product(self):
        # The gate parses a non-trivial function inventory; a silently empty
        # parse would make the gate vacuous.
        funcs = product_functions(self.product)
        self.assertGreaterEqual(len(funcs), 120)
        for required in ("Invoke-WS2OfflineRemediation", "Invoke-Ws1NestedWs2Phases",
                         "New-WimServicerFirstBootPayload", "Invoke-PayloadMain",
                         "Assert-Administrator", "Get-NvramClassification"):
            with self.subTest(function=required):
                self.assertIn(required, funcs)


class TestHostPreconditionContracts(unittest.TestCase):
    """Assert-WindowsHost / Assert-Administrator: environment gates."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_assert_windows_host_detects_windows_without_psedition(self):
        body = function_body(self.product, "Assert-WindowsHost")
        self.assertIn("[System.PlatformID]::Win32NT", body)
        # StrictMode-safe fallback: hashtable access inside try/catch.
        self.assertIn("$PSVersionTable.Platform", body)
        self.assertIn("catch", body)
        # The function must not read $PSEdition (absent on 5.1 under StrictMode).
        self.assertNotIn("if ($PSEdition", body)
        self.assertNotIn("$PSEdition -eq", body)
        self.assertIn("Microsoft Windows is required", body)

    def test_assert_windows_host_edge_platform_fallback_order(self):
        body = function_body(self.product, "Assert-WindowsHost")
        # .NET OSVersion check first; PSVersionTable only in the else branch.
        os_check = body.find("if ([System.Environment]::OSVersion.Platform")
        table_check = body.find("$platform = $PSVersionTable.Platform")
        self.assertTrue(0 <= os_check < table_check,
                        "expected .NET platform probe before PSVersionTable fallback")

    def test_assert_administrator_requires_elevated_role(self):
        body = function_body(self.product, "Assert-Administrator")
        self.assertIn("WindowsPrincipal", body)
        self.assertIn("WindowsBuiltInRole]::Administrator", body)
        self.assertIn("IsInRole", body)
        self.assertIn('Run as administrator', body)


class TestNativeArgumentContracts(unittest.TestCase):
    """WS5.1 native-argument hazard: empty/backslash-escaped fragments."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_assert_native_argument_fragment_rejects_null_and_empty(self):
        body = function_body(self.product, "Assert-NativeArgumentFragment")
        self.assertIn("$null -eq $fragment", body)
        self.assertIn(".Length -eq 0", body)
        self.assertIn("empty; Windows PowerShell 5.1 drops empty native arguments", body)
        self.assertIn("is null; pass an explicit string", body)

    def test_assert_native_argument_fragment_parses_backslash_escape_edge(self):
        body = function_body(self.product, "Assert-NativeArgumentFragment")
        # Backslashes immediately before a quote are escapes for the CRT
        # re-splitter; the loop must count them ([char]92) before a quote.
        self.assertIn("[char]92", body)
        self.assertIn("$inQuotes", body)
        self.assertIn("$tokenCount", body)
        # Empty collection / null input must be permitted into the function
        # so the guards above decide (attributes are part of the contract).
        self.assertIn("[AllowEmptyCollection()]", body)
        self.assertIn("[AllowNull()]", body)
        self.assertIn("[AllowEmptyString()]", body)

    def test_format_native_argument_for_log_quotes_only_whitespace_args(self):
        body = function_body(self.product, "Format-NativeArgumentForLog")
        self.assertIn("$null -eq $argument) { continue }", body)
        self.assertIn("-match '\\s'", body)
        # Whitespace-bearing fragments are quoted; embedded quotes escaped.
        self.assertIn("-replace '\"', '\\\"'", body)
        # Non-whitespace fragments pass through verbatim (else branch).
        self.assertIn("else", body)


class TestHiveAndPolicyContracts(unittest.TestCase):
    """Offline hive presence check and policy value comparison semantics."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_offline_hive_name_present_rejects_unexpected_names(self):
        body = function_body(self.product, "Test-OfflineHiveNamePresent")
        self.assertIn("Unexpected hive name", body)
        self.assertIn("$script:SystemHiveName", body)
        self.assertIn("$script:SoftwareHiveName", body)
        # Enumerate the parent instead of OpenSubKey (null-vs-absent hazard).
        self.assertIn("GetSubKeyNames()", body)
        # The comment discusses OpenSubKey; the call form must be absent.
        self.assertNotIn("LocalMachine.OpenSubKey", body)

    def test_policy_value_data_matches_setvalue_coercions(self):
        body = function_body(self.product, "Test-PolicyValueData")
        self.assertIn("REG_DWORD", body)
        self.assertIn("RegistryValueKind]::DWord", body)
        self.assertIn("REG_SZ", body)
        # Case-sensitive compare must be ordinal, not PS -eq semantics.
        self.assertIn("StringComparison]::Ordinal", body)
        self.assertIn("Unsupported registry type", body)

    def test_policy_value_data_edge_ordinal_equality_is_exact(self):
        body = function_body(self.product, "Test-PolicyValueData")
        # Both comparison paths go through explicit Equals/kind checks;
        # there is no bare `-eq` string compare in the REG_SZ branch.
        sz_branch = body[body.find("REG_SZ"):]
        self.assertNotIn("-eq [string]$Expected", sz_branch)
        self.assertIn("[string]::Equals($Actual, [string]$Expected", body)


class TestEgressRuleContracts(unittest.TestCase):
    """Offline firewall rule readback and sanitization."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_offline_egress_block_rule_reports_missing_key_value_kind(self):
        body = function_body(self.product, "Test-OfflineEgressBlockRule")
        self.assertIn("'<missing key>'", body)
        self.assertIn("'<missing value>'", body)
        self.assertIn("<kind:", body)
        self.assertIn("FirewallRules", body)
        self.assertIn("DoNotExpandEnvironmentNames", body)
        self.assertIn("finally { $key.Dispose() }", body)

    def test_offline_egress_block_rule_normalizes_run_tag_on_both_sides(self):
        body = function_body(self.product, "Test-OfflineEgressBlockRule")
        self.assertIn("NormalizeRunTag", body)
        # Both actual and expected run through the same 32-hex normalization.
        self.assertEqual(
            body.count("; run=[0-9a-f]{32}"), 2,
            "run-tag normalization must be applied to actual and expected",
        )
        self.assertIn("StringComparison]::Ordinal", body)

    def test_egress_sanitized_text_strips_delimiters_and_truncates(self):
        body = function_body(self.product, "Get-EgressBlockSanitizedText")
        self.assertIn("'[|\\r\\n\\t]'", body)
        self.assertIn("\\s+", body)
        self.assertIn(".Trim()", body)
        # Edge: exact-boundary truncation to MaxLength, no off-by-one growth.
        self.assertIn("Substring(0, $MaxLength)", body)


class TestPayloadEvidenceContracts(unittest.TestCase):
    """Evidence, marker, and atomic-write helpers of the staged payload."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_write_json_file_atomic_uses_guid_tmp_and_replace_or_move(self):
        body = function_body(self.product, "Write-JsonFileAtomic")
        self.assertIn(".tmp-' + [Guid]::NewGuid()", body)
        self.assertIn("UTF8Encoding($false)", body)  # no BOM
        self.assertIn("[System.IO.File]::Replace(", body)
        self.assertIn("[System.IO.File]::Move(", body)

    def test_write_payload_evidence_never_throws_and_mirrors_both_dirs(self):
        body = function_body(self.product, "Write-PayloadEvidence")
        # Evidence failure must not block OOBE: outer swallow + per-dir swallow.
        self.assertIn("catch { }", body)
        self.assertIn("$script:LogDir", body)
        self.assertIn("$script:ProgramDataDir", body)
        self.assertIn("run_id", body)
        self.assertIn("self_hash", body)
        self.assertIn("servicer_sha256", body)
        self.assertIn("events.jsonl", body)
        self.assertIn("transcript.log", body)

    def test_write_payload_event_log_summary_falls_back_when_source_missing(self):
        body = function_body(self.product, "Write-PayloadEventLogSummary")
        self.assertIn("SourceExists", body)
        self.assertIn("New-EventLog", body)
        self.assertIn("catch { return }", body)  # source creation failure path
        self.assertIn("Write-EventLog", body)
        self.assertIn("-EventId 1000", body)

    def test_read_state_marker_edge_missing_and_corrupt_both_return_null(self):
        body = function_body(self.product, "Read-StateMarker")
        self.assertIn("return $null", body)
        # Corrupt JSON path: ConvertFrom-Json failure yields null, not a throw.
        self.assertIn("catch { return $null }", body)
        self.assertIn("ConvertFrom-Json", body)

    def test_write_state_marker_carries_identity_and_schema(self):
        body = function_body(self.product, "Write-StateMarker")
        self.assertIn("'wimservicer-state/1'", body)
        for field in ("run_id", "payload_version", "self_hash", "servicer_sha256",
                      "status", "updated_utc", "summary"):
            with self.subTest(field=field):
                self.assertIn(field, body)
        self.assertIn("Write-JsonFileAtomic", body)


class TestNvramApiContracts(unittest.TestCase):
    """Add-Type-guarded firmware API, privilege lifecycle, error names."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_initialize_nvram_api_is_guarded_ascii_and_memoized(self):
        body = function_body(self.product, "Initialize-NvramApi")
        self.assertIn("$script:NvramApiLoaded", body)
        self.assertIn("Add-Type -TypeDefinition $source", body)
        self.assertIn("catch { return $false }", body)  # degrade, never abort
        self.assertIn("GetFirmwareEnvironmentVariableEx", body)
        self.assertNotIn("SetFirmwareEnvironmentVariableEx(", body)
        self.assertNotIn("SetFirmwareEnvironmentVariable(", body)
        self.assertNotIn("NtEnumerateSystemEnvironmentValuesEx(", body)

    def test_enable_nvram_privilege_scopes_token_and_handles_error_1300(self):
        body = function_body(self.product, "Enable-NvramPrivilege")
        self.assertIn("SeSystemEnvironmentPrivilege", body)
        # TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        self.assertIn("0x0020 -bor 0x0008", body)
        self.assertIn("$lastError -eq 1300", body)  # ERROR_ALREADY_ENABLED
        self.assertIn("CloseHandle", body)
        self.assertIn("$script:PrivTokenHandle", body)  # released by caller finally
        self.assertIn("Disable-NvramPrivilege", self.product)  # release path exists

    def test_get_win32_error_info_maps_all_documented_codes_verbatim(self):
        body = function_body(self.product, "Get-Win32ErrorInfo")
        expected = {
            "0": "NO_ERROR",
            "1": "ERROR_INVALID_FUNCTION",
            "5": "ERROR_ACCESS_DENIED",
            "50": "ERROR_NOT_SUPPORTED",
            "87": "ERROR_INVALID_PARAMETER",
            "122": "ERROR_INSUFFICIENT_BUFFER",
            "203": "ERROR_ENVVAR_NOT_FOUND",
            "1300": "ERROR_NOT_ALL_ASSIGNED",
            "1314": "ERROR_PRIVILEGE_NOT_HELD",
            "1450": "ERROR_NO_SYSTEM_RESOURCES",
            "1460": "ERROR_TIMEOUT",
            "1470": "ERROR_NO_NVRAM_RESOURCES",
        }
        for code, name in expected.items():
            with self.subTest(code=code):
                self.assertIn(name, body)
        self.assertIn("'WIN32_' + $Code", body)


class TestPayloadStepContracts(unittest.TestCase):
    """Step engine: config, dispatch, child process, main loop."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_invoke_policy_verify_step_is_read_only_and_report_only(self):
        body = function_body(self.product, "Invoke-PolicyVerifyStep")
        self.assertIn("never a write", body)
        self.assertIn("no-verify-values-configured", body)
        self.assertIn("DoNotExpandEnvironmentNames", body)
        self.assertIn("'failed'", body)  # mismatch surfaces as failure status
        self.assertNotIn("SetValue", body)
        self.assertNotIn("Remove-Item", body)

    def test_invoke_network_verify_step_defaults_off_and_is_failure_tolerant(self):
        body = function_body(self.product, "Invoke-NetworkVerifyStep")
        self.assertIn("network-verify-not-opted-in", body)
        self.assertIn("no-targets-configured", body)
        # Port parsing edge: 1..65535 only; anything else stays invalid format.
        self.assertIn("$portCandidate -gt 0 -and $portCandidate -le 65535", body)
        self.assertIn("invalid-target-format", body)
        self.assertIn("WaitOne(3000", body)  # bounded connect timeout
        # The step itself never fails the run.
        self.assertIn("status = 'ok'", body)

    def test_load_payload_config_edge_cases_and_aggressive_downgrade(self):
        body = function_body(self.product, "Load-PayloadConfig")
        self.assertIn("Config path is required", body)
        self.assertIn("Config not found", body)
        self.assertIn("budget_seconds", body)
        self.assertIn("step_timeout_seconds", body)
        # Safety: v8.0.0 SAFE-03 refuses deprecated/unknown modes and defaults to Off.
        self.assertIn("$configMode = 'Off'", body)
        self.assertIn("Refused deprecated/unsupported NvramMode", body)
        # Parameter-bound mode wins over config.
        self.assertIn("$script:NvramModeParamBound", body)

    def test_get_step_type_by_id_edge_null_config_steps_and_unknown_id(self):
        body = function_body(self.product, "Get-StepTypeById")
        self.assertIn("if ($null -eq $script:ConfigObject) { return '' }", body)
        self.assertIn("Properties['steps']", body)
        self.assertIn("return ''", body)  # unknown id falls through empty

    def test_invoke_child_step_dispatches_known_types_and_refuses_unknown(self):
        body = function_body(self.product, "Invoke-ChildStep")
        for step_type in ("nvram_inventory", "nvram_recovery_assessment", "bcdedit_enum",
                          "verify_policy", "network_verify"):
            with self.subTest(step_type=step_type):
                self.assertIn("'" + step_type + "'", body)
        self.assertIn("unknown-step:", body)
        self.assertIn("status = 'blocked'", body)
        self.assertIn("run_id", body)
        self.assertIn("self_hash", body)
        self.assertIn("exit 1", body)  # failed child reports nonzero
        self.assertIn("exit 0", body)

    def test_invoke_step_child_process_one_retry_timeout_and_quoting(self):
        body = function_body(self.product, "Invoke-StepChildProcess")
        self.assertIn("while ($attempt -lt 2)", body)  # one retry maximum
        self.assertIn("WaitForExit($timeoutMs)", body)
        self.assertIn("proc.Kill()", body)  # timeout path kills the child
        self.assertIn("unparseable-step-output", body)
        self.assertIn("'\"{0}\"' -f $PSCommandPath", body)
        self.assertIn("'\"{0}\"' -f $script:RunId", body)
        self.assertIn("'\"{0}\"' -f $Config", body)
        self.assertIn("-RedirectStandardOutput", body)
        self.assertIn("-RedirectStandardError", body)
        # Child uses the Windows PowerShell 5.1 binary, not pwsh.
        self.assertIn("WindowsPowerShell\\v1.0\\powershell.exe", body)

    def test_invoke_payload_main_short_circuits_completed_marker(self):
        body = function_body(self.product, "Invoke-PayloadMain")
        self.assertIn("short-circuit: completed marker", body)
        self.assertIn("reason = 'completed-marker-present'", body)
        self.assertIn("exit 0", body)
        # Budget edge: exhausted budget defers remaining steps instead of failing.
        self.assertIn("deferred-budget-exhausted", body)
        self.assertIn("Test-PayloadBudgetExceeded", body)
        self.assertIn("Stopwatch", body)
        self.assertIn("duration_ms", body)


if __name__ == "__main__":
    unittest.main()


class TestWeakFunctionDepthContracts(unittest.TestCase):
    """Depth contracts (round 2) for functions whose corpus mention count was
    exactly 1 and which had no dedicated assertions: each test pins the
    guards, cleanup, and outcome vocabulary of one function body."""

    def setUp(self):
        self.product = PRODUCT.read_text(encoding="utf-8-sig")

    def test_add_offline_egress_block_rule_guards_and_shouldprocess(self):
        body = function_body(self.product, "Add-OfflineEgressBlockRule")
        self.assertIn("WS1 refuses live registry writes; egress rules target only the script-owned offline SYSTEM hive alias.", body)
        self.assertIn("'^ControlSet(?!000)[0-9]{3}$'", body)
        self.assertIn("FirewallPolicy\FirewallRules", body)
        self.assertIn("$PSCmdlet.ShouldProcess", body)
        self.assertIn("Write an outbound egress block rule into the offline SYSTEM hive", body)
        self.assertIn("Cannot open HKLM\$keyPath for writing.", body)
        self.assertIn("[Microsoft.Win32.RegistryValueKind]::String", body)
        self.assertIn("$key.Dispose()", body)
        self.assertIn("return $false", body)

    def test_convert_from_snapshot_document_integrity_chain(self):
        body = function_body(self.product, "ConvertFrom-SnapshotDocument")
        self.assertIn("Registry snapshot file is missing.", body)
        self.assertIn("$algorithm.ComputeHash($bytes)", body)
        self.assertIn("Registry snapshot hash mismatch; refusing restore.", body)
        self.assertIn("Registry snapshot schema must be an integer.", body)
        self.assertIn("Unsupported registry snapshot schema.", body)
        self.assertIn("Registry snapshot document is missing required fields.", body)
        self.assertIn("Assert-AllowListedPolicyValue -Path ([string]$doc.path) -Name ([string]$doc.name)", body)
        self.assertIn("Registry snapshot state is missing required schema fields.", body)
        self.assertIn("Registry snapshot existence fields must be JSON booleans.", body)
        self.assertIn("Registry snapshot contains an unsupported policy value kind.", body)
        self.assertIn("Unsupported registry value state schema.", body)
        self.assertIn("return @{ Document = $doc; State = $state }", body)

    def test_ensure_payload_directory_idempotent_create(self):
        body = function_body(self.product, "Ensure-PayloadDirectory")
        self.assertIn("Test-Path -LiteralPath $Path -PathType Container", body)
        self.assertIn("New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop", body)

    def test_get_filesystem_provider_path_rejects_non_filesystem(self):
        body = function_body(self.product, "Get-FileSystemProviderPath")
        self.assertIn("GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)", body)
        self.assertIn("provider.Name -ne 'FileSystem'", body)
        self.assertIn("Path must use the FileSystem provider: '$Path'.", body)
        self.assertIn("return $result", body)
        self.assertIn("Translation does not resolve physical aliases/reparse points.", body)

    def test_get_uefi_attribute_names_decodes_all_eight_uefi210_bits(self):
        body = function_body(self.product, "Get-UefiAttributeNames")
        for tok in ("NON_VOLATILE", "BOOTSERVICE_ACCESS", "RUNTIME_ACCESS",
                    "HARDWARE_ERROR_RECORD", "AUTHENTICATED_WRITE_ACCESS",
                    "TIME_BASED_AUTHENTICATED_WRITE_ACCESS", "APPEND_WRITE",
                    "ENHANCED_AUTHENTICATED_ACCESS", "4294967040"):
            with self.subTest(tok=tok):
                self.assertIn(tok, body)

    def test_get_ws1_evidence_directory_fallback_chain(self):
        body = function_body(self.product, "Get-Ws1EvidenceDirectory")
        self.assertIn("script:ManifestPathResolved", body)
        self.assertIn("Split-Path -Parent ([string]$script:ManifestPathResolved)", body)
        self.assertIn("script:LogPathResolved", body)
        self.assertIn("Split-Path -Parent ([string]$script:LogPathResolved)", body)
        self.assertIn("return $null", body)

    def test_invoke_nvram_inventory_and_recovery_assessment_readonly(self):
        inv = function_body(self.product, "Invoke-NvramInventoryStep")
        self.assertIn("audit-read-only-no-files", inv)
        self.assertIn("CandidateListOnly", inv)
        self.assertIn("raw_binary_dumps = $false", inv)
        rec = function_body(self.product, "Invoke-NvramRecoveryAssessmentStep")
        self.assertIn("EvidenceSnapshotOnly", rec)
        self.assertIn("automated_restoration_supported = $false", rec)
        self.assertNotIn("function Invoke-BootRepairStep {", self.product)
        self.assertNotIn("function Invoke-NvramRestoreMode {", self.product)

    def test_invoke_nvram_compare_and_lifecycle_verify_gates(self):
        cmp_fn = function_body(self.product, "Invoke-NvramCompareStep")
        self.assertIn("SnapshotHashMismatch", cmp_fn)
        self.assertIn("IncompatibleTarget", cmp_fn)
        self.assertIn("RevisionChanged", cmp_fn)
        lc_fn = function_body(self.product, "Invoke-NvramLifecycleVerifyStep")
        self.assertIn("RemovalOutcomeInconclusive", lc_fn)
        self.assertIn("RemovalVerifiedWithinScope", lc_fn)
        self.assertIn("ResidualStateObserved", lc_fn)
        self.assertIn("StateReappeared", lc_fn)
        self.assertIsNotNone(function_body(self.product, "Get-FirmwareTargetIdentity"))

    def test_invoke_payload_self_cleanup_scope_and_result(self):
        body = function_body(self.product, "Invoke-PayloadSelfCleanup")
        self.assertIn("Self-cleanup is limited to the payload script and config", body)
        self.assertIn("Audit runs never self-clean (re-auditable).", body)
        self.assertIn("foreach ($path in @($PSCommandPath, $Config))", body)
        self.assertIn("[System.IO.File]::Delete($path)", body)
        self.assertIn("'self-cleanup: removed=' + $removed.Count + '; failed=' + $failed.Count", body)
        self.assertIn("return $failed.Count -eq 0", body)

    def test_remove_nvram_variable_entry_is_retired_safe03(self):
        self.assertNotIn("function Remove-NvramVariableEntry {", self.product)

    def test_resolve_registry_sub_path_hklm_only(self):
        body = function_body(self.product, "Resolve-RegistrySubPath")
        self.assertIn(r"^HKLM:\\(.+)$", body)
        self.assertIn("Only HKLM policy paths are permitted.", body)
        self.assertIn(r"Matches[1].Replace('/', '\')", body)
