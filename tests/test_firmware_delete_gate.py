"""A-001 firmware-delete gate and guarded write: source contracts (run on any host).

These tests read the product text only. They never execute PowerShell and never
touch firmware. Behavioural checks live in tests/FirmwareDeleteGate.Tests.ps1 (Windows CI).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = (ROOT / "WIM-Servicer-2.0.0.ps1").read_bytes().decode("utf-8")

ALLOW = [
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkId"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkJwtCompressed"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkJwtLastWrite"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkCreationTimeUtc"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkBlob"),
    ("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}", "DeviceLinkUtc"),
    ("{616e2ea6-af89-7eb3-f2ef-4e47368a657b}", "FORCED_NETWORK_FLAG"),
    ("{8be4df61-93ca-11d2-aa0d-00e098032b8c}", "FORCED_NETWORK_FLAG"),  # EFI-global copy (G-FNF-1, operator approval)
]


def _allow_block():
    m = re.search(r"function Get-FirmwareDeleteAllowList \{.*?return @\((.*?)\n    \)\n\}", PRODUCT, re.S)
    assert m, "allow-list block missing"
    return m.group(1)


def _fn(name):
    """Body of a top-level function: from its header to the next top-level 'function ' line."""
    start = PRODUCT.find("\nfunction " + name + " {")
    assert start >= 0, name + " missing"
    ends = [i for i in (PRODUCT.find("\nfunction ", start + 1), PRODUCT.find("\n# Main\n", start + 1)) if i > 0]
    return PRODUCT[start:min(ends) if ends else len(PRODUCT)]


class FirmwareDeleteGateContract(unittest.TestCase):
    def test_allow_list_is_exactly_the_a001_entries(self):
        block = _allow_block()
        entries = re.findall(r"Namespace = '([^']+)'; Name = '([^']+)'", block)
        self.assertEqual(sorted(entries), sorted(ALLOW))

    def test_blob_and_utc_are_allow_listed_and_flagged_unverified(self):
        # Operator decision (round 6). Evidence is third-party only; the amendment records UNVERIFIED.
        block = _allow_block()
        self.assertIn("DeviceLinkBlob", block)
        self.assertIn("DeviceLinkUtc", block)
        amendment = (ROOT / "docs" / "spec-amendment-001.md").read_text(encoding="utf-8")
        self.assertIn("DeviceLinkBlob", amendment)
        self.assertIn("UNVERIFIED", amendment)

    def test_nvram_inventory_probes_new_names_presence_only(self):
        # Endpoint-only read-only inventory: the offline sweep cannot observe UEFI (catalog/probes.json Gap).
        m = re.search(r"Name = 'DeviceLinkBlob' \},\n.*?Name = 'DeviceLinkUtc' \},\n.*?Name = 'FORCED_NETWORK_FLAG' \}", PRODUCT, re.S)
        self.assertIsNotNone(m, "candidate list lacks the new names")
        cls = PRODUCT[PRODUCT.find("function Get-NvramClassification {"):]
        cls = cls[:cls.find("\nfunction ", 10)]
        self.assertIn("'DeviceLinkBlob', 'DeviceLinkUtc') -contains $Name", cls)
        self.assertIn("'FORCED_NETWORK_FLAG')", cls)
        self.assertNotIn("DoNotCollect", cls[cls.find("DeviceLinkBlob"):cls.find("DeviceLinkBlob") + 400])

    def test_resolver_is_exact_case_and_duplicate_safe(self):
        body = _fn("Resolve-FirmwareDeleteScope")
        self.assertIn("-ceq", body)  # case-sensitive match
        self.assertIn("duplicate", body)
        self.assertIn("allow-list", body)
        self.assertIn("empty", body)

    def test_gate_runs_before_servicing_banner(self):
        gate = PRODUCT.find("if ($DeleteDeviceLinkFirmware) {")
        banner = PRODUCT.find("Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.'")
        self.assertGreater(gate, 0)
        self.assertGreater(banner, gate, "authority gate must precede any servicing work")

    def test_gate_requires_both_switches_and_dispatches_only_through_the_validated_path(self):
        start = PRODUCT.find("if ($DeleteDeviceLinkFirmware) {")
        end = PRODUCT.find("Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.'", start)
        gate = PRODUCT[start:end]
        self.assertIn("-AuthorizeFirmwareDelete", gate)
        self.assertIn("-FirmwareDeleteScope", gate)
        # The authority gate only decides; the write is dispatched later, after image preflight.
        self.assertNotIn("Invoke-FirmwareVariableDeletion", gate)
        for forbidden in ("SetFirmwareEnvironmentVariable", "GetFirmwareEnvironmentVariable", "Mount-", "Remove-"):
            self.assertNotIn(forbidden, gate)

    def test_firmware_write_dispatch_follows_operator_confirmation_and_releases_privilege(self):
        # Regression (round 7): the dispatch used to sit in the authority gate and read $script:AuditMode,
        # which is defined only inside the payload template, so every real run threw under StrictMode.
        self.assertNotIn("$script:AuditMode", PRODUCT[PRODUCT.find("if ($DeleteDeviceLinkFirmware) {"):PRODUCT.find("if ($DeleteDeviceLinkFirmware) {") + 800])
        self.assertNotIn("if ($script:AuditMode) { throw 'Refused: -DeleteDeviceLinkFirmware", PRODUCT)
        dispatch = PRODUCT.find("$null = Invoke-FirmwareVariableDeletion -Targets $script:FirmwareDeleteTargets")
        confirm = PRODUCT.find("if (-not $PSCmdlet.ShouldProcess(\"source '$ImageFile'")
        mount = PRODUCT.find("# Choose a unique mount path in memory")
        self.assertGreater(dispatch, 0)
        self.assertIn("Resolve-FirmwareDeleteScope -Names $FirmwareDeleteScope", PRODUCT[dispatch - 300:dispatch])
        self.assertGreater(dispatch, confirm, "firmware write must follow operator confirmation")
        self.assertLess(dispatch, mount, "firmware write must precede the mount, after every preflight")
        self.assertIn("finally { Disable-NvramPrivilege }", PRODUCT[dispatch - 200:dispatch + 200])

    def test_orphan_authority_switches_are_refused_not_ignored(self):
        self.assertIn("require -DeleteDeviceLinkFirmware", PRODUCT)
        refusal = PRODUCT.find("require -DeleteDeviceLinkFirmware (or -KitchenSink")
        self.assertGreater(refusal, 0)
        self.assertIn("(-not $KitchenSink)", PRODUCT[refusal - 400:refusal])

    def test_phase_exit_code_fails_closed_on_empty_output(self):
        self.assertIn("returned no exit code; refusing to treat the phase as successful", PRODUCT)
        guard = PRODUCT.find("returned no exit code; refusing")
        self.assertLess(guard, PRODUCT.find("$phaseExit = [int]$phaseOutput[-1]"))

    def test_kitchen_sink_includes_component_but_never_supplies_authority(self):
        start = PRODUCT.find("if ($KitchenSink) {")
        self.assertGreater(start, 0)
        # Window ends at the F-R2-08 discard gate, which sits between the KitchenSink block and the authority gate.
        end = PRODUCT.find("# Round 2 (F-R2-08)", start)
        self.assertGreater(end, start)
        window = PRODUCT[start:end]
        self.assertIn("$DeleteDeviceLinkFirmware = $true", window)  # the component is part of KitchenSink
        for name in ("AuthorizeFirmwareDelete", "FirmwareDeleteScope"):
            self.assertNotIn(name, window, f"-KitchenSink must not set {name}")

    def test_kitchen_sink_without_authority_is_skipped_not_fatal(self):
        gate = PRODUCT[PRODUCT.find("if ($DeleteDeviceLinkFirmware) {"):]
        self.assertIn("$script:FirmwareDeleteFromKitchenSink", gate)
        self.assertIn("component is skipped", gate)
        self.assertIn("$DeleteDeviceLinkFirmware = $false", gate)

    def test_explicit_switch_without_authority_refuses(self):
        gate = PRODUCT[PRODUCT.find("if ($DeleteDeviceLinkFirmware) {"):]
        self.assertIn("throw 'Refused: -DeleteDeviceLinkFirmware requires -AuthorizeFirmwareDelete", gate)
        self.assertIn("throw 'Refused: -DeleteDeviceLinkFirmware requires -FirmwareDeleteScope", gate)

    def test_write_function_sits_outside_the_payload_template(self):
        template_start = PRODUCT.find("$payloadTemplate = @'")
        template_end = PRODUCT.find("\n'@", template_start)
        fn = PRODUCT.find("\nfunction Invoke-FirmwareVariableDeletion {")
        main = PRODUCT.find("\n# Main\n")
        self.assertGreater(template_start, 0)
        self.assertGreater(fn, template_end, "delete code must not be inside the emitted payload template")
        self.assertGreater(main, fn)

    def test_write_preconditions_are_present_in_order(self):
        fn = _fn("Invoke-FirmwareVariableDeletion")
        ordered = [
            "IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)",  # 3.1 elevation
            "Initialize-NvramApi",                                                     # 3.1 API
            "Enable-NvramPrivilege",                                                   # 3.1 privilege
            "Test-FirmwareUefiPresent",                                                # 3.2 UEFI
            "Test-LiveMdmEnrollmentAbsent",                                            # 3.4 MDM
            "Get-FirmwareVariableObservation -Guid",                                   # 3.5 pre-read
            "-band [uint32]0x70",                                                      # 2 no auth/append/time-based
            "ShouldProcess(",                                                          # 8 ShouldProcess before first write
            "SetFirmwareEnvironmentVariableEx(",                                       # 6 delete
            "Get-FirmwareVariableObservation -Guid $obs.Guid",                         # 7 read-back
        ]
        positions = [fn.find(token) for token in ordered]
        for token, pos in zip(ordered, positions):
            self.assertGreaterEqual(pos, 0, token)
        self.assertEqual(positions, sorted(positions), "preconditions must run in A-001 order")

    def test_delete_is_size_zero_with_masked_nonauthenticated_attributes(self):
        fn = _fn("Invoke-FirmwareVariableDeletion")
        self.assertIn("SetFirmwareEnvironmentVariableEx($obs.Name, $obs.Guid, $null, [uint32]0, $attrs)", fn)
        self.assertIn("-band [uint32]0x7", fn)

    def test_value_bytes_are_never_logged_or_returned(self):
        block = _fn("Get-FirmwareVariableObservation") + _fn("Invoke-FirmwareVariableDeletion")
        for banned in ("ToBase64String", "GetString(", "Write-StatusLog $buf", "return $buf"):
            self.assertNotIn(banned, block)
        self.assertIn("[Array]::Clear($buf", block)

    def test_native_firmware_write_is_confined_to_the_two_a001_functions(self):
        calls = [m.start() for m in re.finditer(r"SetFirmwareEnvironmentVariableEx\(", PRODUCT)]
        self.assertEqual(len(calls), 2, "one DllImport declaration and one call are expected")
        owners = {"Initialize-FirmwareDeleteApi", "Invoke-FirmwareVariableDeletion"}
        for pos in calls:
            head = PRODUCT.rfind("\nfunction ", 0, pos)
            name = PRODUCT[head:PRODUCT.find(" {", head)].split()[-1]
            self.assertIn(name, owners, f"native write found in {name}")
        self.assertNotIn("SetFirmwareEnvironmentVariable(", PRODUCT)

    def test_read_only_api_block_is_unchanged_in_intent(self):
        body = _fn("Initialize-NvramApi")
        self.assertNotIn("SetFirmwareEnvironmentVariableEx(", body)
        self.assertIn("GetFirmwareEnvironmentVariableEx", body)

    def test_ws2_refuses_the_firmware_delete_switches(self):
        body = _fn("Assert-NotWs1Parameters")
        for name in ("DeleteDeviceLinkFirmware", "AuthorizeFirmwareDelete", "FirmwareDeleteScope"):
            self.assertIn("'" + name + "'", body)

    def test_product_keeps_bom_and_has_help_for_new_switches(self):
        self.assertTrue(PRODUCT.startswith("\ufeff"))
        for name in ("DeleteDeviceLinkFirmware", "AuthorizeFirmwareDelete", "FirmwareDeleteScope"):
            self.assertIn(name, PRODUCT)


if __name__ == "__main__":
    unittest.main()
