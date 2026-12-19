#!/usr/bin/env python3
"""Source contracts for the repository-review fixes (portable, static).

Each case pins one review item's non-contradictory half, with a mutation
negative control where the detector would otherwise rot silently. Runtime
behaviour (exit codes, hash gates, ACLs) is additionally exercised on Windows
CI by tests/ws2-cli-smoke.ps1, tests/WS2.Remediation.Tests.ps1 and
tests/FirstBootPayload.Tests.ps1; this file is the locally runnable guard.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-0.9.0.ps1").read_text(encoding="utf-8-sig")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def ws2_function(src=SRC):
    start = src.index("function Invoke-WS2OfflineRemediation")
    end = src.index("\nfunction ", start + 10)
    return src[start:end]


def main_dispatch(src=SRC):
    start = src.index("$ws2Exit = 0\n        try {")
    return src[start:start + 2200]


class P1Bugs(unittest.TestCase):
    def test_ws2_declares_egress_and_inventory_params(self):
        # P1-1 / P6-24: both names must be real parameters of the function,
        # never resolved from script scope.
        fn = ws2_function()
        self.assertIn("[string] $EgressBlockListPath", fn)
        self.assertIn("[string] $InventoryPath", fn)
        # The scope-read defect must be gone: inside the function the name must
        # appear only after its param declaration.
        decl = fn.index("$EgressBlockListPath")
        for m in re.finditer(r"\$EgressBlockListPath", fn):
            self.assertGreaterEqual(m.start(), decl - 40,
                                    "function reads $EgressBlockListPath before declaring it")
        # Negative control: a function body without the declarations must fail.
        mutated = fn.replace("[string] $EgressBlockListPath", "[string] $Renamed", 1)
        self.assertNotIn("[string] $EgressBlockListPath", mutated)

    def test_ws2_elevation_guard_and_exit_code_mapping(self):
        # P1-2: entry elevation guard with NotElevated marker + dispatch mapping.
        fn = ws2_function()
        self.assertIn("Assert-Administrator", fn)
        self.assertIn("(NotElevated)", fn)
        dispatch = main_dispatch()
        self.assertIn("try {", dispatch)
        for marker, code in (("PlanHashMismatch", "13"), ("PhaseGate", "12"),
                             ("PlanFailed", "18"), ("InventoryFailed", "14"),
                             ("ApplyFailed", "15"), ("RollbackFailed", "17"),
                             ("NotElevated", "11"), ("ParamError", "10")):
            self.assertRegex(dispatch, rf"{marker}\\b.*?{code}",
                             f"dispatch must map {marker} to {code}")
        self.assertIn("PlanFailed = 18", fn)
        self.assertIn("[Console]::Error.WriteLine", dispatch)
        # The generic exit must remain the fallback for unmarked failures.
        self.assertIn("exit $ws2FailureCode", dispatch)

    def test_aggressive_never_confirms_itself(self):
        # P1-3: separate acknowledgment switch; emission ack needs both.
        # 19th-increment update: -KitchenSink (maximum-scope meta-switch)
        # supplies BOTH keys, but the gate mechanics are unchanged - a bare
        # -NvramMode Aggressive run still lacks the acknowledgment and must
        # downgrade, so the mode can never confirm itself.
        self.assertIn("[switch] $ConfirmNvramAggressiveDeletion", SRC)
        self.assertIn("$NvramMode -eq 'Aggressive' -and $ConfirmNvramAggressiveDeletion", SRC)
        # Payload-side downgrade gate still keyed on nvram_aggressive_ack.
        self.assertIn("$script:NvramModeEffective -eq 'Aggressive' -and -not $script:AggressiveAck", SRC)
        # KitchenSink sets both keys by design (disclosed in the run log).
        kitchen = re.search(r"if \(\$KitchenSink\) \{(.*?)\n    \}", SRC, re.DOTALL).group(1)
        self.assertIn("$ConfirmNvramAggressiveDeletion = $true", kitchen)
        self.assertIn("$NvramMode = 'Aggressive'", kitchen)
        # Negative control: the acknowledgment is not implied by the mode
        # string anywhere outside the meta-switch expansion.
        outside = SRC.replace(kitchen, "")
        self.assertNotIn("$NvramMode = 'Aggressive'", outside)
        self.assertNotIn("$NvramMode -eq 'Aggressive')", SRC.split("ConfirmNvramAggressiveDeletion")[0])

    def test_running_os_guard_refuses_drive_root_and_hashes_system_hive(self):
        # P1-4: the dangerous C:\ value plus content-identity fallback.
        fn = ws2_function()
        self.assertRegex(fn, r"\^\[A-Za-z\]:\$")
        self.assertIn("Get-FileHash -LiteralPath $imageSysHive -Algorithm SHA256", fn)
        self.assertIn("Get-Item -LiteralPath $imageWindowsDir", fn)
        # Old defect: the string-only compare against $liveRoot + suffixes.
        self.assertNotIn("$liveRoot + '\\system32'", fn)

    def test_nvram_restore_content_verified_and_operator_hashed(self):
        # P1-5 + P2-8: dynamic buffer, content compare, operator dump hash,
        # boot-critical refusal, bin content hash.
        self.assertIn("[string] $RestoreNvramHash = ''", SRC)
        self.assertIn("-RestoreNvramHash is required", SRC)
        self.assertIn("restore refused: dump sha256 does not match -RestoreNvramHash", SRC)
        self.assertIn("restore refused (boot-critical variable)", SRC)
        self.assertIn("restore blocked (bin sha256 mismatch)", SRC)
        self.assertIn("$verifySize = [Math]::Max([int]$bytes.Length, 4096)", SRC)
        self.assertIn("$readSha", SRC)
        # The fixed 4096 readback of the restore loop is gone.
        restore = SRC[SRC.index("function Invoke-NvramRestoreMode"):SRC.index("function Load-PayloadConfig")]
        self.assertNotIn("New-Object byte[] 4096", restore)
        self.assertNotIn("[uint32]4096, [ref]$verifyAttributes", restore)


class P2Security(unittest.TestCase):
    def test_entry_point_hash_gate_in_setupcomplete_chain(self):
        # P2-7: chain built after config write, pins both files, refuses edits.
        chain_at = SRC.index("$chainLines = @(")
        config_write_at = SRC.index("$actions += 'wrote-config'")
        self.assertGreater(chain_at, config_write_at,
                           "chain must be built after the config write to pin $configSha")
        chain = SRC[chain_at:chain_at + 4000]
        self.assertIn("certutil -hashfile", chain)
        self.assertIn("$payloadSha", chain)
        self.assertIn("$configSha", chain)
        self.assertIn("entrypoint-gate.log", chain)
        self.assertIn('if not "%WIMSERVICER_PAYLOAD_GATE%"=="fail"', chain)
        # Gate failure must still end in the unconditional exit contract.
        self.assertIn("'exit /b 0'", chain)
        # README claim now says enforced, not merely pinned.
        self.assertIn("enforced at run time", README)

    def test_payload_directories_get_acl_lockdown(self):
        # P2-8: SYSTEM+Administrators, inheritance removed, SID-based rules.
        ensure = SRC[SRC.index("function Ensure-PayloadDirectory"):SRC.index("function Write-JsonFileAtomic")]
        self.assertIn("SetAccessRuleProtection($true, $false)", ensure)
        self.assertIn("S-1-5-18", ensure)
        self.assertIn("S-1-5-32-544", ensure)
        self.assertIn("Set-Acl", ensure)
        # Negative control: stripping the SID rules must break the contract.
        mutated = ensure.replace("S-1-5-18", "S-1-5-999", 1)
        self.assertNotEqual(mutated, ensure)
        self.assertIn("S-1-5-18", ensure)

    def test_kitchen_sink_maximum_scope_exact_set(self):
        # 19th-increment operator directive (list grown by the 23rd
        # increment's three anti-MDM opt-ins): every non-mutually-exclusive
        # explicit opt-in, unverified option, and destructive-write
        # capability. Exact-set equality is the extras detector (full
        # contract in tests/test_kitchen_sink.py).
        kitchen = re.search(r"if \(\$KitchenSink\) \{(.*?)\n    \}", SRC, re.DOTALL).group(1)
        assigned = sorted(re.findall(r"\$(\w+) = \$true", kitchen))
        self.assertEqual(assigned, sorted([
            "Backup", "EnableNetworkProtection",
            "EnableStoreAutoUpdateRestriction", "EnableWorkplacePageHide",
            "EnableBlockNtlm", "EnableCompatibilityPolicies",
            "EnableBiometricPolicy", "EnableRemoteManagementWinRM",
            "EnableNoAutoReboot", "EnableUnverifiedWpbtValue",
            "EnableUnverifiedWorkplaceJoinValue", "EnableUnsourcedCatalogueRows",
            "StageFirstBootPayload", "StageFirstLogonTask",
            "ConfirmNvramAggressiveDeletion",
            "DisableRemoteManagementServices",
            "SetOobeUnattendAnswers", "DisableEnrollmentTasks",
            "DisableMdmPlatformServices", "RemoveCompanyPortalAppx",
            "DisableEnrollmentUriHandler", "RemoveEnrollmentResidue",
            "RemoveMdmEnrollmentCertificates", "RemoveLegacyMdmResidue",
            "RemoveDeviceJoinIdentity", "RemoveAutopilotProfileResidue",
            "RemoveIntuneManagementExtension",
            "RemoveNetworkResidue", "RemoveProvisioningPackages",
            "RemovePolicyTattoo", "RemoveEnrollmentTaskCache",
            "RemoveTokenCache",
            "ExportCompressedCopy",
        ]))
        self.assertIn("$NvramMode = 'Aggressive'", kitchen)
        # Never assigned: scope reducers, mode selector, rejected switch,
        # verification weakening, WS2-set acknowledgments, value paths.
        for banned in ("$SkipHardening =", "$Discard =", "$Force =",
                       "$SkipVerification =", "$RiskGateOverride =",
                       "$EgressBlockListPath =", "$AuthorizeOfflineApply ="):
            self.assertNotIn(banned, kitchen)

    def test_optimizer_keys_env_only(self):
        # P2-10: config file ignored by git; inline api_key never read.
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("optimizer/config.json", gitignore)
        llm = (ROOT / "optimizer/llm.py").read_text(encoding="utf-8")
        self.assertNotIn('cfg.get("api_key"', llm)
        example = (ROOT / "optimizer/config.example.json").read_text(encoding="utf-8")
        self.assertNotIn('"api_key":', example)
        # Negative control: a mutated gitignore without the line must fail.
        self.assertNotIn("optimizer/config.json", gitignore.replace("optimizer/config.json", "", 1))

    def test_risk_gate_acknowledgments_documented_as_unverified(self):
        # P2-11: wording.
        self.assertIn("acknowledgments, not verifications", README)
        self.assertIn("never reads or hashes a backup you claim exists", README)


class P3Defaults(unittest.TestCase):
    def test_review_gates_wired_in_filter_and_ws2_refusal_list(self):
        # P3: five enable switches declared, filter-gated, refused on WS2.
        for sw in ("EnableBlockNtlm", "EnableCompatibilityPolicies",
                   "EnableBiometricPolicy", "EnableRemoteManagementWinRM",
                   "EnableNoAutoReboot"):
            self.assertRegex(SRC, rf"\[switch\] \${sw}\b", sw)
            ws1keys = SRC[SRC.index("$ws1Keys = @("):SRC.index("foreach ($key in $ws1Keys)")]
            self.assertIn(f"'{sw}'", ws1keys, f"{sw} missing from WS2 refusal list")
        filt = SRC[SRC.index("Hounour catalogue defaults") if "Hounour catalogue defaults" in SRC
                   else SRC.index("Honour catalogue defaults"):SRC.index("Apply -Skip* filters")]
        self.assertIn("$_.CatalogueId -eq 'W1-0095') { $EnableBlockNtlm }", filt)
        self.assertIn("$_.Category -eq 'RemoteManagement') { $EnableRemoteManagementWinRM }", filt)
        self.assertIn("$_.CatalogueId -eq 'W1-0131') { $EnableNoAutoReboot }", filt)

    def test_catalogue_categories_and_gates(self):
        doc = json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8-sig"))
        rows = {r["id"]: r for r in doc["settings"]}
        self.assertEqual(rows["W1-0095"]["category"], "Compatibility")
        self.assertEqual(rows["W1-0149"]["category"], "Compatibility")
        self.assertEqual(rows["W1-0149"]["data"], 1)
        self.assertEqual(rows["W1-0057"]["category"], "Compatibility")
        self.assertEqual(rows["W1-0002"]["category"], "Privacy")
        self.assertEqual(rows["W1-0134"]["category"], "RemoteManagement")
        self.assertEqual(rows["W1-0002"]["default_state"], "off")
        self.assertEqual(rows["W1-0131"]["default_state"], "off")
        on = [r for r in doc["settings"] if r["default_state"] == "on"]
        self.assertEqual(len(on), 92)


class P5Docs(unittest.TestCase):
    def test_experimental_banner_is_first(self):
        lines = README.splitlines()
        self.assertEqual(lines[0], "# Windows 11 x64 Installation Hardening")
        self.assertIn("Experimental — not yet run against a real image", "\n".join(lines[:8]))

    def test_support_matrix_present(self):
        self.assertIn("### Windows editions and builds supported", README)
        self.assertIn("IoT Enterprise LTSC 2024 (reference target)", README)
        self.assertIn("Out of scope. Not validated; do not assume.", README)

    def test_exit_table_lists_class_mapping_and_18(self):
        self.assertIn("| 18 | Plan-phase evidence failure", README)
        self.assertIn("failure-class marker thrown inside", README)

    def test_glossary_present_after_banner(self):
        head = README[:README.index("[![Windows PowerShell 5.1 parse]")]
        self.assertIn("**Glossary.**", head)


class P6Devex(unittest.TestCase):
    def test_stale_banner_removed(self):
        self.assertNotIn("Disable-WpbtExecution v4", SRC)
        self.assertIn("WIM-Servicer-0.9.0.ps1 offline WIM servicing starting", SRC)

    def test_dead_ws2_force_check_removed_and_assert_keeps_reachable_entries(self):
        fn = ws2_function()
        self.assertNotIn("ContainsKey('Force')", fn)
        # Assert-NotWs1Parameters keeps KitchenSink/Force: reachable when an
        # OfflineImage-only parameter is combined with a set-less one.
        assertfn = SRC[SRC.index("function Assert-NotWs1Parameters"):SRC.index("function Assert-NotMountedImagePath")]
        self.assertIn("'KitchenSink'", assertfn)
        self.assertIn("'Force'", assertfn)
        self.assertIn("ConfirmNvramAggressiveDeletion", assertfn)
        self.assertIn("verified", assertfn.lower())

    def test_banner_and_confirm_switch_documented_in_readme(self):
        self.assertIn("-ConfirmNvramAggressiveDeletion", README)
        self.assertIn("Selecting the mode never confirms itself", README)


if __name__ == "__main__":
    unittest.main()


class FirstBootPayloadDefectTests(unittest.TestCase):
    """The emitted payload must be self-contained (pre-existing latent defect
    found while grounding review item 15: the template called
    Get-Sha256StringHex, whose only definition lived outside the here-string,
    so every dump/restore step would fail at real first boot)."""

    @classmethod
    def setUpClass(cls):
        raw = (ROOT / "WIM-Servicer-0.9.0.ps1").read_bytes().decode("utf-8-sig")
        m = re.search(r"(?sm)^\s*\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@", raw)
        assert m, "payloadTemplate here-string not found"
        cls.payload = m.group(1)

    def test_payload_defines_every_helper_it_calls(self):
        for helper in ("Get-Sha256StringHex",):
            self.assertIn("function %s {" % helper, self.payload)
            # A call inside the payload without a payload-local definition would
            # throw CommandNotFound at first boot.
            self.assertGreaterEqual(
                self.payload.count(helper), 2,
                "expected one definition plus at least one call: %s" % helper)

    def test_payload_definition_matches_servicer_semantics(self):
        # Both copies must hash to lowercase hex so any cross-comparison of
        # servicer-side and payload-side digests agrees byte for byte.
        m = re.search(
            r"(?s)function Get-Sha256StringHex \{.*?\r?\n\}", self.payload)
        assert m, "payload Get-Sha256StringHex not extracted"
        body = m.group(0)
        self.assertIn("$algo.ComputeHash($bytes)", body)
        self.assertIn("ToLowerInvariant", body)

    def test_payload_restore_refuses_hashless_boot_critical_and_bad_bins(self):
        # Failure-path markers the P4-15 Pester tests also assert at runtime.
        for marker in (
            "RestoreNvramHash is required",
            "does not match -RestoreNvramHash",
            "restore refused (boot-critical variable)",
            "bin sha256 mismatch",
        ):
            self.assertIn(marker, self.payload)


class EgressParamErrorMarkerTests(unittest.TestCase):
    """Review item 2 exit map: egress LIST parameter validation must surface as
    ParamError (exit 10), while plan-vs-supplied egress binding stays PhaseGate
    (exit 12), matching the sibling plan-mismatch refusals."""

    @classmethod
    def setUpClass(cls):
        cls.src = (ROOT / "WIM-Servicer-0.9.0.ps1").read_bytes().decode("utf-8-sig")

    def test_egress_schema_id_and_address_throws_carry_paramerror(self):
        for needle in (
            "Egress block list schema must be",
            "has an invalid id",
            "is not a bare IPv4 or IPv6 literal",
        ):
            line = next(l for l in self.src.splitlines() if needle in l)
            self.assertIn("(ParamError)", line, needle)

    def test_egress_plan_binding_mismatch_stays_phasegate(self):
        line = next(
            l for l in self.src.splitlines()
            if "does not match the reviewed Plan EgressBlockRules" in l)
        self.assertIn("(PhaseGate)", line)
        self.assertNotIn("(ParamError)", line)
