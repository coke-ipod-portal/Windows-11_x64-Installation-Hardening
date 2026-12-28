#!/usr/bin/env python3
"""-KitchenSink meta-switch contract (portable, static).

One flag enables every non-mutually-exclusive explicit OfflineImage opt-in,
unverified option, and destructive-write capability (19th-increment operator
directive). Guards, all with mutation negative controls:

* the parameter is declared once, OfflineImage-only;
* the Main expansion fills exactly the enabled set (extras detector), each
  assignment presence-guarded so an explicit `-<name>:$false` opt-out
  survives the expansion (validated at runtime by the PS5.1 preview
  harness's opt-out child run), plus the NvramMode='Aggressive' string
  assignment which is likewise presence-guarded;
* parameters that are mutually exclusive with maximum scope or weaken a
  safety gate (Skip*, -Discard, -Force, -SkipVerification), WS2-set
  parameters (authorizations / risk-gate acknowledgments), and
  operator-supplied value parameters (-EgressBlockListPath) are never
  assigned by the expansion;
* every assigned switch name is a declared switch, and no reader ever uses
  $PSBoundParameters[name] / ContainsKey(name): after the meta-switch
  assigns a variable its key stays absent, so presence checks are the
  expansion's private opt-out mechanism and nothing else;
* WS2 refuses the parameter via Assert-NotWs1Parameters;
* the expansion runs inside the non-dot-sourced main guard;
* comment-help and README document the switch, its exclusions, and the
  opt-out rule.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "WIM-Servicer-2.0.0.ps1").read_text(encoding="utf-8")

ENABLED = [
    "Backup",
    "EnableWorkplacePageHide",
    "EnableStoreAutoUpdateRestriction",
    "EnableNetworkProtection",
    "EnableBlockNtlm",
    "EnableCompatibilityPolicies",
    "EnableBiometricPolicy",
    "EnableRemoteManagementWinRM",
    "EnableNoAutoReboot",
    "DisableRemoteManagementServices",
    "SetOobeUnattendAnswers",
    "DisableEnrollmentTasks",
    "DisableMdmPlatformServices",
    "RemoveCompanyPortalAppx",
    "DisableEnrollmentUriHandler",
    "RemoveEnrollmentResidue", "RemoveMdmEnrollmentCertificates", "RemoveLegacyMdmResidue",
    "RemoveDeviceJoinIdentity", "RemoveAutopilotProfileResidue", "RemoveIntuneManagementExtension",
    "RemoveNetworkResidue", "RemoveProvisioningPackages", "RemovePolicyTattoo", "RemoveEnrollmentTaskCache",
    "RemoveTokenCache",
    "ExportCompressedCopy",
    "EnableUnverifiedWpbtValue",
    "EnableUnverifiedWorkplaceJoinValue",
    "EnableUnsourcedCatalogueRows",
    "StageFirstBootPayload",
    "DeleteDeviceLinkFirmware",  # A-001 component: skipped without both authority switches; KitchenSink never supplies them
]

# The one string-valued expansion: destructive NVRAM mode, presence-guarded so
# an explicit -NvramMode:<value> keeps the operator's mode.
ENABLED_STRING = ("NvramMode", "Inventory")

# Never assigned by the expansion: mutually exclusive with maximum scope
# (Skip* scope reducers, -Discard mode selector), rejected or weakening
# (-Force throws, -SkipVerification weakens verification), WS2-set fact
# assertions/authorizations, and operator-supplied value parameters whose
# values must never be invented.
NEVER_IMPLIED = [
    "Discard",
    "Force",
    "SkipVerification",
    "EgressBlockListPath",
    "RiskGateOverride",
    "AuthorizeOfflineApply",
    "AuthorizeOfflinePolicyWrite",
    "OfflineRecoverySourceAvailable",
    "SkipCertificateInventory",
]

# Scope reducers: never assigned; disclosed collectively as "Skip*" (any
# operator-supplied Skip* still wins at catalogue-filter time).
SKIP_REDUCERS = [
    "SkipEdge",
    "SkipWindowsAI",
    "SkipPrivacy",
    "SkipAntiMDM",
    "SkipHardening",
    "SkipWindowsUpdate",
    "SkipStoreAutoUpdate",
]


def _expansion(src):
    match = re.search(r"if \(\$KitchenSink\) \{(.*?)\n    \}", src, re.DOTALL)
    if match is None:
        raise AssertionError("if ($KitchenSink) expansion block missing")
    return match.group(1)


def _assigned(body):
    return sorted(re.findall(r"\$(\w+) = \$true", body))


class KitchenSinkContract(unittest.TestCase):
    def test_parameter_declared_once_offlineimage_only(self):
        self.assertEqual(SRC.count("[switch] $KitchenSink,"), 1)
        start = SRC.rfind("[switch] $KitchenSink,", 0, SRC.find("# Main"))
        header = SRC[max(0, start - 1400):start]
        self.assertIn("ParameterSetName = 'OfflineImage'", header)
        self.assertNotIn("ParameterSetName = 'OfflineRemediation']", header.split("\n    [Parameter")[-1])

    def test_expansion_enables_exact_set_with_extras_detector(self):
        body = _expansion(SRC)
        self.assertEqual(_assigned(body), sorted(ENABLED))
        # The string assignment is exact and presence-guarded.
        self.assertIn(
            "if (-not $PSBoundParameters.ContainsKey('NvramMode')) { $NvramMode = 'Inventory' }",
            body,
        )
        self.assertEqual(body.count("$NvramMode = 'Inventory'"), 1)
        # Negative controls: the detector must flag a dropped opt-in and a
        # smuggled one, so the equality above cannot rot silently.
        dropped = re.sub(r".*\$Backup = \$true.*\n", "", body, count=1)
        self.assertNotEqual(_assigned(dropped), sorted(ENABLED))
        smuggled = body + "\n        $SkipHardening = $true"
        self.assertNotEqual(_assigned(smuggled), sorted(ENABLED))

    def test_expansion_honors_explicit_opt_outs(self):
        body = _expansion(SRC)
        # F-R2-11 (operator decision): -KitchenSink always forces Backup; an explicit -Backup:$false is refused.
        self.assertIn("$Backup = $true", body)
        for name in ENABLED:
            if name == "Backup":
                continue
            with self.subTest(name=name):
                self.assertIn(
                    "if (-not $PSBoundParameters.ContainsKey('%s')) { $%s = $true }" % (name, name),
                    body,
                    "assignment must be presence-guarded so -%s:$false survives" % name,
                )
        # Presence checks for enabled names exist ONLY inside the expansion:
        # outside it, a presence test would lie (key absent, variable $true).
        outside = SRC.replace(body, "")
        for name in ENABLED:
            if name == "Backup":
                continue
            with self.subTest(name=name):
                self.assertNotIn("PSBoundParameters.ContainsKey('" + name + "')", outside)
                self.assertNotIn("$PSBoundParameters['" + name + "']", SRC)
                self.assertNotIn('$PSBoundParameters["' + name + '"]', SRC)

    def test_expansion_never_implies_mutually_exclusive_or_weakening_flags(self):
        body = _expansion(SRC)
        for name in NEVER_IMPLIED:
            with self.subTest(name=name):
                self.assertNotRegex(
                    body, r"\$" + name + r"\s*=\s*",
                    "KitchenSink must not assign " + name,
                )
                self.assertNotIn("$" + name, body)
                # The run log must still disclose the deliberate exclusion.
                self.assertIn(name, body)
        for name in SKIP_REDUCERS:
            with self.subTest(name=name):
                self.assertNotRegex(body, r"\$" + name + r"\s*=\s*")
                self.assertNotIn("$" + name, body)
        # The Skip* family is disclosed collectively with its opt-out rule.
        self.assertIn("Skip*", body)
        self.assertIn("operator-supplied Skip* still wins", body)

    def test_enabled_names_are_declared_switches(self):
        for name in ENABLED:
            with self.subTest(name=name):
                self.assertRegex(SRC, r"\[switch\] \$" + name + r"\b")

    def test_ws2_refuses_the_meta_switch(self):
        start = SRC.find("function Assert-NotWs1Parameters")
        self.assertGreater(start, 0)
        seg = SRC[start:start + 3000]
        self.assertIn("'KitchenSink'", seg)
        for name in ENABLED:
            with self.subTest(name=name):
                self.assertIn("'" + name + "'", seg)
        self.assertIn("'NvramMode'", seg)

    def test_expansion_runs_inside_non_dot_sourced_main_guard(self):
        guard = SRC.find("if ($MyInvocation.InvocationName -ne '.')")
        self.assertGreater(guard, 0)
        expansion = SRC.find("if ($KitchenSink) {")
        self.assertGreater(expansion, guard, "expansion must run inside the main guard")
        self.assertEqual(SRC.find("if ($KitchenSink) {"), expansion,
                         "no expansion may exist before the dot-source guard")

    def test_destructive_nvram_modes_removed_per_v8_safe03(self):
        # v8.0.0 SAFE-03/FW-15/FW-23: destructive modes and ack switch are gone.
        self.assertNotIn("ConfirmNvramAggressiveDeletion", SRC)
        self.assertNotIn("'EnrollmentOnly'", SRC)
        self.assertNotIn("'Aggressive'", SRC)
        self.assertIn("[ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]", SRC)

    def test_preview_harness_tokens_are_preview_reachable(self):
        """CI-19th failure class (fp recorded in LEDGER): a harness token that
        names output from a code path the preview never reaches (the nested
        emission plan runs only on real applies) fails the PS5.1 preview step
        with no local pwsh to catch it first. Every KitchenSink-preview token
        must appear in the preview-reachable slice of the servicer: from the
        expansion block through the WhatIf block's terminal return."""
        harness = (ROOT / "tests" / "preview-powershell51.ps1").read_text(encoding="utf-8")
        start = SRC.find("if ($KitchenSink) {")
        end = SRC.find("Preview only: no log, backup, directory, mount or registry writes.")
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        slice_src = SRC[start:end]
        # Both token arrays in the harness (main KitchenSink preview + opt-out run).
        arrays = re.findall(r"foreach \(\$token in @\((.*?)\)\) \{", harness, re.DOTALL)
        self.assertGreaterEqual(len(arrays), 2)
        checked = 0
        for arr in arrays[:2]:
            for token in re.findall(r"'([^']+)'", arr):
                if token.startswith("backup="):
                    # Runtime-rendered from the Plan line's backup=$Backup.
                    needle = "backup=$Backup"
                else:
                    needle = token
                with self.subTest(token=token):
                    self.assertIn(needle, slice_src,
                                  "preview-harness token not reachable in the preview path: " + token)
                checked += 1
        self.assertGreaterEqual(checked, 8)

    def test_help_and_readme_document_the_switch_exclusions_and_opt_out(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("`-KitchenSink`", readme)
        self.assertIn("**17b.", readme)
        self.assertIn("opts that one out", readme)
        self.assertIn("operator-supplied `Skip*` still wins", readme)
        self.assertIn("commit-time `-Backup` requirement", readme)
        self.assertIn("-KitchenSink -WhatIf", SRC)  # comment-help example
        # The phrases below live in the comment-based help block (a second <#
        # block after the PSScriptInfo header), so assert them directly.
        self.assertIn("-KitchenSink enables every non-mutually-exclusive", SRC)
        self.assertIn("runtime-staging opt-ins (-StageFirstBootPayload", SRC)
        self.assertIn("Never set: Skip*", SRC)
        self.assertIn("operator-supplied value parameters such as -EgressBlockListPath", SRC)
        self.assertIn("-<name>:$false alongside -KitchenSink opts that one flag", SRC)
        # The run log must disclose the expansion and the unchanged gates.
        self.assertIn("-KitchenSink enabled maximum explicit opt-ins:", SRC)
        self.assertIn("-EgressBlockListPath (operator-supplied value; never invented)", SRC)
        self.assertIn("operator-supplied Skip* still wins", SRC)


if __name__ == "__main__":
    unittest.main()
