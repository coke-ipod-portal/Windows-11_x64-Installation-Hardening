#!/usr/bin/env python3
"""-KitchenSink meta-switch contract (portable, static).

One flag enables every explicit OfflineImage opt-in capability without
weakening any safety gate. Guards, all with mutation negative controls:

* the parameter is declared once, OfflineImage-only;
* the Main expansion fills exactly the enabled set (extras detector), each
  assignment presence-guarded so an explicit `-<name>:$false` opt-out
  survives the expansion (validated at runtime by the PS5.1 preview
  harness's opt-out child run);
* safety-relevant parameters (Skip*, -Discard, -Force, -SkipVerification,
  NvramMode escalation, WS2 authorizations / risk-gate, operator-supplied
  paths) are never assigned by the expansion;
* every assigned name is a declared switch, and no reader ever uses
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
SRC = (ROOT / "WIM-Servicer-0.1.0.ps1").read_text(encoding="utf-8")

ENABLED = [
    "Backup",
    "EnableWorkplacePageHide",
    "EnableStoreAutoUpdateRestriction",
    "EnableNetworkProtection",
]

# Review P2-9: -KitchenSink must never imply unverified/staged or unsourced
# capabilities. These names may appear only in the disclosure text, never as
# assignments, and the expansion's extras detector (exact-set equality above)
# fails if any of them is smuggled back in.
NEVER_IMPLIED = [
    "EnableUnverifiedWorkplaceJoinValue",
    "EnableUnverifiedWpbtValue",
    "EnableUnsourcedCatalogueRows",
    "StageFirstBootPayload",
    "StageFirstLogonTask",
]

FORBIDDEN = [
    "EnableBlockNtlm",
    "EnableCompatibilityPolicies",
    "EnableBiometricPolicy",
    "EnableRemoteManagementWinRM",
    "EnableNoAutoReboot",
    "SkipEdge",
    "SkipWindowsAI",
    "SkipPrivacy",
    "SkipAntiMDM",
    "SkipHardening",
    "SkipWindowsUpdate",
    "SkipStoreAutoUpdate",
    "SkipVerification",
    "Discard",
    "Force",
    "EgressBlockListPath",
    "RiskGateOverride",
    "AuthorizeOfflineApply",
    "AuthorizeOfflinePolicyWrite",
    "OfflineRecoverySourceAvailable",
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
        header = SRC[max(0, start - 900):start]
        self.assertIn("ParameterSetName = 'OfflineImage'", header)
        self.assertNotIn("ParameterSetName = 'OfflineRemediation']", header.split("\n    [Parameter")[-1])

    def test_expansion_enables_exact_set_with_extras_detector(self):
        body = _expansion(SRC)
        self.assertEqual(_assigned(body), sorted(ENABLED))
        # Negative controls: the detector must flag a dropped opt-in and a
        # smuggled one, so the equality above cannot rot silently.
        dropped = re.sub(r".*\$Backup = \$true.*\n", "", body, count=1)
        self.assertNotEqual(_assigned(dropped), sorted(ENABLED))
        smuggled = body + "\n        $SkipHardening = $true"
        self.assertNotEqual(_assigned(smuggled), sorted(ENABLED))

    def test_expansion_honors_explicit_opt_outs(self):
        body = _expansion(SRC)
        for name in ENABLED:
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
            with self.subTest(name=name):
                self.assertNotIn("PSBoundParameters.ContainsKey('" + name + "')", outside)
                self.assertNotIn("$PSBoundParameters['" + name + "']", SRC)
                self.assertNotIn('$PSBoundParameters["' + name + '"]', SRC)

    def test_expansion_never_implies_staging_or_unsourced_rows(self):
        body = _expansion(SRC)
        for name in NEVER_IMPLIED:
            with self.subTest(name=name):
                self.assertNotRegex(
                    body, r"\$" + name + r"\s*=\s*\$true",
                    "review P2-9: -KitchenSink must not enable " + name,
                )
                self.assertNotIn(
                    "if (-not $PSBoundParameters.ContainsKey('%s')) { $%s = $true }" % (name, name),
                    body,
                )
                # The run log must still disclose the deliberate exclusion.
                self.assertIn(name, body)

    def test_expansion_never_touches_gates_or_paths(self):
        body = _expansion(SRC)
        for name in FORBIDDEN:
            with self.subTest(name=name):
                self.assertNotRegex(body, r"\$" + name + r"\s*=")
                self.assertNotIn("$" + name, body)
        # NvramMode: no variable assignment (the disclosure text names it with
        # a dash, which is intentional documentation).
        self.assertNotIn("$NvramMode", body)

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

    def test_expansion_runs_inside_non_dot_sourced_main_guard(self):
        guard = SRC.find("if ($MyInvocation.InvocationName -ne '.')")
        self.assertGreater(guard, 0)
        expansion = SRC.find("if ($KitchenSink) {")
        self.assertGreater(expansion, guard, "expansion must run inside the main guard")
        self.assertEqual(SRC.find("if ($KitchenSink) {"), expansion,
                         "no expansion may exist before the dot-source guard")

    def test_help_and_readme_document_the_switch_exclusions_and_opt_out(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("`-KitchenSink`", readme)
        self.assertIn("**17b.", readme)
        self.assertIn("# Backup + reversible Enable* opt-ins only", readme)
        self.assertIn("opts that one out", readme)
        self.assertIn("operator-supplied `Skip*` still wins", readme)
        self.assertIn("commit-time `-Backup` requirement", readme)
        self.assertIn("-KitchenSink -WhatIf", SRC)  # comment-help example
        # The phrases below live in the comment-based help block (a second <#
        # block after the PSScriptInfo header), so assert them directly.
        self.assertIn("-KitchenSink enables the sourced, reversible opt-in capability switches", SRC)
        self.assertIn("it never stages payloads or unsourced catalogue rows", SRC)
        self.assertIn("no Skip*", SRC)
        self.assertIn("operator-supplied paths are never set", SRC)
        self.assertIn("-<name>:$false alongside -KitchenSink opts that one flag", SRC)
        # The run log must disclose the expansion and the unchanged gates.
        self.assertIn("-KitchenSink enabled explicit opt-ins:", SRC)
        self.assertIn("-EgressBlockListPath (operator-supplied)", SRC)
        self.assertIn("operator-supplied Skip* still wins", SRC)


if __name__ == "__main__":
    unittest.main()
