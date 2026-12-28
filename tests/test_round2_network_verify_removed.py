"""Round 2 pin (F-R2-15): the optional network-verify step is removed, not implemented.

Operator decision: drop the feature rather than add a network opt-in. The first-boot payload
must make no outbound connection and must not carry the switch, the target list, the step, or
the step id. This departs from spec L3165 ("Explicit -AllowNetworkVerify opt-in"); it is recorded
as a spec deviation in docs/stress-test-round1-r12.md. Source contract only; UNEXECUTED on Windows.
"""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel, bom=False):
    return (ROOT / rel).read_text(encoding="utf-8-sig" if bom else "utf-8")


class NetworkVerifyRemoved(unittest.TestCase):
    def setUp(self):
        self.src = read("WIM-Servicer-2.0.0.ps1", bom=True)

    def test_no_switch_or_targets_in_servicer(self):
        for token in ("AllowNetworkVerify", "NetworkVerifyTargets", "network_verify_targets"):
            with self.subTest(token=token):
                self.assertNotIn(token, self.src)

    def test_no_dangling_reads_of_removed_variables(self):
        # CI Pester (run 52238720473) caught a read of $targets left behind by the first removal:
        # StrictMode throws on it. Whole-file scan, not a line range.
        self.assertNotIn("$targets", self.src)
        self.assertNotIn("network_target_count", self.src)
        self.assertNotIn("$NetworkVerifyTargets", self.src)

    def test_no_step_function_or_dispatch(self):
        self.assertNotIn("Invoke-NetworkVerifyStep", self.src)
        self.assertNotIn("'network_verify'", self.src)
        self.assertNotIn("TcpClient", self.src)

    def test_steps_are_the_four_remaining(self):
        i = self.src.index("steps                     = @(")
        block = self.src[i:i + 600]
        self.assertIn("id = 'verify_policy'; type = 'verify_policy' }\n", block)
        self.assertNotIn("network", block)

    def test_pester_expects_four_steps(self):
        # CI Pester (run 52239773196) expected 5 steps; the payload now has 4. Pester does not run locally.
        ps = read("tests/FirstBootPayload.Tests.ps1")
        self.assertIn("@($cfg.steps).Count | Should -Be 4", ps)
        self.assertNotIn("@($cfg.steps).Count | Should -Be 5", ps)

    def test_catalogue_and_optimizer_no_longer_reference_it(self):
        actions = json.loads(read("catalog/actions.json"))
        self.assertNotIn("Invoke-NetworkVerifyStep", json.dumps(actions))
        self.assertNotIn("AllowNetworkVerify", read("optimizer/domains/win11_hardening.py"))

    def test_readme_no_longer_promises_the_switch(self):
        readme = read("README.md")
        self.assertNotIn("unless `-AllowNetworkVerify`", readme)
        self.assertNotIn("network-verify switch", readme)


if __name__ == "__main__":
    unittest.main()
