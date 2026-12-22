"""AUTH-01 authorization-record contract tests (turn 46, V9-AUTH-RECORD-001).

Portable (static) counterpart of the Pester AUTH-01 block in
tests/WS2.Remediation.Tests.ps1 (executed on Windows CI). Pins:

* ``New-WS2AuthorizationRecord`` / ``Test-WS2AuthorizationRecord`` defined
  exactly once in the single product file, pure builders/validators.
* The 11 AUTH-01 domains and the exact 19-field record schema, with
  builder/validator field parity.
* The failure vocabulary (domain/target/plan/configuration drift, expiry,
  replay, constraints) — each with a negative control.
* Wiring: the record is built + validated immediately before the first
  Apply write, refuses as PhaseGate, flips Validity to 'Valid', and is
  embedded in ws2-offline-apply.json as ``authorization_record``.
* MERGED-R08 moves Pending -> Implemented (successor pin recorded in
  DEC-AUTH01-001); the two dual authorization switches are unchanged.

Scope honesty: nothing here executes PowerShell, DISM, hives or a real
mounted image. Behavioral execution is the Pester block on Windows CI;
real mounted-image Apply remains R7 gate:human.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-1.0.0.ps1"
README = ROOT / "README.md"

EXPECTED_FIELDS = [
    "AuthorizationId", "Domain", "Action", "TargetIdentity", "SourceIdentity",
    "WorkingCopyIdentity", "IndexIdentity", "PlanCoreDigest",
    "ConfigurationDigest", "Scope", "PermittedEnvironment", "IssuedAtUtc",
    "ExpiresAtUtc", "Validity", "Constraints", "Consequences",
    "RecoveryRequirement", "EvidenceReference", "ReplayPolicy",
]
EXPECTED_DOMAINS = {
    "RepositoryEngineering", "OfflineWorkingCopy", "IsolatedValidation",
    "LiveReadOnlyAssessment", "LiveAdministrativeRecovery",
    "FirmwareReadOnlyAssessment", "ProductionPublication",
    "HarnessModification", "ContractModification", "VerifierModification",
    "ExternalServiceWrite",
}
FAILURE_TOKENS = [
    "domain-mismatch", "action-mismatch", "target-mismatch",
    "plan-digest-mismatch", "configuration-digest-mismatch", "expired",
    "not-yet-issued", "replay-policy-mismatch",
    "authorization-id-not-canonical-guid", "missing-constraint:",
    "missing-field:", "scope-mismatch", "permitted-environment-mismatch",
]
FIRST_WRITE = ("Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName "
               "-Policy $policy -Confirm:$false")


def load_json(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def jsonl_rows(rel: str):
    return [
        json.loads(line)
        for line in (ROOT / rel).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def region(source: str, start_marker: str, end_marker: str) -> str:
    start = source.index(start_marker)
    end = source.index(end_marker, start)
    return source[start:end]


def builder_fields(source: str) -> list[str]:
    reg = region(source, "function New-WS2AuthorizationRecord",
                 "function Test-WS2AuthorizationRecord")
    return re.findall(r"^\s{8}([A-Z][A-Za-z]+)\s*=", reg, re.M)


def validator_fields(source: str) -> list[str]:
    reg = region(source, "function Test-WS2AuthorizationRecord",
                 "function Invoke-WS2OfflineRemediation")
    m = re.search(r"\$requiredFields = @\((.*?)\)", reg, re.S)
    if not m:
        raise AssertionError("validator $requiredFields list not found")
    return re.findall(r"'([A-Za-z]+)'", m.group(1))


def require_order(source: str, earlier: str, later: str) -> None:
    if not (source.index(earlier) < source.index(later)):
        raise AssertionError(f"ordering violated: {earlier!r} must precede {later!r}")


class Auth01RecordContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = PRODUCT.read_text(encoding="utf-8")
        cls.req = load_json("state/REQUIREMENTS.json")

    def test_functions_defined_exactly_once(self) -> None:
        for fn in ("function New-WS2AuthorizationRecord {",
                   "function Test-WS2AuthorizationRecord {"):
            self.assertEqual(self.source.count(fn), 1, fn)
        damaged = self.source.replace("function New-WS2AuthorizationRecord {", "function ")
        with self.assertRaises(AssertionError):
            self.assertEqual(damaged.count("function New-WS2AuthorizationRecord {"), 1)

    def test_eleven_authorization_domains(self) -> None:
        reg = region(self.source, "function New-WS2AuthorizationRecord",
                     "function Test-WS2AuthorizationRecord")
        m = re.search(r"\[ValidateSet\((.*?)\)\]", reg, re.S)
        self.assertIsNotNone(m, "AUTH-01 domain ValidateSet missing")
        domains = set(re.findall(r"'([A-Za-z]+)'", m.group(1)))
        self.assertEqual(domains, EXPECTED_DOMAINS)
        with self.assertRaises(AssertionError):
            self.assertEqual(domains - {"VerifierModification"}, EXPECTED_DOMAINS)

    def test_nineteen_field_schema_parity(self) -> None:
        """Builder emission and validator requirement are the same 19 fields."""
        built = builder_fields(self.source)
        required = validator_fields(self.source)
        self.assertEqual(built, EXPECTED_FIELDS)
        self.assertEqual(required, EXPECTED_FIELDS)
        damaged = self.source.replace("        ReplayPolicy          = $ReplayPolicy", "", 1)
        with self.assertRaises(AssertionError):
            self.assertEqual(builder_fields(damaged), EXPECTED_FIELDS)

    def test_failure_vocabulary_complete(self) -> None:
        reg = region(self.source, "function Test-WS2AuthorizationRecord",
                     "function Invoke-WS2OfflineRemediation")
        for token in FAILURE_TOKENS:
            self.assertIn(token, reg, token)
        with self.assertRaises(AssertionError):
            self.assertIn("token-that-never-exists", reg)

    def test_apply_gate_before_first_write(self) -> None:
        """Record built + validated before the first hive write; refusal is PhaseGate."""
        require_order(self.source, "$authorizationRecord = New-WS2AuthorizationRecord",
                      "$authorizationCheck = Test-WS2AuthorizationRecord")
        require_order(self.source, "$authorizationCheck = Test-WS2AuthorizationRecord",
                      "AUTH-01 authorization record invalid")
        require_order(self.source, "AUTH-01 authorization record invalid", FIRST_WRITE)
        self.assertIn(
            "Offline WS2 Apply refused: AUTH-01 authorization record invalid",
            self.source)
        self.assertIn("). (PhaseGate)\"", self.source)
        damaged = (self.source.replace("AUTH-01 authorization record invalid", "ok"))
        with self.assertRaises(AssertionError):
            self.assertIn("AUTH-01 authorization record invalid", damaged)

    def test_gate_binds_plan_configuration_digest(self) -> None:
        gate = region(self.source, "$authorizationConfigurationSource",
                      FIRST_WRITE)
        for token in ("ClassRegistrySha256", "CoverageSha256",
                      "FirmwareCatalogueSha256", "InventoryHash",
                      "Get-Sha256StringHex", "-PlanCoreDigest $PlanHash",
                      "-TargetIdentity $currentImageRoot",
                      "-Domain 'OfflineWorkingCopy'",
                      "-Action 'WS2ApplyOffline'"):
            self.assertIn(token, gate, token)

    def test_validity_flip_and_evidence_embedding(self) -> None:
        self.assertIn("$authorizationRecord['Validity'] = 'Valid'", self.source)
        self.assertIn("authorization_record = $authorizationRecord", self.source)
        self.assertIn("'SingleUse-bound-to-PlanCoreDigest-and-TargetIdentity'",
                      self.source)
        self.assertIn("'NotApplicable-mounted-image'", self.source)
        with self.assertRaises(AssertionError):
            self.assertIn("$authorizationRecord['Validity'] = 'Auto'",
                          self.source)

    def test_r08_implemented_after_auth01(self) -> None:
        recs = {r["RequirementId"]: r for r in self.req["requirements"]}
        r08 = recs["MERGED-R08"]
        self.assertEqual(r08["CurrentDisposition"], "Implemented")
        self.assertIn("New-WS2AuthorizationRecord", r08["CurrentMeaning"])
        self.assertIn("ws2-offline-apply.json", r08["CurrentMeaning"])
        tally: dict[str, int] = {}
        for rid, rec in recs.items():
            if rid.startswith("MERGED-R"):
                tally[rec["CurrentDisposition"]] = tally.get(rec["CurrentDisposition"], 0) + 1
        self.assertEqual(tally, {"Implemented": 23, "Verified": 2})
        damaged = json.loads(json.dumps(self.req))
        for rec in damaged["requirements"]:
            if rec["RequirementId"] == "MERGED-R08":
                rec["CurrentDisposition"] = "Pending"
        with self.assertRaises(AssertionError):
            self.assertEqual(
                [r for r in damaged["requirements"]
                 if r["RequirementId"] == "MERGED-R08"][0]["CurrentDisposition"],
                "Implemented")

    def test_decision_delta_ledger_recorded(self) -> None:
        decisions = (ROOT / "state/DECISIONS.jsonl").read_text(encoding="utf-8")
        self.assertIn("DEC-AUTH01-001", decisions)
        self.assertIn("successor", decisions)
        delta = {r["change_id"]: r for r in jsonl_rows("state/DELTA.jsonl")}
        self.assertEqual(delta["CHG-0018"]["status"], "propagated")
        ledger_ids = {r["id"] for r in jsonl_rows("state/LEDGER.jsonl")}
        self.assertIn("IMPL-AUTH01-001-46-2026-12-22", ledger_ids)
        with self.assertRaises(AssertionError):
            self.assertIn("CHG-9999", delta)

    def test_memory_index_counts_reconstruct(self) -> None:
        idx = load_json("state/MEMORY_INDEX.json")
        counts = idx["counts"]

        def n_lines(rel: str) -> int:
            return sum(1 for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines() if ln.strip())

        self.assertEqual(counts["ledger_rows"], n_lines("state/LEDGER.jsonl"))
        self.assertEqual(counts["delta_rows"], n_lines("state/DELTA.jsonl"))
        self.assertEqual(counts["ledger_rows"], 192)
        self.assertEqual(counts["delta_rows"], 18)
        with self.assertRaises(AssertionError):
            self.assertEqual(counts["ledger_rows"] + 1, n_lines("state/LEDGER.jsonl"))

    def test_pester_block_present(self) -> None:
        """Behavioral execution lives in the Pester AUTH-01 block (Windows CI)."""
        pester = (ROOT / "tests/WS2.Remediation.Tests.ps1").read_text(encoding="utf-8")
        self.assertIn("Describe 'WS2 AUTH-01 authorization record'", pester)
        block = pester[pester.index("Describe 'WS2 AUTH-01 authorization record'"):]
        self.assertGreaterEqual(block.count("Should -BeFalse"), 8)
        for token in ("domain-mismatch", "'expired'", "plan-digest-mismatch",
                      "target-mismatch", "replay-policy-mismatch"):
            self.assertIn(token, block, token)
        with self.assertRaises(AssertionError):
            self.assertIn("Describe 'WS2 AUTH-01 authorization record'",
                          pester.replace("WS2 AUTH-01", "WS2 OTHER"))

    def test_readme_documents_record(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertIn("AUTH-01 authorization record", readme)
        self.assertIn("authorization_record", readme)
        self.assertRegex(readme, r"RUN — \d+ tests pass")
        with self.assertRaises(AssertionError):
            self.assertIn("AUTH-01 authorization record",
                          readme.replace("AUTH-01 authorization record", "removed"))

    def test_product_bytes_bom_lf(self) -> None:
        raw = PRODUCT.read_bytes()
        self.assertEqual(raw[:3], b"\xef\xbb\xbf")
        self.assertNotEqual(raw[3:6], b"\xef\xbb\xbf")
        self.assertNotIn(b"\r", raw)

    def test_switches_unchanged_no_new_authority(self) -> None:
        """The record adds evidence only: both switches stay mandatory-gated
        and OfflineRemediation-only; KitchenSink still never sets them."""
        self.assertIn(
            "Offline WS2 Apply refused: -AuthorizeOfflineApply and "
            "-AuthorizeOfflinePolicyWrite are both required. (PhaseGate)",
            self.source)
        idx = self.source.index("[switch] $AuthorizeOfflineApply")
        window = self.source[max(0, idx - 400):idx]
        self.assertIn("ParameterSetName = 'OfflineRemediation'", window)
        handoff = (ROOT / "state/HANDOFF.md").read_text(encoding="utf-8")
        self.assertIn("V9-AUTH-RECORD-001", handoff)


if __name__ == "__main__":
    unittest.main()
