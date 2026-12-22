"""Defensive Windows Engineering Agent v9.0.0 contract tests (turn 44).

Two suites in one module:

* ``FoundationTests`` — the initial production increment as executable
  source/state contracts: PS 5.1 entry point, version contract, parameter
  sets, side-effect-free dot-sourcing, read-only default, strict no-write
  preview routing, structured outcomes, error classification, evidence
  objects, authorization-domain separation, guarded refusals.  Item 12 of
  the increment (executable positive and negative tests) is the suite
  itself plus the existing 905-test battery; every helper here takes
  content so mutated inputs double as negative controls.

* ``InvariantTests`` — v9 section 25.4 invariants I61..I90 as strongest
  valid executable proxies (section 25.4 tail: where semantic verification
  cannot be automated completely, the proxy runs and the remaining
  verification requirement is preserved in the method docstring).

Scope honesty: nothing here executes PowerShell, DISM, firmware, or a real
image.  Windows-runtime claims stay gate:human / CI.  The AUTH-01
AuthorizationId/Domain/Action evidence-record schema was implemented in
turn 46 (V9-AUTH-RECORD-001; tests/test_auth01_authorization_record.py +
Pester AUTH-01 block).
"""
from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-1.0.0.ps1"
README = ROOT / "README.md"

IMPL_ENUM = {
    "NotStarted", "Designed", "PartiallyImplemented",
    "Implemented", "RefusalImplemented", "Unavailable",
}
VERIF_ENUM = {
    "Unverified", "PartiallyVerified", "VerifiedWithinScope",
    "VerificationFailed", "VerificationBlocked", "VerificationStale",
}
# ExecutionStatus has no spec-defined enum (v9 section 1.3 lists only the
# implementation and verification enums); this engineering-defined set is
# recorded in state/DECISIONS.jsonl DEC-V9-001 and asserted here so the
# interpretation is executable rather than implied.
EXEC_ENUM = {"NotExecuted", "SyntheticOnly", "CISyntheticOnly", "LabExecuted"}
DISPOSITION_ENUM = {
    "Implemented", "Verified", "Pending", "Blocked",
    "NotApplicable", "SupersededWithAuthority",
}


def require_all(text: str, needles: list[str], label: str) -> None:
    """Positive control: every needle must occur in text (AssertionError else)."""
    missing = [n for n in needles if n not in text]
    if missing:
        raise AssertionError(f"{label}: missing {missing!r}")


def require_none(text: str, needles: list[str], label: str) -> None:
    """Negative control helper: no needle may occur in text."""
    present = [n for n in needles if n in text]
    if present:
        raise AssertionError(f"{label}: forbidden content {present!r}")


def load_json(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


class FoundationTests(unittest.TestCase):
    """Initial production increment, v9-adopted: 11 source/state contracts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.source = PRODUCT.read_text(encoding="utf-8")
        cls.head = cls.source[:4000]

    def test_f01_entry_point_ps51_desktop(self) -> None:
        """PS-01: #Requires pins Version 5.1 and Desktop edition at the entry point."""
        require_all(
            self.head,
            ["#Requires -Version 5.1", "#Requires -PSEdition Desktop"],
            "f01 entry point",
        )
        damaged = self.head.replace("#Requires -Version 5.1", "")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["#Requires -Version 5.1"], "f01 negative")

    def test_f02_version_contract_sites_agree(self) -> None:
        """VERSION-01: filename, $Script:Version, .VERSION help, payload banner agree."""
        m = re.search(r"\$Script:Version = '([^']+)'", self.source)
        self.assertIsNotNone(m, "no $Script:Version declaration")
        version = m.group(1)
        self.assertEqual(PRODUCT.name, f"WIM-Servicer-{version}.ps1")
        require_all(
            self.source,
            [
                f".VERSION {version}",
                f"$script:PayloadVersion = '{version}'",
                f"WIM-Servicer-{version}.ps1 offline WIM servicing starting.",
                "script_version",
            ],
            "f02 version sites",
        )
        self.assertRegex(
            self.source, r"script_version\s+= \$Script:Version",
            "evidence manifest must reference $Script:Version, not a literal",
        )
        with self.assertRaises(AssertionError):
            # filename check recomputed against a mutated version must fail
            self.assertEqual(PRODUCT.name, "WIM-Servicer-9.9.9.ps1")

    def test_f03_parameter_sets_separate_operations(self) -> None:
        """PS-02: incompatible operations live in incompatible parameter sets."""
        require_all(
            self.source,
            [
                "DefaultParameterSetName = 'OfflineImage'",
                "ParameterSetName = 'OfflineRemediation'",
                "Position = 0, HelpMessage = 'Specify the .wim file to mount when invoking the servicing operation', ParameterSetName = 'OfflineImage'",
                "ParameterSetName = 'OfflineRemediation', HelpMessage = 'Authorize the offline Apply of selected re-enrollment-reduction policy values to the mounted image.'",
            ],
            "f03 parameter sets",
        )
        damaged = self.source.replace("ParameterSetName = 'OfflineRemediation'", "ParameterSetName = 'OfflineImage'")
        with self.assertRaises(AssertionError):
            # after collapse both markers must no longer be distinguishable
            require_all(
                damaged.replace("DefaultParameterSetName = 'OfflineImage'", ""),
                ["ParameterSetName = 'OfflineRemediation'"],
                "f03 negative",
            )

    def test_f04_dot_source_is_side_effect_free(self) -> None:
        """PS-04: main flow and exit are gated behind InvocationName guards."""
        guards = self.source.count("if ($MyInvocation.InvocationName -ne '.') {")
        self.assertGreaterEqual(guards, 2, "expected WS2-entry and final-exit guards")
        require_all(self.source, ["exit $script:ExitCode"], "f04 exit guard")
        damaged = self.source.replace("if ($MyInvocation.InvocationName -ne '.') {", "if ($true) {")
        with self.assertRaises(AssertionError):
            self.assertEqual(
                damaged.count("if ($MyInvocation.InvocationName -ne '.') {"), guards
            )

    def test_f05_readonly_default_and_strict_no_write_preview(self) -> None:
        """SAFE-00/PREVIEW-01: ShouldProcess High + the strict no-write preview contract."""
        require_all(
            self.source,
            [
                "SupportsShouldProcess = $true",
                "ConfirmImpact = 'High'",
                "Preview only: no log, backup, directory, mount or registry writes.",
            ],
            "f05 preview contract",
        )
        self.assertEqual(
            self.source.count(
                "Preview only: no log, backup, directory, mount or registry writes."
            ),
            1,
            "preview contract string must be emitted from exactly one site",
        )
        damaged = self.source.replace("Preview only: no log, backup, directory, mount or registry writes.", "")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["Preview only:"], "f05 negative")

    def test_f06_structured_outcome_exit_table(self) -> None:
        """RESULT-01: structured WS2 exit-code table is complete and returned."""
        require_all(
            self.source,
            [
                "Success = 0; ParamError = 10; NotElevated = 11; PhaseGate = 12",
                "PlanHashMismatch = 13; InventoryFailed = 14; ApplyFailed = 15",
                "VerifyUnresolved = 16; RollbackFailed = 17; PlanFailed = 18",
                "return $phaseExitCode",
            ],
            "f06 exit table",
        )
        damaged = self.source.replace("PlanHashMismatch = 13", "PlanHashMismatch = 99")
        with self.assertRaises(AssertionError):
            require_all(
                damaged,
                ["PlanHashMismatch = 13; InventoryFailed = 14; ApplyFailed = 15"],
                "f06 negative",
            )

    def test_f07_error_classification_markers(self) -> None:
        """PS-05: failures carry class markers the dispatcher maps to exit codes."""
        require_all(
            self.source,
            [
                "(ParamError",
                "$ws2FailureCode = 10",
                "(PhaseGate)",
                "Plan hash mismatch",
            ],
            "f07 error classes",
        )
        damaged = self.source.replace("$ws2FailureCode = 10", "$ws2FailureCode = 0")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["$ws2FailureCode = 10"], "f07 negative")

    def test_f08_evidence_manifest_construction(self) -> None:
        """DATA-02/ART-01: evidence manifest function, version binding, written-flag."""
        require_all(
            self.source,
            [
                "function Write-EvidenceManifest {",
                "$script:EvidenceManifestWritten = $false",
                "Evidence manifest written:",
            ],
            "f08 evidence objects",
        )
        self.assertRegex(
            self.source, r"script_version\s+= \$Script:Version",
            "manifest script_version must derive from $Script:Version",
        )
        damaged = self.source.replace(
            "function Write-EvidenceManifest {", "function Write-EvidenceManifestRenamed {"
        )
        with self.assertRaises(AssertionError):
            require_all(damaged, ["function Write-EvidenceManifest {"], "f08 negative")

    def test_f09_authorization_domain_separation(self) -> None:
        """AUTH-01 (domain separation as implemented): WS2 Apply dual-authorization
        gate, OfflineRemediation-only binding, KitchenSink never sets either switch.

        Turn-46 successor: the AUTH-01 AuthorizationId/Domain/Action/
        TargetIdentity evidence-record schema is now implemented for WS2
        Apply (New/Test-WS2AuthorizationRecord); this foundation test keeps
        asserting the switch-level separation it builds on.
        """
        require_all(
            self.source,
            [
                "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required. (PhaseGate)",
                "Never set by -KitchenSink: Skip*",
                "AuthorizeOfflineApply, AuthorizeOfflinePolicyWrite",
            ],
            "f09 authorization gate",
        )
        idx = self.source.index("[switch] $AuthorizeOfflineApply")
        window = self.source[max(0, idx - 400):idx]
        self.assertIn("ParameterSetName = 'OfflineRemediation'", window)
        self.assertNotIn("ParameterSetName = 'OfflineImage'", window)
        # the refusal prefix occurs 10x across WS2 guards; damage all of them
        damaged = self.source.replace("Offline WS2 Apply refused:", "proceeding:")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["Offline WS2 Apply refused:"], "f09 negative")

    def test_f10_guarded_refusals_for_consequential_ops(self) -> None:
        """PS-06/SAFE-03: unavailable or destructive operations refuse with reason,
        not with an empty implementation or a hidden alias."""
        require_all(
            self.source,
            [
                "'-Force is no longer supported: backups are never overwritten.",
                "Refused deprecated/unsupported NvramMode:",
                "[ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]",
            ],
            "f10 refusals",
        )
        self.assertNotIn("EnrollmentOnly", self.source, "retired destructive mode leaked back")
        damaged = self.source.replace("Refused deprecated/unsupported NvramMode:", "accepting mode:")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["Refused deprecated/unsupported NvramMode:"], "f10 negative")


class InvariantTests(unittest.TestCase):
    """v9 section 25.4: I61..I90 executable proxies with preserved remainders."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.source = PRODUCT.read_text(encoding="utf-8")

    # --- I61/I63: acceptance contracts and candidate independence -----------

    def test_i61_acceptance_contracts_immutable_during_evaluation(self) -> None:
        """Proxy: the optimizer never references INTENT/REQUIREMENTS (the frozen
        acceptance files) and INTENT carries a frozen baseline + checks.
        Preserved remainder: byte-level immutability during a live optimizer run
        (requires executing the optimizer against a watched tree)."""
        optimizer_sources = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted((ROOT / "optimizer").glob("*.py"))
        )
        require_none(
            optimizer_sources,
            ["INTENT.json", "REQUIREMENTS.json"],
            "i61 optimizer must not reference acceptance files",
        )
        intent = load_json("state/INTENT.json")
        self.assertTrue(intent.get("BaselineId"), "i61 baseline not frozen")
        self.assertGreaterEqual(len(intent.get("AcceptanceChecks", [])), 5)
        with self.assertRaises(AssertionError):
            require_none("open('state/INTENT.json','w')", ["INTENT.json"], "i61 negative")

    def test_i62_verifier_changes_require_successor_identities(self) -> None:
        """Proxy: verification identity is pinned (commit + run id + date + scope)
        so any verifier change invalidates the recorded identity.
        Preserved remainder: explicit successor-verifier ids for future
        verifier edits (none occurred in this increment)."""
        ver = load_json("state/VERIFICATION.json")
        self.assertRegex(ver["evaluated_commit_ci"], r"^[0-9a-f]{40}$")
        self.assertIsInstance(ver["ci_run_id"], int)
        self.assertRegex(ver["generated"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertTrue(ver["PlannedChecks"])
        self.assertTrue(set(ver["ExecutedChecks"]) <= set(ver["PlannedChecks"]))
        with self.assertRaises(AssertionError):
            self.assertRegex("not-a-sha", r"^[0-9a-f]{40}$")

    def test_i63_no_candidate_modifies_its_own_acceptance_rules(self) -> None:
        """Proxy: no recorded candidate targets the active acceptance contract
        (INTENT.json), and the IMMUTABLE safety-core registry pins cannot drift.

        The turn-44 registry import (CAND-V9-ADOPT-001 -> state/REQUIREMENTS.json)
        is an explicitly ordered contract registration under the operator mission,
        recorded in DEC-V9-001 — not a candidate editing the criteria used to
        select it; INTENT.json (the frozen acceptance checks) stays forbidden.
        Preserved remainder: runtime guard during a live proposal loop
        (optimizer guards provide PROTECTED_PATH enforcement machinery)."""
        rows = [
            json.loads(line)
            for line in (ROOT / "state" / "CANDIDATES.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 1)
        blob = json.dumps(rows)
        require_none(
            blob,
            ["state/INTENT.json"],
            "i63 candidates must not target the active acceptance contract",
        )
        guards = (ROOT / "optimizer" / "guards.py").read_text(encoding="utf-8")
        self.assertIn("PROTECTED_PATH", guards)
        req = load_json("state/REQUIREMENTS.json")
        by_id = {r["RuleId"]: r for r in req["rules"]}
        # ENG-02 (mutation-authority matrix) is CONTRACT by design: it defines
        # which change authority is required and is itself changeable only under
        # that authority; the no-weakening safety core is what must stay pinned.
        for rid in (
            "AGENT-01", "AUTH-00", "AUTH-01", "SAFE-00", "SAFE-01", "SAFE-02",
            "SAFE-03", "DATA-01", "TRUST-01", "PREVIEW-01", "EXEC-01",
            "REPO-01", "IMP-01", "ENG-03",
        ):
            self.assertEqual(by_id[rid]["Classification"], "IMMUTABLE", rid)
        with self.assertRaises(AssertionError):
            require_none(json.dumps([{"ChangeTarget": "state/INTENT.json"}]),
                         ["state/INTENT.json"], "i63 negative")

    # --- I64/I65: state independence and supersession survival --------------

    def test_i64_selected_installed_effective_independent(self) -> None:
        """Proxy: firmware removal outcome keeps five distinct states so a
        selected/observed state can never be read as an effective one."""
        require_all(
            self.source,
            [
                "RemovalOutcomeInconclusive",
                "RemovalVerificationPending",
                "RemovalVerifiedWithinScope",
                "ResidualStateObserved",
                "StateReappeared",
            ],
            "i64 outcome states",
        )
        damaged = self.source.replace("StateReappeared", "ReappearedGone")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["StateReappeared"], "i64 negative")

    def test_i65_unresolved_records_survive_supersession(self) -> None:
        """Proxy: superseded ledger rows are never deleted — every supersedes
        pointer resolves to a row that still exists earlier in the file."""
        lines = [
            line for line in (ROOT / "state" / "LEDGER.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rows = [json.loads(line) for line in lines]
        self.assertGreaterEqual(len(rows), 189, "ledger rows must accumulate, not shrink")
        seen: set[str] = set()
        for row in rows:
            target = row.get("supersedes")
            if target:
                self.assertIn(target, seen, f"superseded row {target} was removed")
            seen.add(row["id"])
        with self.assertRaises(AssertionError):
            self.assertIn("GONE", seen)

    def test_i66_baselines_record_preexisting_passes(self) -> None:
        """Proxy: every baseline row records ExistingPasses/ExistingFailures so
        later fixes cannot be claimed against an unstated starting point.
        Preserved remainder: semantic audit that a 'fix' row does not restate a
        pre-existing pass (requires claim-level review)."""
        lines = [
            line for line in (ROOT / "state" / "BASELINES.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(lines), 1)
        for line in lines:
            row = json.loads(line)
            self.assertIn("ExistingPasses", row)
            self.assertIn("ExistingFailures", row)
            self.assertTrue(row.get("BaselineId"))
        damaged = json.dumps({"BaselineId": "X"})
        with self.assertRaises(AssertionError):
            self.assertIn("ExistingPasses", damaged)

    # --- I67/I68/I69: comparison limits, memory fidelity, rejected outcomes --

    def test_i67_comparison_limitations_propagate(self) -> None:
        """Proxy: evaluators carry an Isolation classification and the release
        record keeps evaluation_limitations + skipped checks visible."""
        evals = load_json("state/EVALUATORS.json")
        self.assertTrue(evals["evaluators"])
        for ev in evals["evaluators"]:
            self.assertIn(ev["Isolation"], {"VisibleReleaseRegression", "IndependentCI"})
            self.assertTrue(ev["Scope"])
            self.assertRegex(ev["Sha256"], r"^[0-9A-Fa-f]{64}$")
        rel = load_json("state/RELEASE.json")
        self.assertTrue(rel["evaluation_limitations"])
        ver = load_json("state/VERIFICATION.json")
        self.assertTrue(ver["SkippedChecks"], "skip reasons must stay visible")
        with self.assertRaises(AssertionError):
            self.assertIn("VisibleReleaseRegression", {"IndependentCI"})

    def test_i68_memory_index_counts_match_preserved_events(self) -> None:
        """Proxy: MEMORY_INDEX counts reconstruct exactly from the preserved
        event files (the index is a projection, not an independent claim)."""
        idx = load_json("state/MEMORY_INDEX.json")
        counts = idx["counts"]

        def jsonl_rows(rel: str) -> int:
            text = (ROOT / rel).read_text(encoding="utf-8")
            return sum(1 for line in text.splitlines() if line.strip())

        claim_lines = (ROOT / "state" / "CLAIMS.csv").read_text(encoding="utf-8").splitlines()
        claim_rows = sum(1 for line in claim_lines[1:] if line.strip())
        self.assertEqual(counts["ledger_rows"], jsonl_rows("state/LEDGER.jsonl"))
        self.assertEqual(counts["delta_rows"], jsonl_rows("state/DELTA.jsonl"))
        self.assertEqual(counts["problems_rows"], jsonl_rows("state/PROBLEMS.jsonl"))
        self.assertEqual(counts["claims_rows"], claim_rows)
        self.assertEqual(counts["archive_rows"], jsonl_rows("state/PROBLEMS.archive.jsonl"))
        with self.assertRaises(AssertionError):
            self.assertEqual(counts["ledger_rows"] + 1, jsonl_rows("state/LEDGER.jsonl"))

    def test_i69_rejected_alternatives_retain_outcomes(self) -> None:
        """Proxy: rejected decisions stay in the journal with their rationale."""
        lines = [
            line for line in (ROOT / "state" / "DECISIONS.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        rows = [json.loads(line) for line in lines]
        self.assertGreaterEqual(len(rows), 3)
        rejects = [r for r in rows if r.get("Decision") == "Reject"]
        self.assertGreaterEqual(len(rejects), 1, "rejections must be retained")
        ids = [r["DecisionId"] for r in rows]
        self.assertEqual(len(ids), len(set(ids)))
        for row in rows:
            self.assertTrue(row.get("Lifecycle"))
        with self.assertRaises(AssertionError):
            self.assertTrue([r for r in rows if r.get("Decision") == "WithdrawnNeverSeen"])

    # --- I70/I71/I72: fixture isolation, reconciliation, intent journal ------

    def test_i70_no_mutable_fixture_contamination(self) -> None:
        """Proxy: mutation/negative-control harnesses operate on temp roots,
        never on the tracked tree.
        Preserved remainder: OS-level proof that no stray writes land in the
        repo during a full run (covered indirectly by git diff --check in the
        battery after each run)."""
        turn_check = (ROOT / "tools" / "turn_check.py").read_text(encoding="utf-8")
        verify_py = (ROOT / "verify.py").read_text(encoding="utf-8")
        self.assertIn("tempfile", turn_check)
        self.assertGreaterEqual(turn_check.count("TemporaryDirectory"), 1)
        self.assertIn("tempfile", verify_py)
        damaged = "def build_state(root): (root / 'LEDGER.jsonl').write_text(x)"
        with self.assertRaises(AssertionError):
            self.assertIn("tempfile", damaged)

    def test_i71_unknown_operations_require_reconciliation(self) -> None:
        """Proxy: recovery records never convert unknown/not-attempted into
        verified outcomes; every record carries residual risk."""
        rec = load_json("state/RECOVERY.json")
        self.assertTrue(rec["records"])
        for row in rec["records"]:
            self.assertNotIn(row["RecoveryVerificationStatus"], {"Verified", "Restored"})
            self.assertTrue(row["ResidualRisk"])
        with self.assertRaises(AssertionError):
            self.assertNotIn("Verified", {"Verified"})

    def test_i72_journal_evidence_preserves_preoperation_intent(self) -> None:
        """Proxy: INTENT freezes pre-operation scope/baseline/checks, and >=90%
        of ledger rows keep their trigger (why) beside their observed (what).
        Preserved remainder: per-row intent completeness for the 19 legacy rows
        written before the trigger field was customary."""
        intent = load_json("state/INTENT.json")
        for key in ("ChangeTarget", "Scope", "BaselineId", "AcceptanceChecks", "RecoveryMethod"):
            self.assertTrue(intent.get(key), f"i72 INTENT missing {key}")
        rows = [
            json.loads(line)
            for line in (ROOT / "state" / "LEDGER.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        with_trigger = sum(1 for r in rows if r.get("trigger"))
        self.assertGreaterEqual(with_trigger / len(rows), 0.90)
        damaged = dict(intent, ChangeTarget="")
        with self.assertRaises(AssertionError):
            self.assertTrue(damaged["ChangeTarget"])

    # --- I73/I74/I75: authorization scope, target invalidation, propagation --

    def test_i73_authorization_not_reusable_outside_scope(self) -> None:
        """Proxy: the Apply authorization switches are bound to the
        OfflineRemediation set only — they cannot fire from an OfflineImage run."""
        idx = self.source.index("[switch] $AuthorizeOfflinePolicyWrite")
        window = self.source[max(0, idx - 400):idx]
        self.assertIn("ParameterSetName = 'OfflineRemediation'", window)
        self.assertNotIn("ParameterSetName = 'OfflineImage'", window)
        # declared twice: top-level parameter block + Invoke-OfflineRemediation
        # inner function; only the top-level binding carries the parameter set.
        self.assertEqual(self.source.count("[switch] $AuthorizeOfflineApply"), 2)
        damaged = window.replace("ParameterSetName = 'OfflineRemediation'", "ParameterSetName = 'OfflineImage'")
        with self.assertRaises(AssertionError):
            self.assertNotIn("ParameterSetName = 'OfflineImage'", damaged)

    def test_i74_material_target_change_invalidates_authority(self) -> None:
        """Proxy: a plan-hash mismatch refuses Apply — the approved plan identity
        is re-validated against the on-disk plan before any write."""
        require_all(
            self.source,
            [
                "Plan hash mismatch",
                "Refusing Apply",
                "PlanHashMismatch = 13",
            ],
            "i74 plan identity gate",
        )
        damaged = self.source.replace("Refusing Apply", "continuing anyway")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["Refusing Apply"], "i74 negative")

    def test_i75_evidence_identity_change_propagates_downstream(self) -> None:
        """Proxy: COVERAGE.json pins the live registry SHA-256 — any classes.json
        edit fails the dependent coverage evidence until it is re-derived."""
        cov = load_json("state/COVERAGE.json")
        pinned = cov["registry"]["sha256"].lower()
        live = hashlib.sha256((ROOT / "catalog" / "classes.json").read_bytes()).hexdigest()
        self.assertEqual(pinned, live)
        with self.assertRaises(AssertionError):
            self.assertEqual(pinned, "0" * 64)

    # --- I76/I77/I78/I79/I80/I81: artifact graph and runtime discipline -----

    def test_i76_artifact_digest_dependencies_acyclic(self) -> None:
        """Proxy: RELEASE identities point at external artifacts (product file),
        and RELEASE.json does not embed a digest of itself (no self-certifying
        cycle)."""
        rel_path = ROOT / "state" / "RELEASE.json"
        rel = json.loads(rel_path.read_text(encoding="utf-8"))
        live = hashlib.sha256(PRODUCT.read_bytes()).hexdigest().upper()
        self.assertEqual(rel["implementation_identity"]["sha256"], live)
        rel_digest = hashlib.sha256(rel_path.read_bytes()).hexdigest()
        self.assertNotIn(rel_digest, rel_path.read_text(encoding="utf-8"))
        with self.assertRaises(AssertionError):
            self.assertEqual(rel_digest, rel_digest.replace(rel_digest[:8], "f" * 8))

    def test_i77_publication_failure_cannot_conceal_committed_transaction(self) -> None:
        """Proxy: the manifest-written flag starts false and flips true exactly
        once (success path); a failed publication logs a visible warning and the
        top-level catch still drives ExitCode to nonzero.
        Preserved remainder: end-to-end fault injection of a mid-commit
        publication failure on Windows (gate:human / CI fixture)."""
        self.assertEqual(
            self.source.count("$script:EvidenceManifestWritten = $true"), 1,
            "exactly one success-path publication flip",
        )
        require_all(
            self.source,
            [
                "$script:EvidenceManifestWritten = $false",
                "Cleanup warning: evidence manifest could not be written",
                "$script:ExitCode = 1",
            ],
            "i77 publication visibility",
        )
        damaged = self.source + "\n$script:EvidenceManifestWritten = $true\n"
        with self.assertRaises(AssertionError):
            self.assertEqual(damaged.count("$script:EvidenceManifestWritten = $true"), 1)

    def test_i78_runtime_markers_match_configuration_and_step(self) -> None:
        """Proxy: runtime markers bind step + run id + payload version + self
        hash, and step timing comes from validated configuration."""
        require_all(
            self.source,
            [
                "step = $Step; run_id = $script:RunId; payload_version = $script:PayloadVersion; self_hash = $script:SelfHash",
                "step_timeout_seconds",
                "BudgetSeconds must be >= StepTimeoutSeconds",
            ],
            "i78 marker identity",
        )
        damaged = self.source.replace("run_id = $script:RunId", "run_id = 'any'")
        with self.assertRaises(AssertionError):
            require_all(
                damaged,
                ["step = $Step; run_id = $script:RunId; payload_version = $script:PayloadVersion; self_hash = $script:SelfHash"],
                "i78 negative",
            )

    def test_i79_corrupt_markers_cannot_establish_success(self) -> None:
        """Proxy: the corrupt-marker path is an executed test (marker read returns
        null) and dispatch failures emit status='failed', never success.
        Preserved remainder: on-disk marker tamper drill on Windows (CI Pester)."""
        marker_test = (ROOT / "tests" / "test_function_coverage_and_edges.py").read_text(encoding="utf-8")
        self.assertIn("test_read_state_marker_edge_missing_and_corrupt_both_return_null", marker_test)
        require_all(
            self.source,
            ["status = 'failed'; detail = ('child-dispatch-failed: "],
            "i79 failure emission",
        )
        damaged = marker_test.replace(
            "test_read_state_marker_edge_missing_and_corrupt_both_return_null",
            "test_read_state_marker_edge",
        )
        with self.assertRaises(AssertionError):
            self.assertIn("test_read_state_marker_edge_missing_and_corrupt_both_return_null", damaged)

    def test_i80_overlapping_runtime_operations_are_controlled(self) -> None:
        """Proxy: bounded step timeout + bounded retries + budget floor keep
        runtime steps from overlapping or running unbounded."""
        require_all(
            self.source,
            [
                "[int] $StepTimeoutSeconds = 120",
                "for ($attempt = 1; $attempt -le 3; $attempt++)",
                "$script:StepTimeoutSeconds = 120",
            ],
            "i80 runtime bounds",
        )
        self.assertGreaterEqual(
            self.source.count("for ($attempt = 1; $attempt -le 3; $attempt++)"), 2
        )
        damaged = self.source.replace("$attempt -le 3", "$attempt -le 999")
        with self.assertRaises(AssertionError):
            self.assertNotIn("$attempt -le 999", damaged)

    def test_i81_wrapper_success_cannot_conceal_internal_failure(self) -> None:
        """Proxy: child dispatch failures become status=failed + exit 1, and the
        WS2 dispatcher maps failure markers onto nonzero table codes."""
        require_all(
            self.source,
            [
                "child-dispatch-failed",
                "$ws2FailureCode = 10",
                "exit 1 }",
            ],
            "i81 wrapper honesty",
        )
        damaged = self.source.replace("child-dispatch-failed", "child-dispatch-note")
        with self.assertRaises(AssertionError):
            require_all(damaged, ["child-dispatch-failed"], "i81 negative")

    # --- I82/I83/I84/I85/I86: gates, populations, capability honesty --------

    def test_i82_physical_validation_requires_physical_evidence(self) -> None:
        """Proxy: the human/physical gate is UNEXECUTED with a named human
        verifier and a blocker — it can never be flipped by local checks."""
        rel = load_json("state/RELEASE.json")
        gate = next(g for g in rel["release_gates"] if g["GateId"] == "GATE-R7-HUMAN")
        self.assertEqual(gate["Outcome"], "UNEXECUTED")
        self.assertEqual(gate["VerifierIdentity"], "human-operator")
        self.assertTrue(gate["Blocker"])
        ver = load_json("state/VERIFICATION.json")
        self.assertIn("R7-human-lab", ver["BlockedChecks"])
        with self.assertRaises(AssertionError):
            self.assertEqual(gate["Outcome"], "PASS")

    def test_i83_empty_firmware_population_cannot_prove_adequacy(self) -> None:
        """Proxy: zero observed entries coexists with Unvalidated hardware status,
        CandidateListOnly scope, and an explicit 'cannot prove' residual."""
        cov = load_json("state/FIRMWARE_COVERAGE.json")
        self.assertEqual(cov["ObservedEntries"], [])
        self.assertEqual(cov["runtime_hardware_validation"], "Unvalidated")
        self.assertEqual(cov["enumeration_scope"], "CandidateListOnly")
        self.assertTrue(cov["Residuals"])
        self.assertTrue(any("cannot prove" in r for r in cov["Residuals"]))
        with self.assertRaises(AssertionError):
            self.assertEqual(cov["runtime_hardware_validation"], "Validated")

    def test_i84_missing_capability_not_classified_as_na(self) -> None:
        """Proxy: every capability carries the three separated v9 statuses from
        the closed enums — 'N/A' is not a legal value anywhere."""
        caps = load_json("state/CAPABILITIES.json")
        self.assertEqual(len(caps["capabilities"]), 5)
        for cap in caps["capabilities"]:
            for field, enum in (
                ("ImplementationStatus", IMPL_ENUM),
                ("ExecutionStatus", EXEC_ENUM),
                ("VerificationStatus", VERIF_ENUM),
            ):
                self.assertIn(field, cap, f"{cap['CapabilityId']} missing {field}")
                self.assertIn(cap[field], enum, f"{cap['CapabilityId']} {field}={cap[field]}")
                self.assertNotIn(cap[field], {"N/A", "NotApplicable"})
        blob = json.dumps(caps)
        self.assertNotIn('"N/A"', blob)
        damaged = dict(caps["capabilities"][0], ImplementationStatus="N/A")
        with self.assertRaises(AssertionError):
            self.assertIn(damaged["ImplementationStatus"], IMPL_ENUM)

    def test_i85_every_material_requirement_has_a_disposition(self) -> None:
        """CONSERVE-01/04: spec version current, 197-rule registry consistent
        with the conservation record, every requirement disposition legal."""
        req = load_json("state/REQUIREMENTS.json")
        # Turn-45 verifier successor (DEC-MERGED901-001): the governing
        # registration moves to the merged 9.0.1 text; sections 0-33 remain
        # the v9.0.0 rules below (byte-identical core, executed diff).
        self.assertEqual(req["spec_version"], "Defensive-Windows-Engineering-Agent v9.0.1 (merged)")
        rules = req["rules"]
        self.assertEqual(len(rules), 197)
        self.assertEqual(len({r["RuleId"] for r in rules}), 197)
        for rule in rules:
            self.assertEqual(rule["CurrentStatus"], "ACTIVE")
            self.assertIn("v9.0.0", rule["NormativeOwner"])
            self.assertTrue(rule["Purpose"])
        for requirement in req["requirements"]:
            self.assertIn(requirement["CurrentDisposition"], DISPOSITION_ENUM)
            self.assertEqual(requirement["OriginSection"], requirement["Origin"].split(" ", 1)[1])
        # Legacy six requirements keep their v8.0.0 origins (turn 44);
        # turn-45 MERGED-* records carry the merged prompt as origin
        # document (successor pin, DEC-MERGED901-001) — never v8-rewritten.
        legacy = [r for r in req["requirements"] if not r["RequirementId"].startswith("MERGED-")]
        merged = [r for r in req["requirements"] if r["RequirementId"].startswith("MERGED-")]
        self.assertEqual(len(legacy), 6)
        self.assertEqual(len(merged), 27)
        for requirement in legacy:
            self.assertIn("v8.0.0", requirement["OriginDocument"])
        for requirement in merged:
            self.assertEqual(requirement["OriginDocument"], "merged-windows-engineering-prompt.md")
        cons = req["conservation"]
        self.assertEqual(cons["heading_map"]["total_v9_rules"], len(rules))
        self.assertEqual(cons["heading_map"]["v8_rules_conserved"], 73)
        self.assertEqual(cons["heading_map"]["v9_new_rules"], 124)
        self.assertEqual(cons["heading_map"]["section_renumbers"], 53)
        self.assertEqual(cons["regression"]["reductions"], [])
        with self.assertRaises(AssertionError):
            self.assertIn(
                "KindOfDone",
                {r["CurrentDisposition"] for r in req["requirements"]},
            )
        damaged = dict(req, spec_version="Defensive-Windows-Engineering-Agent v9.0.0")
        with self.assertRaises(AssertionError):
            self.assertEqual(damaged["spec_version"], "Defensive-Windows-Engineering-Agent v9.0.1 (merged)")

    def test_i86_replacement_not_called_equivalent_without_proof(self) -> None:
        """Proxy: a non-null Supersession may only accompany the
        SupersededWithAuthority disposition — equivalence needs authority."""
        req = load_json("state/REQUIREMENTS.json")
        for requirement in req["requirements"]:
            if requirement.get("Supersession"):
                self.assertEqual(
                    requirement["CurrentDisposition"], "SupersededWithAuthority",
                    requirement["RequirementId"],
                )
        fabricated = {"Supersession": "X", "CurrentDisposition": "Verified"}
        with self.assertRaises(AssertionError):
            self.assertEqual(
                fabricated["CurrentDisposition"], "SupersededWithAuthority"
            )

    # --- I87/I88/I89/I90: checklist, deliverables, release reproducibility ---

    def test_i87_checklist_operations_have_step_level_instructions(self) -> None:
        """Proxy: sign-off template present, recovery-drill section carries
        per-step command rows, and every filled change citation resolves."""
        checklist = (ROOT / "docs" / "CHECKLIST.md").read_text(encoding="utf-8")
        self.assertIn("ValidatedVersion:", checklist)
        cited = set(re.findall(r"CHG-\d{4}", checklist))
        delta_ids = {
            json.loads(line)["change_id"]
            for line in (ROOT / "state" / "DELTA.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        self.assertTrue(cited <= delta_ids, f"unresolved citations: {cited - delta_ids}")
        human = (ROOT / "docs" / "human-validation-checklist.md").read_text(encoding="utf-8")
        self.assertIn("## F. Recovery drills", human)
        self.assertIn("| B10 |", human)
        with self.assertRaises(AssertionError):
            self.assertTrue(cited | {"CHG-9999"} <= delta_ids)

    def test_i88_required_artifacts_externally_discoverable(self) -> None:
        """DELIVER-01: every required deliverable resolves on disk (globs must
        match at least one file)."""
        rel = load_json("state/RELEASE.json")
        for entry in rel["required_deliverables"]:
            if "*" in entry:
                matches = list(ROOT.glob(entry))
                self.assertTrue(matches, f"glob matched nothing: {entry}")
            else:
                self.assertTrue((ROOT / entry).exists(), f"missing deliverable: {entry}")
        with self.assertRaises(AssertionError):
            self.assertTrue((ROOT / "docs/does-not-exist.md").exists())

    def test_i89_release_status_reproducible_from_frozen_evidence(self) -> None:
        """Proxy: every gate carries evidence or an explicit blocker; PASS gates
        are current and pinned to the live artifact identity."""
        rel = load_json("state/RELEASE.json")
        live = hashlib.sha256(PRODUCT.read_bytes()).hexdigest().upper()
        for gate in rel["release_gates"]:
            self.assertTrue(
                gate["EvidenceReferences"] or gate["Blocker"],
                f"{gate['GateId']} has neither evidence nor blocker",
            )
            if gate["Outcome"] == "PASS":
                self.assertEqual(gate["Freshness"], "current")
                self.assertEqual(gate["ArtifactIdentity"], live)
        with self.assertRaises(AssertionError):
            self.assertTrue([], "empty evidence list is not evidence")

    def test_i90_bookkeeping_not_counted_as_product_capability(self) -> None:
        """Proxy: capability ImplementationReferences point at product/delivery
        artifacts only — never at state/ bookkeeping."""
        caps = load_json("state/CAPABILITIES.json")
        for cap in caps["capabilities"]:
            for ref in cap["ImplementationReferences"]:
                self.assertFalse(
                    ref.startswith("state/"),
                    f"{cap['CapabilityId']} counts bookkeeping as implementation: {ref}",
                )
                self.assertTrue((ROOT / ref).exists(), f"broken implementation ref: {ref}")
        damaged = ["state/HANDOFF.md"]
        with self.assertRaises(AssertionError):
            self.assertFalse(damaged[0].startswith("state/"))


if __name__ == "__main__":
    unittest.main()
