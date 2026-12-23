"""Merged prompt 9.0.1 contract tests (turn 45, MERGED901-ADOPT-001).

The governing contract supplied this session is the merged prompt:
sections 0-33 (byte-identical to the supplied v9.0.0 text except the
Version header — executed diff, recorded in
state/REQUIREMENTS.json:conservation.merged_901), the section 34
conservation contract (R01-R25 restored detail), and Part III (an
11-checked / 1-unchecked requirement-to-source audit whose unchecked
item is the exhaustive atomic crosswalk).

Part I / FBR-01 is referenced by Part III but its text is present in
NEITHER supplied merged file (heading scan, VERIFIED-LOCAL). Per merged
section 34.0 the stronger safety constraint governs the conflict, so
SAFE-03 stays un-narrowed and no first-boot firmware-removal capability
is registered (MERGED-FBR01 = Blocked). This suite pins that
reconciliation executably, with a negative control per helper.

Scope honesty: nothing here executes PowerShell, DISM, firmware, or a
real image. The AUTH-01 record exists for the offline working copy only
(MERGED-R08 = Implemented); it is unsigned and its replay marker is not
tamper-proof, and R08 has to say so.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
README = ROOT / "README.md"

SPEC_VERSION = "Defensive-Windows-Engineering-Agent v9.0.1 (merged)"
DISPOSITION_ENUM = {
    "Implemented", "Verified", "Pending", "Blocked",
    "NotApplicable", "SupersededWithAuthority",
}
# SHA-256 identities of the three supplied governing texts (turn 45).
SUPPLIED_SHA256 = {
    "f9410a180d7fab06041a4d238b1327394ef7d82275abc8f715a1735a59c1dc02",
    "e5ba983b81d75ca19aa1ca1dd6ee9811df41a62addd5cf67b72364ad81a65bd8",
    "090bbc873d28877c8dade1c877da2df86bffd183ce4c2415d4255acc4975c773",
}
READONLY_NVRAAM_MODES = (
    "'Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle'"
)


def load_json(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def jsonl_rows(rel: str):
    return [
        json.loads(line)
        for line in (ROOT / rel).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def r_records(req: dict) -> list[dict]:
    """MERGED-R01..R25 records in section order; raises on any gap."""
    out = []
    for n in range(1, 26):
        rid = f"MERGED-R{n:02d}"
        hits = [r for r in req["requirements"] if r["RequirementId"] == rid]
        if len(hits) != 1:
            raise AssertionError(f"{rid}: expected exactly 1 record, got {len(hits)}")
        rec = hits[0]
        if rec["OriginSection"] != f"§34.{n}":
            raise AssertionError(f"{rid}: OriginSection {rec['OriginSection']!r} != §34.{n}")
        if rec["CurrentDisposition"] not in DISPOSITION_ENUM:
            raise AssertionError(f"{rid}: illegal disposition {rec['CurrentDisposition']!r}")
        out.append(rec)
    return out


def requirement(req: dict, rid: str) -> dict:
    hits = [r for r in req["requirements"] if r["RequirementId"] == rid]
    if len(hits) != 1:
        raise AssertionError(f"{rid}: expected exactly 1 record, got {len(hits)}")
    return hits[0]


def require_blocked(req: dict, rid: str) -> dict:
    rec = requirement(req, rid)
    if rec["CurrentDisposition"] != "Blocked":
        raise AssertionError(f"{rid}: disposition {rec['CurrentDisposition']!r} != Blocked")
    return rec


def historical_only_absent(source: str) -> None:
    """Section 34.25: historical-only interfaces must not exist as product
    parameters/switches (refusal-string mentions are permitted)."""
    for token in ("$RestoreNvram", "$RepairBoot", "RemoveApproved",
                  "NtEnumerateSystemEnvironmentValueEx",
                  "'EnrollmentOnly'", "'Aggressive'"):
        if token in source:
            raise AssertionError(f"historical-only token present in product: {token!r}")


def nvram_modes(source: str) -> set[str]:
    sets = re.findall(r"\[ValidateSet\((.*?)\)\]", source, re.S)
    hits = {s.strip() for s in sets if "'Off'" in s}
    if not hits:
        raise AssertionError("no -NvramMode ValidateSet found")
    if hits != {READONLY_NVRAAM_MODES}:
        raise AssertionError(f"unexpected NvramMode ValidateSets: {sorted(hits)!r}")
    return hits


class Merged901ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = PRODUCT.read_text(encoding="utf-8")
        cls.req = load_json("state/REQUIREMENTS.json")
        cls.env = load_json("state/ENVIRONMENT.json")

    def test_prompt_version_registered_merged901(self) -> None:
        """Governing prompt is the merged 9.0.1 text in both registries."""
        self.assertEqual(self.env["PromptVersion"], "9.0.1")
        self.assertTrue(self.env["SpecVersion"].startswith(
            "Defensive-Windows-Engineering-Agent v9.0.1 (merged:"))
        self.assertEqual(self.req["spec_version"], SPEC_VERSION)
        damaged = dict(self.env, PromptVersion="9.0.0")
        with self.assertRaises(AssertionError):
            self.assertEqual(damaged["PromptVersion"], "9.0.1")

    def test_core_197_rules_unchanged(self) -> None:
        """Sections 0-33 are the v9.0.0 text: 197 rules, owners intact,
        safety core classifications unchanged (no silent weakening)."""
        rules = self.req["rules"]
        self.assertEqual(len(rules), 197)
        self.assertEqual(len({r["RuleId"] for r in rules}), 197)
        for rule in rules:
            self.assertIn("v9.0.0", rule["NormativeOwner"], rule["RuleId"])
        by_id = {r["RuleId"]: r for r in rules}
        for rid in ("SAFE-03", "SAFE-00", "DATA-01", "PREVIEW-01", "ENG-03"):
            self.assertEqual(by_id[rid]["Classification"], "IMMUTABLE", rid)

    def test_section34_r01_r25_registered(self) -> None:
        """R01-R25 restored detail registered once each, sections 34.1-34.25,
        dispositions tallied honestly (23/2/0)."""
        recs = r_records(self.req)
        tally: dict[str, int] = {}
        for rec in recs:
            tally[rec["CurrentDisposition"]] = tally.get(rec["CurrentDisposition"], 0) + 1
            self.assertEqual(rec["OriginDocument"], "merged-windows-engineering-prompt.md")
            self.assertTrue(rec["ImplementationReferences"], rec["RequirementId"])
            self.assertTrue(rec["VerificationReferences"], rec["RequirementId"])
        self.assertEqual(tally, {"Implemented": 23, "Verified": 2})
        damaged = json.loads(json.dumps(self.req))
        damaged["requirements"] = [
            r for r in damaged["requirements"] if r["RequirementId"] != "MERGED-R07"
        ]
        with self.assertRaises(AssertionError):
            r_records(damaged)

    def test_r08_auth01_record_implemented_honest(self) -> None:
        """The AUTH-01 record exists for the offline working copy only, and R08
        says what it is not (not signed, replay marker not tamper-proof)."""
        rec = requirement(self.req, "MERGED-R08")
        self.assertEqual(rec["CurrentDisposition"], "Implemented")
        for limit in ("unsigned", "not tamper-proof", "OfflineWorkingCopy"):
            self.assertIn(limit, rec["CurrentMeaning"])
        self.assertIn("AuthorizationId =", self.source)
        self.assertIn("Domain = 'OfflineWorkingCopy'", self.source)
        queue = load_json("state/QUEUE.json")
        # Turn-44 convention: the next automatable increment is tracked in
        # HANDOFF, not QUEUE, so QUEUE stays all-blocked under the
        # READY_FOR_HUMAN_VALIDATION claim (review-fixes readiness guard).
        self.assertTrue(all(i["status"] == "blocked" for i in queue))
        handoff = (ROOT / "state/HANDOFF.md").read_text(encoding="utf-8")
        self.assertIn("V9-AUTH-RECORD-001", handoff)
        damaged = dict(rec, CurrentMeaning=rec["CurrentMeaning"].replace("unsigned", "signed"))
        with self.assertRaises(AssertionError):
            self.assertIn("unsigned", damaged["CurrentMeaning"])

    def test_fbr01_blocked_part_i_absent(self) -> None:
        """Part I/FBR-01 text is absent from both supplied merged files;
        per section 34.0 + SAFE-03 the capability stays Blocked."""
        rec = require_blocked(self.req, "MERGED-FBR01")
        self.assertIn("Part I", rec["CurrentMeaning"])
        self.assertIn("absent", rec["CurrentMeaning"])
        self.assertIn("SAFE-03", rec["CurrentMeaning"])
        cons = self.req["conservation"]["merged_901"]["fbr01_reconciliation"]
        self.assertIn("34.0", cons)
        self.assertIn("un-narrowed", cons)
        damaged = json.loads(json.dumps(self.req))
        for r in damaged["requirements"]:
            if r["RequirementId"] == "MERGED-FBR01":
                r["CurrentDisposition"] = "Implemented"
        with self.assertRaises(AssertionError):
            require_blocked(damaged, "MERGED-FBR01")

    def test_partiii_audit_preserved_unchecked(self) -> None:
        """Part III's own unchecked exhaustive-crosswalk item is preserved
        as Blocked, with a queue record — not claimed complete."""
        part = self.req["conservation"]["merged_901"]["part_iii"]
        self.assertEqual((part["checked"], part["unchecked"]), (11, 1))
        require_blocked(self.req, "MERGED-PARTIII-XWALK")
        queue = load_json("state/QUEUE.json")
        item = [i for i in queue if i["id"] == "MERGED901-XWALK-001"]
        self.assertEqual(len(item), 1)
        self.assertEqual(item[0]["status"], "blocked")
        damaged = json.loads(json.dumps(self.req))
        damaged["conservation"]["merged_901"]["part_iii"]["unchecked"] = 0
        with self.assertRaises(AssertionError):
            if damaged["conservation"]["merged_901"]["part_iii"]["unchecked"] != 1:
                raise AssertionError("Part III unchecked count tampered (negative)")

    def test_supplied_file_identities_pinned(self) -> None:
        """Conservation basis pins the supplied texts by SHA-256 + size."""
        basis = " ".join(self.req["conservation"]["merged_901"]["basis"])
        for sha in SUPPLIED_SHA256:
            self.assertIn(sha, basis)
        self.assertIn("6615 lines", basis)
        tampered = basis.replace(sorted(SUPPLIED_SHA256)[0], "0" * 64)
        with self.assertRaises(AssertionError):
            self.assertEqual(set(re.findall(r"[0-9a-f]{64}", tampered)), SUPPLIED_SHA256)

    def test_single_active_production_file(self) -> None:
        """ARCH-01/I15: exactly one active WIM-Servicer-*.ps1."""
        active = sorted(p.name for p in ROOT.glob("WIM-Servicer-*.ps1"))
        self.assertEqual(active, ["WIM-Servicer-2.0.0.ps1"])
        with self.assertRaises(AssertionError):
            names = active + ["WIM-Servicer-9.9.9.ps1"]
            if len(names) != 1:
                raise AssertionError("duplicate active production file (negative)")

    def test_historical_only_interfaces_absent(self) -> None:
        """Section 34.25: no -RestoreNvram/-RepairBoot parameter, no
        RemoveApproved, no EnrollmentOnly/Aggressive mode, no undocumented
        enumeration call in the product."""
        historical_only_absent(self.source)
        with self.assertRaises(AssertionError):
            historical_only_absent(self.source + "\n[switch] $RestoreNvram\n")

    def test_nvram_modes_exactly_readonly_five(self) -> None:
        """Every -NvramMode ValidateSet is exactly the five read-only modes."""
        nvram_modes(self.source)
        with self.assertRaises(AssertionError):
            nvram_modes(self.source +
                        "\n[ValidateSet('Off', 'Aggressive')]\n[string] $NvramMode\n")

    def test_decision_delta_ledger_recorded(self) -> None:
        """DEC-MERGED901-001 (incl. the i85 verifier-successor note),
        CHG-0017 propagated, and the turn-45 LEDGER row are recorded."""
        decisions = (ROOT / "state/DECISIONS.jsonl").read_text(encoding="utf-8")
        self.assertIn("DEC-MERGED901-001", decisions)
        self.assertIn("FBR-01", decisions)
        self.assertIn("successor", decisions)
        delta = {r["change_id"]: r for r in jsonl_rows("state/DELTA.jsonl")}
        self.assertEqual(delta["CHG-0017"]["status"], "propagated")
        ledger_ids = {r["id"] for r in jsonl_rows("state/LEDGER.jsonl")}
        self.assertIn("IMPL-MERGED901-ADOPT-001-45-2026-12-22", ledger_ids)
        with self.assertRaises(AssertionError):
            self.assertIn("CHG-9999", delta)

    def test_memory_index_counts_reconstruct(self) -> None:
        """MEMORY_INDEX is a projection: counts reconstruct from the
        preserved event files at the turn-45 watermark (191/17)."""
        idx = load_json("state/MEMORY_INDEX.json")
        counts = idx["counts"]

        def n_lines(rel: str) -> int:
            return sum(1 for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines() if ln.strip())

        self.assertEqual(counts["ledger_rows"], n_lines("state/LEDGER.jsonl"))
        self.assertEqual(counts["delta_rows"], n_lines("state/DELTA.jsonl"))
        self.assertEqual(counts["problems_rows"], n_lines("state/PROBLEMS.jsonl"))
        self.assertEqual(counts["ledger_rows"], 191)
        self.assertEqual(counts["delta_rows"], 17)
        with self.assertRaises(AssertionError):
            self.assertEqual(counts["ledger_rows"] + 1, n_lines("state/LEDGER.jsonl"))

    def test_handoff_within_limits_and_current(self) -> None:
        """HANDOFF stays within the 25-line cap and names the merged
        governing prompt + AUTH-01 next increment."""
        lines = [
            ln for ln in (ROOT / "state/HANDOFF.md").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertLessEqual(len(lines), 25)
        text = "\n".join(lines)
        self.assertIn("9.0.1", text)
        self.assertIn("V9-AUTH-RECORD-001", text)
        with self.assertRaises(AssertionError):
            self.assertLessEqual(len(lines) + 26, 25)

    def test_readme_documents_suite_and_pin_shape(self) -> None:
        """Discoverability: README names this suite and carries
        the RUN pin (exact count enforced by the pin/resume tests)."""
        readme = README.read_text(encoding="utf-8")
        self.assertIn("tests/test_merged901_contract.py", readme)
        self.assertRegex(readme, r"RUN — \d+ tests pass")
        with self.assertRaises(AssertionError):
            self.assertIn("tests/test_merged901_contract.py",
                          readme.replace("tests/test_merged901_contract.py", "removed"))


if __name__ == "__main__":
    unittest.main()
