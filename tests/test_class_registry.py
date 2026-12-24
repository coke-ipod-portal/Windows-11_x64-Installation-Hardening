"""Component-class registry, coverage, problems, and version-contract tests.

Covers spec section 8 (component classes C01..Cnn as the normative registry),
section 4 (evidence and problem memory), and section 1 (version declaration
agreement). Repository-side contracts that cannot be executed as product code
in this environment (Windows-only servicing) are enforced here instead: schema
and enum validation, CLAIMS provenance resolution, coverage invariants, and the
PROBLEMS.jsonl attachment cross-check against LEDGER.jsonl.
"""

import copy
import csv
import hashlib
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "WIM-Servicer-2.0.0.ps1"
REGISTRY = REPO / "catalog" / "classes.json"
COVERAGE = REPO / "state" / "COVERAGE.json"
PROBLEMS = REPO / "state" / "PROBLEMS.jsonl"
CLAIMS = REPO / "state" / "CLAIMS.csv"
LEDGER = REPO / "state" / "LEDGER.jsonl"

from tools.validate_state import validate_problems

# Pin the reviewed registry bytes. Any edit to catalog/classes.json must
# re-pin here AND in state/COVERAGE.json (asserted below); an accidental
# content drift fails both directions.
EXPECTED_REGISTRY_SHA256 = "67E7383D4729103A77084CE2FAA134EA557B65B2FC253CEF74140AE167C14C3D"
EXPECTED_SCHEMA = "classes/1"
EXPECTED_CLASS_IDS = [f"C{i:02d}" for i in range(1, 38)]  # C37: A-001 FORCED_NETWORK_FLAG (docs/spec-amendment-001.md)
EXPECTED_VERSION = "2.0.0"

DISPOSITIONS = {"remove", "set", "retain", "retain-unless-linked", "inventory-only"}
TIERS = {"A", "B", "C"}
WINDOWS = {"W1", "W2", "W3", "n/a"}
SAFETY_CLASSES = {"boot-critical", "security", "functional", "cosmetic"}
EVIDENCE_LABELS = {
    "VERIFIED-LOCAL",
    "CONFIRMED (operator assumption)",
    "INFERRED",
    "SOURCED",
    "SOURCED-THIRD-PARTY",
    "UNVERIFIED",
    "UNVERIFIED (prior-knowledge)",
    "UNVERIFIED (community-consistent)",
}
COVERAGE_STATUSES = {"not-enumerable", "enumerated"}
REQUIRED_ROW_FIELDS = (
    "Id", "Name", "Locators", "Enumeration", "LinkagePredicate", "Disposition",
    "Tier", "Window", "SafetyClass", "Evidence", "ClaimsId", "SkipHow", "Limitations",
)
FP_RE = re.compile(r"^[0-9a-f]{12}$")
CLASS_ID_RE = re.compile(r"^C\d{2}$")

# Files excluded from the stale-version sweep: append-only or historical
# receipts that legitimately mention the previous version by design.
STALE_SWEEP_EXCLUDED_FILES = {
    "state/LEDGER.jsonl",
    "state/TURNLOG.md",
    "state/PLATFORM.md",
    "state/QUEUE-ARCHIVE.jsonl",
    "state/INTENT.json",
    # rewrite-current receipts may cite the previous version historically;
    # product, docs, tests and verify.py must never do so.
    "state/HANDOFF.md",
    "state/STATE.md",
}
STALE_SWEEP_EXCLUDED_DIRS = {".git", "__pycache__", ".crsi-runs", "node_modules", ".crsi"}


def load_registry():
    return json.loads(REGISTRY.read_text(encoding="utf-8"))


def load_claims():
    with CLAIMS.open(encoding="utf-8", newline="") as stream:
        return {row["id"]: row for row in csv.DictReader(stream)}


def load_coverage():
    return json.loads(COVERAGE.read_text())


def load_problems_rows():
    return [json.loads(line) for line in PROBLEMS.read_text(encoding="utf-8").splitlines()]


def ledger_fingerprints():
    fps = set()
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        fp = row.get("fp")
        if fp and FP_RE.match(fp):
            fps.add(fp)
    return fps


def validate_registry_document(doc, claims):
    """Structural contract for a classes/1 registry document.

    Raises ValueError on the first violation. Used for the shipped registry
    (positive) and mutated copies (negative controls).
    """
    if not isinstance(doc, dict):
        raise ValueError("registry must be a JSON object")
    if doc.get("schema") != EXPECTED_SCHEMA:
        raise ValueError(f"schema must be {EXPECTED_SCHEMA!r}, got {doc.get('schema')!r}")
    rows = doc.get("classes")
    if not isinstance(rows, list) or not rows:
        raise ValueError("classes must be a non-empty array")
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("every class row must be an object")
        for field in REQUIRED_ROW_FIELDS:
            if field not in row:
                raise ValueError(f"class row is missing required field {field!r}")
        row_id = row["Id"]
        if not isinstance(row_id, str) or not CLASS_ID_RE.match(row_id):
            raise ValueError(f"invalid class Id {row_id!r}")
        if row_id in seen:
            raise ValueError(f"duplicate class Id {row_id!r}")
        seen.add(row_id)
        if row["Disposition"] not in DISPOSITIONS:
            raise ValueError(f"{row_id}: invalid Disposition {row['Disposition']!r}")
        if row["Tier"] not in TIERS:
            raise ValueError(f"{row_id}: invalid Tier {row['Tier']!r}")
        if row["Window"] not in WINDOWS:
            raise ValueError(f"{row_id}: invalid Window {row['Window']!r}")
        if row["SafetyClass"] not in SAFETY_CLASSES:
            raise ValueError(f"{row_id}: invalid SafetyClass {row['SafetyClass']!r}")
        for text_field in ("Name", "Enumeration", "LinkagePredicate", "SkipHow"):
            if not isinstance(row[text_field], str) or not row[text_field].strip():
                raise ValueError(f"{row_id}: {text_field} must be a non-empty string")
        for list_field in ("Locators", "Limitations"):
            value = row[list_field]
            if not isinstance(value, list) or not value or not all(
                isinstance(item, str) and item.strip() for item in value
            ):
                raise ValueError(f"{row_id}: {list_field} must be a non-empty array of strings")
        for side in ("locator", "disposition"):
            label = row["Evidence"].get(side)
            if label not in EVIDENCE_LABELS:
                raise ValueError(f"{row_id}: Evidence.{side} label {label!r} is not an allowed evidence label")
            claim_id = row["ClaimsId"].get(side)
            if not isinstance(claim_id, str) or not claim_id:
                raise ValueError(f"{row_id}: ClaimsId.{side} must be a non-empty string")
            if claim_id not in claims:
                raise ValueError(f"{row_id}: ClaimsId.{side} {claim_id!r} does not exist in CLAIMS.csv")
            actual = claims[claim_id]["label"]
            if actual != label:
                raise ValueError(
                    f"{row_id}: Evidence.{side} label {label!r} does not match "
                    f"claim {claim_id} label {actual!r}"
                )


class RegistryDocumentTests(unittest.TestCase):
    def test_shipped_registry_shape_ascii_lf_and_sha_pin(self):
        raw = REGISTRY.read_bytes()
        self.assertTrue(raw.startswith(b"{"), "registry must be a JSON object (no BOM)")
        self.assertNotIn(b"\r", raw, "registry must use LF line endings")
        self.assertTrue(raw.endswith(b"\n"), "registry must end with a trailing newline")
        raw.decode("ascii")  # raises if non-ASCII sneaks in
        sha = hashlib.sha256(raw).hexdigest().upper()
        self.assertEqual(sha, EXPECTED_REGISTRY_SHA256, "registry sha256 pin")
        doc = json.loads(raw.decode("utf-8"))
        self.assertEqual(doc.get("schema"), EXPECTED_SCHEMA)
        validate_registry_document(doc, load_claims())

    def test_shipped_registry_ids_are_ordered_cnn(self):
        ids = [row["Id"] for row in load_registry()["classes"]]
        self.assertEqual(ids, EXPECTED_CLASS_IDS)

    def test_only_c20_is_tier_c_and_window_na(self):
        # Spec section 9 reconciliation: Tier C is for server-side and
        # endpoint-NVRAM-only surfaces; C20 executes as a guarded refusal
        # (WinHttpSettings must not be edited manually), recorded in its
        # Limitations. Every other class stays Tier A/B with a real window.
        rows = {row["Id"]: row for row in load_registry()["classes"]}
        tier_c = sorted(row_id for row_id, row in rows.items() if row["Tier"] == "C")
        window_na = sorted(row_id for row_id, row in rows.items() if row["Window"] == "n/a")
        self.assertEqual(tier_c, ["C20"])
        self.assertEqual(window_na, ["C20"])
        self.assertIn("Tier C guarded refusal", rows["C20"]["Limitations"][0])

    def test_section9_limitation_pins(self):
        # Section 9 limitation pins: each documented constraint stays attached
        # to its class so a future edit cannot silently drop it.
        rows = {row["Id"]: row for row in load_registry()["classes"]}

        def joined(row_id):
            return " ".join(rows[row_id]["Limitations"])

        self.assertIn("TaskCache", joined("C06"))  # XML file and TaskCache entries move together
        for row_id in ("C01", "C10", "C11", "C16", "C35"):
            self.assertIn("per-user", joined(row_id).lower(), msg=row_id)
        self.assertIn("framework", joined("C12").lower())  # dependents before framework removal
        self.assertIn("orphan", joined("C23"))  # certificate + private-key container
        self.assertIn("re-register", joined("C33"))  # DFCI erase re-registers with Autopilot
        self.assertIn("server-side record", joined("C32"))  # local association only
        self.assertIn("SetupComplete.cmd semantics", joined("C34"))
        self.assertIn("Tier C guarded refusal", joined("C20"))

    def test_registry_negative_controls(self):
        claims = load_claims()

        def mutated(mutator):
            doc = copy.deepcopy(load_registry())
            mutator(doc)
            return doc

        with self.assertRaisesRegex(ValueError, "schema must be"):
            validate_registry_document(mutated(lambda d: d.update(schema="classes/2")), claims)
        with self.assertRaisesRegex(ValueError, "duplicate class Id"):
            validate_registry_document(
                mutated(lambda d: d["classes"].append(copy.deepcopy(d["classes"][0]))), claims
            )
        with self.assertRaisesRegex(ValueError, "invalid class Id"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].update(Id="class-1")), claims
            )
        with self.assertRaisesRegex(ValueError, "missing required field"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].pop("Limitations")), claims
            )
        with self.assertRaisesRegex(ValueError, "invalid Disposition"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].update(Disposition="delete")), claims
            )
        with self.assertRaisesRegex(ValueError, "invalid Tier"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].update(Tier="S")), claims
            )
        with self.assertRaisesRegex(ValueError, "invalid Window"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].update(Window="W9")), claims
            )
        with self.assertRaisesRegex(ValueError, "not an allowed evidence label"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0]["Evidence"].update(locator="TRUSTED")), claims
            )
        with self.assertRaisesRegex(ValueError, "does not exist in CLAIMS.csv"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0]["ClaimsId"].update(locator="C-9999")), claims
            )
        with self.assertRaisesRegex(ValueError, "does not match"):
            # C01 locator label SOURCED must not claim VERIFIED-LOCAL provenance.
            validate_registry_document(
                mutated(lambda d: d["classes"][0]["Evidence"].update(locator="VERIFIED-LOCAL")),
                claims,
            )
        with self.assertRaisesRegex(ValueError, "Locators must be a non-empty array"):
            validate_registry_document(
                mutated(lambda d: d["classes"][0].update(Locators=[])), claims
            )


class CoverageContractTests(unittest.TestCase):
    def test_coverage_pins_the_registry_sha_and_rows(self):
        cov = load_coverage()
        self.assertEqual(cov["schema"], "coverage/1")
        self.assertEqual(cov["registry"]["path"], "catalog/classes.json")
        self.assertEqual(cov["registry"]["schema"], EXPECTED_SCHEMA)
        raw_sha = hashlib.sha256(REGISTRY.read_bytes()).hexdigest().upper()
        self.assertEqual(cov["registry"]["sha256"], raw_sha, "coverage must pin the live registry bytes")
        self.assertEqual(cov["registry"]["sha256"], EXPECTED_REGISTRY_SHA256)
        ids = [row["Id"] for row in load_registry()["classes"]]
        self.assertEqual(cov["registry"]["rows"], len(ids))
        self.assertEqual([row["Id"] for row in cov["classes"]], ids)

    def test_coverage_not_enumerable_invariants(self):
        cov = load_coverage()
        self.assertFalse(cov["run"]["executed"], "no enumeration run exists in this environment")
        self.assertTrue(cov["run"]["reason"].strip())
        self.assertTrue(cov["run"]["evidence"].strip())
        for row in cov["classes"]:
            self.assertEqual(row["status"], "not-enumerable", row["Id"])
            self.assertIsNone(row["member_count"], row["Id"])
            self.assertEqual(row["disposition_counts"], {}, row["Id"])
            self.assertTrue(row["reason"].strip(), row["Id"])
            self.assertIn("not executed", row["evidence"], row["Id"])
            self.assertIsNone(row["residual"], row["Id"])

    def test_coverage_negative_controls(self):
        def mutated(mutator):
            cov = copy.deepcopy(load_coverage())
            mutator(cov)
            return cov

        # enumerated status without an executed run is a lie
        bad = mutated(lambda c: c["classes"][0].update(status="enumerated"))
        with self.assertRaisesRegex(ValueError, "without an executed run"):
            self._validate_coverage(bad)
        # member_count must be null while not-enumerable
        bad = mutated(lambda c: c["classes"][0].update(member_count=0))
        with self.assertRaisesRegex(ValueError, "member_count must be null"):
            self._validate_coverage(bad)
        # sha drift must be refused
        bad = mutated(lambda c: c["registry"].update(sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "does not match the live registry"):
            self._validate_coverage(bad)
        # disposition_counts must stay empty while not-enumerable
        bad = mutated(lambda c: c["classes"][0].update(disposition_counts={"remove": 1}))
        with self.assertRaisesRegex(ValueError, "disposition_counts must be empty"):
            self._validate_coverage(bad)

    def test_manifest_records_coverage_location_and_hash(self):
        """G7 / spec section 7 step 11: the WS1 evidence manifest carries the
        coverage record pointer and hash beside class_registry_*; null-safe when
        state/COVERAGE.json is absent (never a stale digest)."""
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("coverage_path              = $coveragePathWs1", text)
        self.assertIn("coverage_sha256            = $coverageHashWs1", text)
        self.assertIn(
            "$coverageFileWs1 = Join-Path $PSScriptRoot 'state\\COVERAGE.json'", text)
        self.assertIn("$coveragePathWs1 = $null", text)
        self.assertIn("$coverageHashWs1 = $null", text)
        self.assertIn(
            "if (Test-Path -LiteralPath $coverageFileWs1 -PathType Leaf)", text)
        # The hash comes from the same byte-accurate helper as class_registry_*.
        self.assertIn("$coverageHashWs1 = Get-Sha256FileHex -Path $coverageFileWs1", text)

    @staticmethod
    def _validate_coverage(cov):
        """Coverage contract used by the negative controls above."""
        if cov.get("schema") != "coverage/1":
            raise ValueError("coverage schema must be coverage/1")
        raw_sha = hashlib.sha256(REGISTRY.read_bytes()).hexdigest().upper()
        if cov["registry"]["sha256"] != raw_sha:
            raise ValueError("coverage registry sha256 does not match the live registry bytes")
        run_executed = bool(cov["run"].get("executed"))
        for row in cov["classes"]:
            status = row.get("status")
            if status not in COVERAGE_STATUSES:
                raise ValueError(f"unknown coverage status {status!r}")
            if status == "not-enumerable":
                if row.get("member_count") is not None:
                    raise ValueError("member_count must be null while not-enumerable")
                if row.get("disposition_counts") != {}:
                    raise ValueError("disposition_counts must be empty while not-enumerable")
            elif status == "enumerated":
                if not run_executed:
                    raise ValueError("status 'enumerated' without an executed run")
                count = row.get("member_count")
                if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                    raise ValueError("enumerated rows need an integer member_count >= 0")
                if sum(row.get("disposition_counts", {}).values()) != count:
                    raise ValueError("sum(disposition_counts) must equal member_count")


class ProblemsContractTests(unittest.TestCase):
    def test_shipped_problems_pass_the_validate_state_contract(self):
        validate_problems(REPO)

    def test_every_ledger_fingerprint_is_attached_exactly_once(self):
        ledger_fps = ledger_fingerprints()
        problem_fps = []
        for row in load_problems_rows():
            problem_fps.extend(row.get("fingerprints", []))
        self.assertEqual(len(problem_fps), len(set(problem_fps)), "fingerprint attached twice")
        self.assertEqual(set(problem_fps), ledger_fps, "every 12-hex LEDGER fingerprint needs a problem")

    def test_problem_ids_scopes_and_attempt_contract(self):
        rows = load_problems_rows()
        seen = set()
        for row in rows:
            self.assertRegex(row["problem_id"], r"^P\d{1,3}$")
            self.assertNotIn(row["problem_id"], seen)
            seen.add(row["problem_id"])
            self.assertIn(row["scope"], {"image_shape", "build_ubr", "class_id", "tier", "runtime", "tooling", "state", "ci"})
            self.assertTrue(row["name"].strip())
            self.assertGreaterEqual(row["opened_round"], 1)
            self.assertGreaterEqual(len(row["attempts"]), 1)
            last_round = 0
            for attempt in row["attempts"]:
                self.assertGreaterEqual(attempt["round"], last_round)
                last_round = attempt["round"]
                self.assertIsInstance(attempt["accepted"], bool)
                self.assertTrue(attempt["predicted"])
                self.assertLessEqual(attempt["observed"]["passed"], attempt["observed"]["total"])
                self.assertIn(attempt["evidence_label"], EVIDENCE_LABELS)

    def test_problems_reject_missing_file_negative_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "state").mkdir()
            with self.assertRaisesRegex(ValueError, "PROBLEMS.jsonl is missing"):
                validate_problems(root)



class VersionContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script_text = SCRIPT.read_text(encoding="utf-8")
        cls.script_bytes = SCRIPT.read_bytes()

    def test_script_filename_carries_the_declared_version(self):
        self.assertEqual(SCRIPT.name, f"WIM-Servicer-{EXPECTED_VERSION}.ps1")

    def test_four_version_sites_agree(self):
        text = self.script_text
        version = EXPECTED_VERSION
        self.assertRegex(text, rf"(?m)^\.VERSION {re.escape(version)}$")
        self.assertIn(f"$Script:Version = '{version}'", text)
        self.assertRegex(text, rf"(?m)^\$script:PayloadVersion = '{re.escape(version)}'$")
        self.assertIn(f"Emitted by WIM-Servicer-{version}.ps1", text)
        self.assertRegex(text, r"script_version\s+=\s+\$Script:Version")

    def test_version_preflight_is_defined_and_runs_first_in_main(self):
        text = self.script_text
        self.assertIn("function Assert-VersionDeclarationAgreement", text)
        guard = "if ($MyInvocation.InvocationName -ne '.')"
        self.assertIn(guard, text)
        guard_index = text.index(guard)
        call_index = text.index("Assert-VersionDeclarationAgreement", guard_index + len(guard))
        # the first occurrence after the dot-source guard must be the call
        self.assertNotEqual(text[call_index - 9:call_index], "function ")
        ws2_index = text.index("$PSCmdlet.ParameterSetName -eq 'OfflineRemediation'", guard_index)
        self.assertLess(call_index, ws2_index, "version preflight must run before the WS2 dispatch")

    def test_class_registry_parameter_contract(self):
        text = self.script_text
        self.assertIn("[string] $ClassRegistryPath,", text)
        self.assertRegex(
            text,
            r"HelpMessage = 'Optional component-class registry JSON path \(schema classes/1\); "
            r"defaults to catalog\\classes\.json next to the script\.",
        )
        decl_index = text.index("[string] $ClassRegistryPath,")
        decl_block = text[text.rfind("[Parameter(", 0, decl_index):decl_index]
        self.assertIn("ParameterSetName = 'OfflineImage'", decl_block)
        self.assertIn("Join-Path $PSScriptRoot 'catalog\\classes.json'", text)

    def test_ws2_refusal_list_includes_class_registry_path(self):
        match = re.search(r"\$ws1Keys = @\((.*?)\)", self.script_text, re.S)
        self.assertIsNotNone(match, "$ws1Keys array not found")
        self.assertIn("'ClassRegistryPath'", match.group(1))

    def test_class_registry_reader_defined_and_wired(self):
        text = self.script_text
        self.assertIn("function Read-ClassRegistrySnapshot", text)
        self.assertIn("$script:ClassRegistrySnapshot = Read-ClassRegistrySnapshot -Path $ClassRegistryPath", text)
        self.assertIn("$script:ClassRegistrySnapshot = $null", text)
        for field in (
            "class_registry_path",
            "class_registry_sha256",
            "class_registry_schema",
            "class_registry_rows",
        ):
            self.assertIn(field, text, f"manifest field {field} missing")

    def test_script_has_single_utf8_bom_and_lf_only(self):
        self.assertTrue(self.script_bytes.startswith(b"\xef\xbb\xbf"), "script must keep its UTF-8 BOM")
        self.assertEqual(self.script_bytes.count(b"\xef\xbb\xbf"), 1, "exactly one BOM")
        body = self.script_bytes[3:]
        self.assertNotIn(b"\r\n", body, "script must use LF line endings")

    def test_no_stale_previous_version_references(self):
        stale = b"0.8.0"
        offenders = []
        for dirpath, dirnames, filenames in os.walk(REPO):
            dirnames[:] = [d for d in dirnames if d not in STALE_SWEEP_EXCLUDED_DIRS]
            for name in filenames:
                rel = str((Path(dirpath) / name).relative_to(REPO)).replace(os.sep, "/")
                if rel in STALE_SWEEP_EXCLUDED_FILES:
                    continue
                if rel == "tests/test_class_registry.py":
                    # this file must name the previous version to sweep for it
                    continue
                path = Path(dirpath) / name
                try:
                    data = path.read_bytes()
                except OSError:
                    continue
                if b"\x00" in data:
                    continue
                if stale in data:
                    offenders.append(rel)
        self.assertEqual(offenders, [], f"stale {stale.decode()} references outside append-only state")


if __name__ == "__main__":
    unittest.main()
