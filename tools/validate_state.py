#!/usr/bin/env python3
"""Validate durable state JSON, the LEDGER.jsonl row contract, the claims CSV, and the PROBLEMS.jsonl problem memory."""
import csv
import json
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CLAIMS_HEADER = ["id", "date", "label", "claim", "source_url", "publisher", "published_or_updated", "accessed", "supporting_excerpt", "limits", "recheck_by"]


MAX_OPEN_QUEUE_ITEMS = 12
MAX_HANDOFF_LINES = 25
MAX_GUARDS_LINES = 20
LEDGER_FP_RE = re.compile(r"^[0-9a-f]{12}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Section 5: these labels cite external or unverified-external behavior, so they are
# time-sensitive by nature and must carry recheck_by (default 90 days). VERIFIED-LOCAL
# (repository provenance/test evidence), CONFIRMED (operator assumptions per section 2),
# and INFERRED (carries its limitation in `limits`) do not decay with vendor documents
# and are exempt from the coverage rule; an expired recheck_by still blocks any write
# gating regardless of label (enforced by the catalogue contract test).
TIME_SENSITIVE_CLAIM_BASE_LABELS = frozenset({"SOURCED", "SOURCED-THIRD-PARTY", "UNVERIFIED"})


def parse_iso_date(value):
    """Return a datetime.date for a strict ISO calendar date, else None."""
    if not isinstance(value, str) or not ISO_DATE_RE.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return None


def non_blank_line_count(path):
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def validate_document_limits(root=ROOT):
    """HANDOFF.md <=25 lines and GUARDS.md <=20 lines are operating constraints.

    They are enforced here because an unenforced limit is a suggestion: both files had
    already grown past their budget while every other check stayed green.
    """
    handoff = root / "state" / "HANDOFF.md"
    guards = root / "state" / "GUARDS.md"
    for path, limit in ((handoff, MAX_HANDOFF_LINES), (guards, MAX_GUARDS_LINES)):
        if not path.exists():
            raise ValueError(f"{path.name} is missing")
        count = non_blank_line_count(path)
        if count > limit:
            raise ValueError(f"{path.name} has {count} non-blank lines; the limit is {limit}")


def validate_queue(queue):
    if not isinstance(queue, list):
        raise ValueError("QUEUE.json must contain an array")
    required = {"id", "title", "goal", "dependencies", "status", "done_when", "evidence"}
    allowed_statuses = {"todo", "in_progress", "done", "blocked"}
    seen_ids = set()
    active = 0
    for index, item in enumerate(queue):
        if not isinstance(item, dict) or not required.issubset(item):
            raise ValueError(f"QUEUE.json item {index} is missing required fields")
        if not all(isinstance(item[key], str) and item[key] for key in ("id", "title", "goal")):
            raise ValueError(f"QUEUE.json item {index} has an empty/non-string id, title, or goal")
        if item["id"] in seen_ids:
            raise ValueError(f"QUEUE.json has duplicate id {item['id']!r}")
        seen_ids.add(item["id"])
        if not isinstance(item["status"], str) or item["status"] not in allowed_statuses:
            raise ValueError(f"QUEUE.json item {index} has invalid status {item['status']!r}")
        active += item["status"] == "in_progress"
        for key in ("dependencies", "done_when", "evidence"):
            if not isinstance(item[key], list):
                raise ValueError(f"QUEUE.json item {index} field {key} must be an array")
    if active > 1:
        raise ValueError("QUEUE.json may contain at most one in_progress item")
    unresolved = sum(1 for item in queue if item["status"] != "done")
    if unresolved > MAX_OPEN_QUEUE_ITEMS:
        raise ValueError(f"QUEUE.json has {unresolved} unresolved items; the limit is {MAX_OPEN_QUEUE_ITEMS}")


def validate_ledger(root=ROOT):
    """Enforce the append-only LEDGER.jsonl row contract.

    Every row carries a unique non-empty id, an ISO date, and a non-empty
    category. Rows that carry a fingerprint (failure/fix/correction rows) must
    use 12 lowercase hex characters and must carry a non-empty status.
    `supersedes` must reference a row that appears earlier in the file, so
    corrections append and never edit history.

    The validator enforces the fp SHAPE only; it does not recompute the
    derivation from row content. SPEC_STANDARDS.md section 5 defines the
    creation convention (fp = first 12 hex of
    SHA256(category|phase|normalized_error)), and recent correction rows use
    fp = first 12 hex of SHA256(id); neither is machine-verified here, so do
    not describe this gate as enforcing a derivation.

    Historical rows that predate this guard may keep a malformed fp ONLY when a
    later row supersedes them; each such legacy violation is therefore
    enumerated by an appended correction row. Any other malformed fp is
    rejected.
    """
    path = root / "state" / "LEDGER.jsonl"
    if not path.exists():
        raise ValueError("LEDGER.jsonl is missing")
    raw = path.read_bytes()
    if b"\r" in raw:
        raise ValueError("LEDGER.jsonl must use LF line endings; found CR byte")
    if raw and not raw.endswith(b"\n"):
        raise ValueError("LEDGER.jsonl must end with a trailing newline")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("LEDGER.jsonl is not valid UTF-8") from error

    rows = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            raise ValueError(f"LEDGER.jsonl line {line_number} is blank")
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"LEDGER.jsonl line {line_number} is not valid JSON") from error
        if not isinstance(row, dict):
            raise ValueError(f"LEDGER.jsonl line {line_number} is not a JSON object")
        rows.append((line_number, row))

    seen_ids = set()
    superseded_ids = set()
    for line_number, row in rows:
        row_id = row.get("id")
        if not isinstance(row_id, str) or not row_id:
            raise ValueError(f"LEDGER.jsonl line {line_number} has an empty/non-string id")
        if row_id in seen_ids:
            raise ValueError(f"LEDGER.jsonl line {line_number} has duplicate id {row_id!r}")
        seen_ids.add(row_id)
        date = row.get("date")
        if not isinstance(date, str) or not ISO_DATE_RE.match(date):
            raise ValueError(f"LEDGER.jsonl line {line_number} has a non-ISO date")
        try:
            datetime.strptime(date, "%Y-%m-%d")
        except ValueError:
            # Shape matches but the calendar date does not exist (e.g. 2026-13-99).
            raise ValueError(f"LEDGER.jsonl line {line_number} has a non-ISO date")
        category = row.get("category")
        if not isinstance(category, str) or not category:
            raise ValueError(f"LEDGER.jsonl line {line_number} has an empty/non-string category")
        status = row.get("status")
        if status is not None and (not isinstance(status, str) or not status):
            raise ValueError(f"LEDGER.jsonl line {line_number} has an empty/non-string status")
        recurrence = row.get("recurrence_count")
        if recurrence is not None and (
            not isinstance(recurrence, int) or isinstance(recurrence, bool) or recurrence < 0
        ):
            raise ValueError(f"LEDGER.jsonl line {line_number} has an invalid recurrence_count")
        supersedes = row.get("supersedes")
        if supersedes is not None:
            if not isinstance(supersedes, str) or not supersedes:
                raise ValueError(f"LEDGER.jsonl line {line_number} has an empty/non-string supersedes")
            if supersedes not in seen_ids:
                raise ValueError(
                    f"LEDGER.jsonl line {line_number} supersedes {supersedes!r}, "
                    "which does not appear earlier in the ledger"
                )
            superseded_ids.add(supersedes)

    for line_number, row in rows:
        fp = row.get("fp")
        if fp is None:
            continue
        if not isinstance(fp, str) or not LEDGER_FP_RE.match(fp):
            if row.get("id") in superseded_ids:
                # Legacy violation: a later appended correction row enumerates it.
                continue
            raise ValueError(
                f"LEDGER.jsonl line {line_number} fp must be 12 lowercase hex characters"
            )
        if not isinstance(row.get("status"), str) or not row.get("status"):
            raise ValueError(f"LEDGER.jsonl line {line_number} carries fp but no status")


# Section 4 problem-memory contract. The five spec examples (image_shape,
# build_ubr, class_id, tier, runtime) are extended with tooling/state/ci so
# repository-tooling problems are not misfiled as runtime problems; the
# reconciliation is recorded in state/INTENT.json for this increment.
PROBLEM_SCOPES = frozenset(
    {"image_shape", "build_ubr", "class_id", "tier", "runtime", "tooling", "state", "ci"}
)
PROBLEM_ID_RE = re.compile(r"^P\d{1,3}$")
PROBLEM_FP_RE = re.compile(r"^[0-9a-f]{12}$")


def _require_non_empty_str(value, context):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{context} must be a non-empty string")


def validate_problem_attempt(attempt, context):
    """Enforce the section 4 attempt sub-contract on one attempts[] entry."""
    if not isinstance(attempt, dict):
        raise ValueError(f"{context} must be a JSON object")
    required = {
        "round", "accepted", "change", "files", "rationale", "scope",
        "predicted", "observed", "evidence_label", "enforcement", "superseded_by",
    }
    missing = sorted(required - set(attempt))
    if missing:
        raise ValueError(f"{context} is missing required fields: {', '.join(missing)}")
    if not isinstance(attempt["round"], int) or isinstance(attempt["round"], bool) or attempt["round"] < 1:
        raise ValueError(f"{context}.round must be an integer >= 1")
    if not isinstance(attempt["accepted"], bool):
        raise ValueError(f"{context}.accepted must be a boolean")
    for field in ("change", "rationale", "scope", "evidence_label", "enforcement"):
        _require_non_empty_str(attempt[field], f"{context}.{field}")
    files = attempt["files"]
    if not isinstance(files, list) or not files or not all(
        isinstance(item, str) and item for item in files
    ):
        raise ValueError(f"{context}.files must be a non-empty array of strings")
    predicted = attempt["predicted"]
    if not isinstance(predicted, list) or not all(
        isinstance(item, str) and item for item in predicted
    ):
        raise ValueError(f"{context}.predicted must be an array of strings")
    observed = attempt["observed"]
    if not isinstance(observed, dict):
        raise ValueError(f"{context}.observed must be an object")
    for list_field in ("fixed", "missed"):
        if list_field in observed and (
            not isinstance(observed[list_field], list)
            or not all(isinstance(item, str) for item in observed[list_field])
        ):
            raise ValueError(f"{context}.observed.{list_field} must be an array of strings")
    for count_field in ("passed", "total"):
        if count_field in observed and (
            not isinstance(observed[count_field], int)
            or isinstance(observed[count_field], bool)
            or observed[count_field] < 0
        ):
            raise ValueError(f"{context}.observed.{count_field} must be an integer >= 0")
    if "passed" in observed and "total" in observed and observed["passed"] > observed["total"]:
        raise ValueError(f"{context}.observed passed exceeds total")


def validate_problems(root=ROOT):
    """Enforce the append-only state/PROBLEMS.jsonl problem-memory contract.

    Rows are problem-keyed (spec section 4): unique stable problem_id, a
    root-cause name, an opened round, a scope, and at least one attempt whose
    fields carry the prediction and the observed outcome. Fingerprints, when
    present, are 12 lowercase hex characters and may attach to only one problem.
    Cross-row coverage (every LEDGER fingerprint attached somewhere) is enforced
    by tests/test_class_registry.py against the real repository files.
    """
    path = root / "state" / "PROBLEMS.jsonl"
    if not path.exists():
        raise ValueError("PROBLEMS.jsonl is missing")
    raw = path.read_bytes()
    if b"\r" in raw:
        raise ValueError("PROBLEMS.jsonl must use LF line endings; found CR byte")
    if raw and not raw.endswith(b"\n"):
        raise ValueError("PROBLEMS.jsonl must end with a trailing newline")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("PROBLEMS.jsonl is not valid UTF-8") from error

    rows = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            raise ValueError(f"PROBLEMS.jsonl line {line_number} is blank")
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"PROBLEMS.jsonl line {line_number} is not valid JSON") from error
        if not isinstance(row, dict):
            raise ValueError(f"PROBLEMS.jsonl line {line_number} is not a JSON object")
        rows.append((line_number, row))

    seen_ids = set()
    seen_fps = set()
    for line_number, row in rows:
        context = f"PROBLEMS.jsonl line {line_number}"
        problem_id = row.get("problem_id")
        if not isinstance(problem_id, str) or not PROBLEM_ID_RE.match(problem_id):
            raise ValueError(f"{context} has an invalid problem_id {problem_id!r}")
        if problem_id in seen_ids:
            raise ValueError(f"{context} has a duplicate problem_id {problem_id!r}")
        seen_ids.add(problem_id)
        _require_non_empty_str(row.get("name"), f"{context}.name")
        opened = row.get("opened_round")
        if not isinstance(opened, int) or isinstance(opened, bool) or opened < 1:
            raise ValueError(f"{context}.opened_round must be an integer >= 1")
        scope = row.get("scope")
        if scope not in PROBLEM_SCOPES:
            raise ValueError(
                f"{context}.scope {scope!r} is not one of {sorted(PROBLEM_SCOPES)}"
            )
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list) or not all(
            isinstance(item, str) and item for item in aliases
        ):
            raise ValueError(f"{context}.aliases must be an array of strings")
        merged_into = row.get("merged_into", None)
        if merged_into is not None and (
            not isinstance(merged_into, str) or not merged_into
        ):
            raise ValueError(f"{context}.merged_into must be null or a problem_id string")
        fingerprints = row.get("fingerprints", [])
        if not isinstance(fingerprints, list):
            raise ValueError(f"{context}.fingerprints must be an array")
        for fp in fingerprints:
            if not isinstance(fp, str) or not PROBLEM_FP_RE.match(fp):
                raise ValueError(f"{context} fingerprint {fp!r} must be 12 lowercase hex characters")
            if fp in seen_fps:
                raise ValueError(f"{context} fingerprint {fp!r} is attached to more than one problem")
            seen_fps.add(fp)
        attempts = row.get("attempts")
        if not isinstance(attempts, list) or not attempts:
            raise ValueError(f"{context}.attempts must be a non-empty array")
        last_round = 0
        for index, attempt in enumerate(attempts):
            attempt_context = f"{context}.attempts[{index}]"
            validate_problem_attempt(attempt, attempt_context)
            if attempt["round"] < last_round:
                raise ValueError(f"{attempt_context}.round goes backwards in time")
            last_round = attempt["round"]
            superseded_by = attempt["superseded_by"]
            if superseded_by is not None and (
                not isinstance(superseded_by, str) or not superseded_by
            ):
                raise ValueError(
                    f"{attempt_context}.superseded_by must be null or a problem_id string"
                )

    # merged_into and superseded_by pointers must resolve to a problem in this file.
    for line_number, row in rows:
        context = f"PROBLEMS.jsonl line {line_number}"
        merged_into = row.get("merged_into")
        if merged_into is not None and merged_into not in seen_ids:
            raise ValueError(f"{context}.merged_into references unknown problem {merged_into!r}")
        for index, attempt in enumerate(row.get("attempts", [])):
            superseded_by = attempt.get("superseded_by")
            if superseded_by is not None and superseded_by not in seen_ids:
                raise ValueError(
                    f"{context}.attempts[{index}].superseded_by references unknown problem "
                    f"{superseded_by!r}"
                )


def validate(root=ROOT):
    with (root / "state" / "QUEUE.json").open(encoding="utf-8") as stream:
        validate_queue(json.load(stream))
    with (root / "state" / "INTENT.json").open(encoding="utf-8") as stream:
        json.load(stream)
    validate_document_limits(root)
    validate_ledger(root)

    claims_path = root / "state" / "CLAIMS.csv"
    claims_bytes = claims_path.read_bytes()
    if b"\r" in claims_bytes:
        raise ValueError("CLAIMS.csv must use LF line endings; found CR byte")
    with claims_path.open(encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        header = next(reader, None)
        if header != EXPECTED_CLAIMS_HEADER:
            raise ValueError("CLAIMS.csv header must contain the eleven expected columns")
        for line_number, row in enumerate(reader, start=2):
            if len(row) != len(EXPECTED_CLAIMS_HEADER):
                raise ValueError(
                    f"CLAIMS.csv line {line_number} has {len(row)} fields; expected 11"
                )
            if not row[0] or not row[1] or not row[2]:
                raise ValueError(f"CLAIMS.csv line {line_number} has an empty id/date/label")
            # Section 5 recheck_by contract: a non-empty recheck_by must be a real
            # calendar date strictly after the claim's access/date anchor, and every
            # time-sensitive label must carry one. Expiry against write-gating rows is
            # enforced by tests/test_ws1_catalogue_contract.py (the product cannot read
            # CLAIMS.csv at an operator site by documented design).
            recheck_raw = (row[10] or "").strip()
            if recheck_raw:
                recheck = parse_iso_date(recheck_raw)
                if recheck is None:
                    raise ValueError(
                        f"CLAIMS.csv line {line_number} has an invalid recheck_by {recheck_raw!r}; "
                        "expected an ISO calendar date"
                    )
                anchor_raw = (row[7] or "").strip() or (row[1] or "").strip()
                anchor = parse_iso_date(anchor_raw)
                if anchor is not None and recheck <= anchor:
                    raise ValueError(
                        f"CLAIMS.csv line {line_number} has recheck_by {recheck_raw!r} "
                        f"not after its anchor date {anchor_raw!r}"
                    )
            base_label = row[2].split(" (", 1)[0]
            if base_label in TIME_SENSITIVE_CLAIM_BASE_LABELS and not recheck_raw:
                raise ValueError(
                    f"CLAIMS.csv line {line_number} label {row[2]!r} is time-sensitive "
                    "and requires recheck_by (section 5: default 90 days)"
                )

    # Problem memory runs last so earlier contracts surface first in fixtures.
    validate_problems(root)


if __name__ == "__main__":
    validate()
    print("state JSON, LEDGER.jsonl, and claims CSV are valid")
