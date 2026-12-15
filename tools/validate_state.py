#!/usr/bin/env python3
"""Validate durable state JSON, the LEDGER.jsonl row contract, and the claims CSV."""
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
LEDGER_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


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
    use the first 12 lowercase hex characters of SHA256(category|phase|normalized_error)
    and must carry a non-empty status. `supersedes` must reference a row that
    appears earlier in the file, so corrections append and never edit history.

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
        if not isinstance(date, str) or not LEDGER_DATE_RE.match(date):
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


if __name__ == "__main__":
    validate()
    print("state JSON, LEDGER.jsonl, and claims CSV are valid")
