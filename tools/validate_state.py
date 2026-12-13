#!/usr/bin/env python3
"""Validate durable state JSON and the fixed-column claims CSV."""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CLAIMS_HEADER = ["id", "date", "label", "claim", "source_url", "publisher", "published_or_updated", "accessed", "supporting_excerpt", "limits", "recheck_by"]


MAX_OPEN_QUEUE_ITEMS = 12
MAX_HANDOFF_LINES = 25
MAX_GUARDS_LINES = 20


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


def validate(root=ROOT):
    with (root / "state" / "QUEUE.json").open(encoding="utf-8") as stream:
        validate_queue(json.load(stream))
    with (root / "state" / "INTENT.json").open(encoding="utf-8") as stream:
        json.load(stream)
    validate_document_limits(root)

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
    print("state JSON and claims CSV are valid")
