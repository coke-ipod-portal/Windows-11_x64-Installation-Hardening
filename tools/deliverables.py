#!/usr/bin/env python3
"""Delivery records for the spec's 20 deliverables (DELIVER-01/02).

state/DELIVERABLES.json holds one authored record per deliverable. This tool
derives the fields that follow from the files: ContentIdentity,
ImplementationIdentity, DeliveryVerification and state/DISTRIBUTION.json.
It never changes a status, a limitation or a validation reference.

Usage: python3 tools/deliverables.py [--refresh]
  Exits 1 if a location matches no file or a recorded identity is stale.
  tools/release_status.py --repin also refreshes.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECORDS = "state/DELIVERABLES.json"
MANIFEST = "state/DISTRIBUTION.json"
PRODUCT = "WIM-Servicer-2.0.0.ps1"
# What an operator needs: the runtime files and the operator documents.
DISTRIBUTION = (
    PRODUCT, "WIM-Servicer-Catalogue.json", "catalog/classes.json", "catalog/probes.json",
    "catalog/firmware.json", "catalog/actions.json", "schemas/*.json", "LICENSE", "README.md",
    "docs/operator-runbook.md", "docs/human-validation-checklist.md", "docs/CHECKLIST.md",
    "docs/residual-risk.md", "docs/ws2-artifact-matrix.md",
    "docs/research-and-coverage-matrix.md", "docs/firmware-v5-migration-and-lifecycle.md",
)


def files_for(location: str, root: Path) -> list[Path]:
    matches = root.glob(location) if any(c in location for c in "*?[") else [root / location]
    return sorted(p for p in matches
                  if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def content_identity(locations: list[str], root: Path) -> tuple[dict, list[str]]:
    files: set[Path] = set()
    missing = []
    for location in locations:
        found = files_for(location, root)
        if not found:
            missing.append(location)
        files.update(found)
    if len(files) == 1 and not missing:
        return {"sha256": sha256(next(iter(files))), "files": 1}, missing
    lines = "".join(f"{p.relative_to(root).as_posix()}\0{sha256(p)}\n" for p in sorted(files))
    return {"sha256": hashlib.sha256(lines.encode("utf-8")).hexdigest(), "files": len(files)}, missing


def manifest(root: Path) -> dict:
    files = sorted({p for location in DISTRIBUTION for p in files_for(location, root)})
    return {
        "schema": "distribution/1",
        "files": [{"path": p.relative_to(root).as_posix(), "bytes": p.stat().st_size,
                   "sha256": sha256(p)} for p in files],
    }


def derived(record: dict, root: Path) -> tuple[dict, list[str]]:
    identity, missing = content_identity(record["Location"], root)
    result = "FAIL" if missing else "PASS"
    return {
        "ContentIdentity": identity,
        "ImplementationIdentity": f"sha256:{sha256(root / PRODUCT)}",
        "DeliveryVerification": {
            "Method": "tools/deliverables.py: every Location resolves to files and its identity is recomputed",
            "Result": result,
        },
    }, missing


def check(records: dict, root: Path = ROOT, recorded_manifest: dict | None = None) -> list[str]:
    errors: list[str] = []
    if recorded_manifest is None:
        path = root / MANIFEST
        recorded_manifest = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    current = manifest(root)
    listed = {f["path"] for f in current["files"]}
    for location in DISTRIBUTION:
        if not files_for(location, root):
            errors.append(f"{MANIFEST}: no file for {location}")
    if recorded_manifest != current:
        stale = sorted(listed ^ {f["path"] for f in recorded_manifest.get("files", [])})
        stale += [f["path"] for f in current["files"] if f not in recorded_manifest.get("files", [])]
        errors.append(f"{MANIFEST} is stale: {sorted(set(stale))[:5]}")
    for record in records["deliverables"]:
        name = record["DeliverableId"]
        fields, missing = derived(record, root)
        errors += [f"{name}: no file for {location}" for location in missing]
        errors += [f"{name}: {key} is stale" for key, value in fields.items() if record.get(key) != value]
    return errors


def refresh(root: Path = ROOT) -> None:
    (root / MANIFEST).write_text(json.dumps(manifest(root), indent=2) + "\n", encoding="utf-8")
    path = root / RECORDS
    records = json.loads(path.read_text(encoding="utf-8"))
    for record in records["deliverables"]:
        record.update(derived(record, root)[0])
    path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    if argv[1:] == ["--refresh"]:
        refresh()
    records = json.loads((ROOT / RECORDS).read_text(encoding="utf-8"))
    errors = check(records)
    counts = {s: sum(r["CurrentStatus"] == s for r in records["deliverables"])
              for s in ("Delivered", "Partial", "NotProduced")}
    print(" ".join(f"{k}={v}" for k, v in counts.items()))
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
