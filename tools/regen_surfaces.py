#!/usr/bin/env python3
"""Regenerate state/SURFACES.json from catalog/surfaces.psd1.

Stage-0 propagation keeps two representations of the surface registry: the
normative PSD1 (authored) and a JSON enumeration (derived) consumed by
tooling. This tool makes the derivation executable instead of hand-maintained;
tests/test_propagation_stage0.py asserts the two stay identical field by
field, so a stale JSON fails the battery.

Usage: python3 tools/regen_surfaces.py [--check]
  --check  compare instead of writing (exit 1 on drift)
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_propagation_stage0 import load_surfaces, check_surface_rows  # noqa: E402

PSD1 = ROOT / "catalog" / "surfaces.psd1"
OUT = ROOT / "state" / "SURFACES.json"


def build_payload() -> dict:
    surfaces = load_surfaces()
    check_surface_rows(surfaces)
    return {
        "schema": "surfaces/1",
        "generated": date.today().isoformat(),
        "source": "catalog/surfaces.psd1",
        "surface_count": len(surfaces),
        "surfaces": surfaces,
        "cross_references": {
            "coverage_artifact": "state/COVERAGE.json",
            "coverage_status": "present-stage-2",
            "markers_artifact": "state/MARKERS.json",
            "delta_artifact": "state/DELTA.jsonl",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on drift instead of writing")
    args = parser.parse_args()
    payload = build_payload()
    rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        # `generated` is a build stamp; compare everything else.
        def strip_stamp(text: str) -> str:
            doc = json.loads(text)
            doc.pop("generated", None)
            return json.dumps(doc, indent=2, ensure_ascii=True)

        if strip_stamp(current) != strip_stamp(rendered):
            print("state/SURFACES.json is stale; run: python3 tools/regen_surfaces.py", file=sys.stderr)
            return 1
        print("state/SURFACES.json matches catalog/surfaces.psd1")
        return 0
    OUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({payload['surface_count']} surfaces)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
