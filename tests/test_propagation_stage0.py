"""Stage-0 propagation contracts (spec sections 23 and 24).

These are portable, text/data-level checks. They validate the surface registry
(`catalog/surfaces.psd1`), its persisted enumeration (`state/SURFACES.json`), the
fixed-area checklist skeleton (`docs/CHECKLIST.md`), the marker inventory
(`state/MARKERS.json`), and the change manifest (`state/DELTA.jsonl`).

They do NOT execute PowerShell and do NOT claim that any checklist step has been
performed. At stage 0 every marker is open by design; readiness is claimed only
after stage 9 fills or resolves every marker.
"""
from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SURFACES_PSD1 = ROOT / "catalog" / "surfaces.psd1"
SURFACES_JSON = ROOT / "state" / "SURFACES.json"
MARKERS_JSON = ROOT / "state" / "MARKERS.json"
DELTA_JSONL = ROOT / "state" / "DELTA.jsonl"
CHECKLIST = ROOT / "docs" / "CHECKLIST.md"

REQUIRED_FIELDS = (
    "Id", "Glob", "Kind", "Consumes", "Applicability",
    "Authority", "UpdateMode", "Verifier", "CoverageStatus",
)
ALLOWED_STATUS = {"enumerated", "enumerated-partial", "not-enumerable", "not-applicable"}
ALLOWED_AUTHORITY = {"normative", "derived", "evidence", "historical"}
ALLOWED_UPDATE = {"edit", "regenerate", "supersede", "create", "delete"}
ALLOWED_CHANGE_KINDS = {
    "version-bump", "parameter-change", "exit-code", "class-change",
    "tier-change", "guard", "test", "schema", "evidence-label",
    "doc-new", "doc-superseded",
}
SLOTS = ("command", "observation", "passfail", "timeout", "abort", "evidence", "recovery")
AREAS = tuple(f"CHK-{index:02d}" for index in range(1, 13))
MARKER_RE = re.compile(
    r"^<!-- propagate:(CHK-\d\d):(%s) -->$" % "|".join(SLOTS)
)
SLOT_KINDS = {
    "command": ["parameter-change", "exit-code", "class-change", "tier-change", "guard", "test", "doc-new"],
    "observation": ["class-change", "tier-change", "evidence-label", "doc-new"],
    "passfail": ["exit-code", "guard", "test", "class-change"],
    "timeout": ["parameter-change", "guard"],
    "abort": ["exit-code", "guard", "tier-change"],
    "evidence": ["evidence-label", "class-change", "tier-change"],
    "recovery": ["class-change", "tier-change", "guard"],
}


# ---------------------------------------------------------------------------
# Minimal strict PSD1 reader for the surface registry subset.
# The registry is authored as a single hashtable of hashtables/arrays/strings;
# this reader rejects anything outside that subset instead of guessing.
# ---------------------------------------------------------------------------

def _tokenize(text: str):
    tokens = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char in " \t\r\n":
            index += 1
            continue
        if char == "#":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if text.startswith("@{", index):
            tokens.append(("{", None))
            index += 2
            continue
        if text.startswith("@(", index):
            tokens.append(("(", None))
            index += 2
            continue
        if char in "})":
            tokens.append((char, None))
            index += 1
            continue
        if char in ",;=":
            tokens.append((char, None))
            index += 1
            continue
        if char == "'":
            cursor = index + 1
            buffer = []
            while cursor < length:
                if text[cursor] == "'":
                    if cursor + 1 < length and text[cursor + 1] == "'":
                        buffer.append("'")
                        cursor += 2
                        continue
                    break
                buffer.append(text[cursor])
                cursor += 1
            if cursor >= length:
                raise ValueError("unterminated single-quoted string")
            tokens.append(("str", "".join(buffer)))
            index = cursor + 1
            continue
        cursor = index
        while cursor < length and text[cursor] not in " \t\r\n,;=(){}@#'":
            cursor += 1
        if cursor == index:
            raise ValueError(f"unexpected character {char!r} at offset {index}")
        tokens.append(("bare", text[index:cursor]))
        index = cursor
    return tokens


class _Psd1Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.index = 0

    def _peek(self):
        if self.index >= len(self.tokens):
            return (None, None)
        return self.tokens[self.index]

    def _next(self):
        token = self._peek()
        self.index += 1
        return token

    def parse_value(self):
        kind, value = self._next()
        if kind == "{":
            return self._parse_hash()
        if kind == "(":
            return self._parse_array()
        if kind in ("str", "bare"):
            return value
        raise ValueError(f"unexpected token {kind!r} where a value was expected")

    def _parse_hash(self):
        result = {}
        while True:
            kind, value = self._next()
            if kind == "}":
                break
            if kind in (",", ";"):
                continue
            if kind not in ("str", "bare"):
                raise ValueError(f"unexpected token {kind!r} in hashtable key position")
            key = value
            separator_kind, _ = self._next()
            if separator_kind != "=":
                raise ValueError(f"expected '=' after key {key!r}, got {separator_kind!r}")
            result[key] = self.parse_value()
        return result

    def _parse_array(self):
        result = []
        while True:
            kind, value = self._next()
            if kind == ")":
                break
            if kind in (",", ";"):
                continue
            self.index -= 1
            result.append(self.parse_value())
        return result


def read_psd1(path: Path):
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return _Psd1Parser(_tokenize(raw.decode("utf-8"))).parse_value()


def load_surfaces():
    document = read_psd1(SURFACES_PSD1)
    if document.get("schema") != "surfaces/1":
        raise AssertionError("catalog/surfaces.psd1 schema must be 'surfaces/1'")
    surfaces = document.get("surfaces")
    if not isinstance(surfaces, list) or not surfaces:
        raise AssertionError("catalog/surfaces.psd1 must carry a non-empty surfaces array")
    return surfaces


def check_surface_rows(surfaces):
    """Raise AssertionError on any schema/enum/glob violation."""
    seen = set()
    for row in surfaces:
        if not isinstance(row, dict):
            raise AssertionError("surface row is not a hashtable")
        missing = [field for field in REQUIRED_FIELDS if field not in row]
        if missing:
            raise AssertionError(f"surface row missing fields: {missing}")
        row_id = row["Id"]
        if not isinstance(row_id, str) or not re.match(r"^S\d{2}$", row_id):
            raise AssertionError(f"invalid surface Id {row_id!r}")
        if row_id in seen:
            raise AssertionError(f"duplicate surface Id {row_id!r}")
        seen.add(row_id)
        if row["CoverageStatus"] not in ALLOWED_STATUS:
            raise AssertionError(f"{row_id}: invalid CoverageStatus {row['CoverageStatus']!r}")
        if row["Authority"] not in ALLOWED_AUTHORITY:
            raise AssertionError(f"{row_id}: invalid Authority {row['Authority']!r}")
        if row["UpdateMode"] not in ALLOWED_UPDATE:
            raise AssertionError(f"{row_id}: invalid UpdateMode {row['UpdateMode']!r}")
        consumes = row["Consumes"]
        if not isinstance(consumes, list) or not consumes:
            raise AssertionError(f"{row_id}: Consumes must be a non-empty array")
        unknown = [kind for kind in consumes if kind not in ALLOWED_CHANGE_KINDS]
        if unknown:
            raise AssertionError(f"{row_id}: unknown change kinds {unknown}")
        glob = row["Glob"]
        if not isinstance(glob, str) or not glob:
            raise AssertionError(f"{row_id}: Glob must be a non-empty string")
        matches = list(ROOT.glob(glob))
        if not matches:
            raise AssertionError(f"{row_id}: Glob {glob!r} resolves to no file")
        verifier = row["Verifier"]
        if not isinstance(verifier, str) or not (ROOT / verifier).exists():
            raise AssertionError(f"{row_id}: Verifier {verifier!r} does not resolve")
    return seen


def parse_checklist(text: str):
    """Return (areas, markers) or raise AssertionError on a malformed skeleton."""
    lines = text.splitlines()
    areas = []
    markers = []
    current = None
    pending_slots = None
    for line in lines:
        stripped = line.strip()
        heading = re.match(r"^### (Area \d+ — .+)$", stripped)
        if heading:
            if pending_slots is not None and len(pending_slots) != 7:
                raise AssertionError(f"area {current} has {len(pending_slots)} markers; expected 7")
            current = heading.group(1)
            areas.append(current)
            pending_slots = []
            continue
        marker = MARKER_RE.match(stripped)
        if marker:
            if current is None:
                raise AssertionError("marker appears before any area heading")
            pending_slots.append((marker.group(1), marker.group(2)))
            markers.append((marker.group(1), marker.group(2)))
        elif stripped.startswith("<!-- propagate:"):
            raise AssertionError(f"malformed propagate marker: {stripped!r}")
    if pending_slots is not None and len(pending_slots) != 7:
        raise AssertionError(f"area {current} has {len(pending_slots)} markers; expected 7")
    return areas, markers


def canonical_marker_entries(markers):
    entries = []
    for area, slot in markers:
        entries.append({
            "marker": f"{area}:{slot}",
            "surface": "docs/CHECKLIST.md",
            "area": area,
            "slot": slot,
            "state": "open",
            "change_id": None,
            "change_kinds": SLOT_KINDS[slot],
        })
    return entries


def load_delta():
    rows = []
    for line in DELTA_JSONL.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def check_delta(rows):
    for row in rows:
        for field in ("change_id", "source", "artifact", "status"):
            if not isinstance(row.get(field), str) or not row[field]:
                raise AssertionError(f"DELTA row missing {field}: {row!r}")
        if row["status"] not in {"propagated", "not-applicable", "blocked"}:
            raise AssertionError(f"DELTA row invalid status {row['status']!r}")
        surfaces = row.get("surfaces")
        if surfaces:
            if not isinstance(surfaces, list) or not all(isinstance(item, str) for item in surfaces):
                raise AssertionError(f"DELTA row {row['change_id']}: surfaces must be a string array")
        elif not row.get("no_surface_reason"):
            raise AssertionError(f"DELTA row {row['change_id']} has neither surfaces nor a no_surface_reason")


class SurfaceRegistryTests(unittest.TestCase):
    def test_registry_parses_and_declares_schema(self):
        document = read_psd1(SURFACES_PSD1)
        self.assertEqual(document.get("schema"), "surfaces/1")
        self.assertIsInstance(document.get("surfaces"), list)

    def test_surface_rows_satisfy_schema_and_enums(self):
        check_surface_rows(load_surfaces())

    def test_negative_control_missing_field_is_rejected(self):
        rows = load_surfaces()
        mutated = [dict(row) for row in rows]
        del mutated[0]["Verifier"]
        with self.assertRaises(AssertionError):
            check_surface_rows(mutated)

    def test_negative_control_unknown_status_is_rejected(self):
        rows = load_surfaces()
        mutated = [dict(row) for row in rows]
        mutated[0]["CoverageStatus"] = "mostly-done"
        with self.assertRaises(AssertionError):
            check_surface_rows(mutated)

    def test_negative_control_broken_glob_is_rejected(self):
        rows = load_surfaces()
        mutated = [dict(row) for row in rows]
        mutated[0]["Glob"] = "does/not/exist.md"
        with self.assertRaises(AssertionError):
            check_surface_rows(mutated)

    def test_negative_control_duplicate_id_is_rejected(self):
        rows = load_surfaces()
        mutated = [dict(row) for row in rows]
        mutated[1]["Id"] = mutated[0]["Id"]
        with self.assertRaises(AssertionError):
            check_surface_rows(mutated)

    def test_surfaces_json_matches_registry(self):
        surfaces = load_surfaces()
        payload = json.loads(SURFACES_JSON.read_text(encoding="utf-8"))
        self.assertEqual(payload.get("schema"), "surfaces/1")
        self.assertEqual(payload.get("surface_count"), len(surfaces))
        self.assertEqual(
            [row.get("Id") for row in payload.get("surfaces", [])],
            [row["Id"] for row in surfaces],
            "state/SURFACES.json drifted from catalog/surfaces.psd1",
        )
        for registry_row, json_row in zip(surfaces, payload["surfaces"]):
            for field in REQUIRED_FIELDS:
                self.assertEqual(json_row.get(field), registry_row[field], f"{registry_row['Id']}.{field} drifted")
        self.assertEqual(payload["cross_references"]["markers_artifact"], "state/MARKERS.json")
        self.assertEqual(payload["cross_references"]["delta_artifact"], "state/DELTA.jsonl")


class ChecklistSkeletonTests(unittest.TestCase):
    def setUp(self):
        self.text = CHECKLIST.read_text(encoding="utf-8")

    def test_twelve_areas_and_eighty_four_markers(self):
        areas, markers = parse_checklist(self.text)
        self.assertEqual(len(areas), 12)
        self.assertEqual(len(markers), 84)
        numbers = {re.match(r"^Area (\d+) — ", area).group(1) for area in areas}
        self.assertEqual(numbers, {str(index) for index in range(1, 13)})

    def test_every_area_carries_all_seven_slots_in_order(self):
        areas, markers = parse_checklist(self.text)
        by_area = {}
        for area, slot in markers:
            by_area.setdefault(area, []).append(slot)
        for area in AREAS:
            self.assertEqual(by_area[area], list(SLOTS), f"{area} slot order/content wrong")

    def test_scaffolding_sections_present(self):
        for heading in (
            "**Purpose.**", "**Prerequisites.**", "**How to use.**",
            "**Abort of last resort.**", "**Sign-off.**",
        ):
            self.assertIn(heading, self.text)

    def test_negative_control_malformed_marker_is_rejected(self):
        mutated = self.text.replace(
            "<!-- propagate:CHK-01:command -->",
            "<!-- propagate:CHK-01:cmd -->",
            1,
        )
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)

    def test_negative_control_missing_marker_is_rejected(self):
        mutated = self.text.replace("<!-- propagate:CHK-01:timeout -->\n", "", 1)
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)


class MarkerInventoryTests(unittest.TestCase):
    def setUp(self):
        self.payload = json.loads(MARKERS_JSON.read_text(encoding="utf-8"))

    def test_inventory_matches_checklist(self):
        _, markers = parse_checklist(CHECKLIST.read_text(encoding="utf-8"))
        entries = self.payload.get("markers", [])
        self.assertEqual(len(entries), 84)
        self.assertEqual(
            [(entry["area"], entry["slot"]) for entry in entries],
            markers,
            "state/MARKERS.json drifted from docs/CHECKLIST.md",
        )

    def test_inventory_is_hashed_and_open(self):
        entries = self.payload["markers"]
        for entry in entries:
            self.assertEqual(entry["state"], "open")
            self.assertIsNone(entry["change_id"])
            self.assertIn(entry["slot"], SLOT_KINDS)
            for kind in entry["change_kinds"]:
                self.assertIn(kind, ALLOWED_CHANGE_KINDS)
        canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(
            self.payload.get("manifest_sha256"),
            hashlib.sha256(canonical).hexdigest(),
            "marker inventory hash does not match its contents",
        )

    def test_inventory_area_count(self):
        self.assertEqual(self.payload.get("area_count"), 12)
        self.assertEqual(self.payload.get("marker_count"), 84)


class DeltaManifestTests(unittest.TestCase):
    def test_delta_rows_have_destinations(self):
        check_delta(load_delta())

    def test_delta_references_existing_change_ids(self):
        rows = load_delta()
        self.assertTrue(rows, "state/DELTA.jsonl must not be empty")
        for row in rows:
            self.assertRegex(row["change_id"], r"^CHG-\d{4}$")
            self.assertIn("state/LEDGER.jsonl:", row["source"])

    def test_negative_control_delta_without_destination_is_rejected(self):
        rows = load_delta()
        mutated = [dict(row) for row in rows]
        mutated[0].pop("surfaces", None)
        mutated[0].pop("no_surface_reason", None)
        with self.assertRaises(AssertionError):
            check_delta(mutated)

    def test_negative_control_delta_bad_status_is_rejected(self):
        rows = load_delta()
        mutated = [dict(row) for row in rows]
        mutated[0]["status"] = "maybe"
        with self.assertRaises(AssertionError):
            check_delta(mutated)


if __name__ == "__main__":
    unittest.main()
