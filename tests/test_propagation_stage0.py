"""Stage-0 propagation contracts (spec sections 23 and 24).

These are portable, text/data-level checks. They validate the surface registry
(`catalog/surfaces.psd1`), its persisted enumeration (`state/SURFACES.json`), the
fixed-area checklist skeleton (`docs/CHECKLIST.md`), the marker inventory
(`state/MARKERS.json`), and the change manifest (`state/DELTA.jsonl`).

They do NOT execute PowerShell and do NOT claim that any checklist step has been
performed. Markers move from `open` to `filled`/`resolved-na` only through the
stage-9 protocol (content line ending in `(change: <change_id>)`, inventory state
flipped in the same increment); readiness is claimed only after every marker has
left `open`.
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
FILLED_RE = re.compile(
    r"^- \*\*(%s):\*\* .*\(change: (CHG-\d{4})\)$" % "|".join(SLOTS)
)
NA_RE = re.compile(r"^- not-applicable: \S")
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
    """Classify every area as exactly one complete state (spec 24.7 invariant 12).

    Returns ``(areas, open_markers, states)``:

    - ``areas``: area headings in document order;
    - ``open_markers``: ``[(CHK-id, slot)]`` for markers still open, in document
      order (the canonical inventory order for open entries);
    - ``states``: ``{CHK-id: {"kind": "open"|"filled"|"na",
      "slots": [(slot, change_id_or_None)], "predicate": str|None}}``.

    An area must be exactly one of: seven open markers in slot order, seven
    filled slot lines in slot order each ending in ``(change: CHG-xxxx)``, or a
    single ``not-applicable`` line. Mixed or partial areas raise AssertionError.
    """
    lines = text.splitlines()
    areas = []
    open_markers = []
    states = {}
    current_id = None
    markers = []
    filled = []
    na_lines = []

    def close_block():
        if current_id is None:
            return
        if markers and (filled or na_lines):
            raise AssertionError(
                f"{current_id} mixes open markers with filled/not-applicable content")
        if na_lines and filled:
            raise AssertionError(
                f"{current_id} mixes not-applicable with filled content")
        if na_lines:
            if len(na_lines) != 1:
                raise AssertionError(
                    f"{current_id} has {len(na_lines)} not-applicable lines; expected 1")
            states[current_id] = {"kind": "na", "slots": [],
                                  "predicate": na_lines[0]}
            return
        source = filled if filled else markers
        if len(source) != 7:
            raise AssertionError(
                f"{current_id} has {len(source)} slots; expected 7")
        # markers entries are (CHK-id, slot); filled entries are (slot, change_id)
        slots = [entry[0] if filled else entry[1] for entry in source]
        if slots != list(SLOTS):
            raise AssertionError(
                f"{current_id} slot order/content wrong: {slots}")
        if filled:
            states[current_id] = {"kind": "filled", "slots": filled,
                                  "predicate": None}
        else:
            states[current_id] = {"kind": "open",
                                  "slots": [(slot, None) for slot in slots],
                                  "predicate": None}
            open_markers.extend((current_id, slot) for slot in slots)

    for line in lines:
        stripped = line.strip()
        heading = re.match(r"^### (Area (\d+) — .+)$", stripped)
        if heading:
            close_block()
            areas.append(heading.group(1))
            number = int(heading.group(2))
            current_id = f"CHK-{number:02d}"
            if current_id in states:
                raise AssertionError(f"duplicate area heading for {current_id}")
            markers, filled, na_lines = [], [], []
            continue
        marker = MARKER_RE.match(stripped)
        if marker:
            if current_id is None:
                raise AssertionError("marker appears before any area heading")
            if marker.group(1) != current_id:
                raise AssertionError(
                    f"marker {marker.group(1)} appears inside {current_id}")
            markers.append((marker.group(1), marker.group(2)))
            continue
        if stripped.startswith("<!-- propagate:"):
            raise AssertionError(f"malformed propagate marker: {stripped!r}")
        if current_id is None:
            continue
        slot_line = FILLED_RE.match(stripped)
        if slot_line:
            filled.append((slot_line.group(1), slot_line.group(2)))
            continue
        if stripped.startswith("- **"):
            raise AssertionError(
                f"malformed or uncited filled slot line in {current_id}: {stripped[:70]!r}")
        if NA_RE.match(stripped):
            na_lines.append(stripped[len("- not-applicable: "):])
    close_block()
    if not states:
        raise AssertionError("no area headings found")
    return areas, open_markers, states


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
        self.areas, self.open_markers, self.states = parse_checklist(self.text)

    def test_twelve_areas_and_eighty_four_markers(self):
        """Every area is one complete state and all 84 slots stay accounted for."""
        self.assertEqual(len(self.areas), 12)
        numbers = {re.match(r"^Area (\d+) — ", area).group(1) for area in self.areas}
        self.assertEqual(numbers, {str(index) for index in range(1, 13)})
        self.assertEqual(set(self.states), set(AREAS))
        total = sum(
            7 if state["kind"] == "na" else len(state["slots"])
            for state in self.states.values()
        )
        self.assertEqual(total, 84)
        for area_id, state in self.states.items():
            self.assertIn(state["kind"], {"open", "filled", "na"}, area_id)

    def test_every_area_carries_all_seven_slots_in_order(self):
        for area_id, state in self.states.items():
            if state["kind"] == "na":
                self.assertTrue(state["predicate"], f"{area_id} na line lacks predicate")
                continue
            slots = [slot for slot, _ in state["slots"]]
            self.assertEqual(slots, list(SLOTS), f"{area_id} slot order/content wrong")

    def test_scaffolding_sections_present(self):
        for heading in (
            "**Purpose.**", "**Prerequisites.**", "**How to use.**",
            "**Abort of last resort.**", "**Sign-off.**",
        ):
            self.assertIn(heading, self.text)

    def _synthetic_open_area_doc(self):
        open_block = "\n".join([
            "### Area 12 — Synthetic open area",
            "<!-- propagate:CHK-12:command -->",
            "<!-- propagate:CHK-12:observation -->",
            "<!-- propagate:CHK-12:passfail -->",
            "<!-- propagate:CHK-12:timeout -->",
            "<!-- propagate:CHK-12:abort -->",
            "<!-- propagate:CHK-12:evidence -->",
            "<!-- propagate:CHK-12:recovery -->",
            "",
        ])
        start = self.text.index("### Area 12 — ")
        end = self.text.index("**Abort of last resort.**")
        return self.text[:start] + open_block + self.text[end:]

    def test_negative_control_malformed_marker_is_rejected(self):
        base = self._synthetic_open_area_doc()
        mutated = base.replace("<!-- propagate:CHK-12:command -->", "<!-- propagate:CHK-12:cmd -->", 1)
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)

    def test_negative_control_missing_marker_is_rejected(self):
        base = self._synthetic_open_area_doc()
        mutated = base.replace("<!-- propagate:CHK-12:timeout -->\n", "", 1)
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)

    def test_negative_control_partial_filled_area_is_rejected(self):
        """Deleting one filled slot line must fail invariant 12 (no partial areas)."""
        line = re.search(
            r"^- \*\*timeout:\*\* .*\(change: CHG-\d{4}\)$",
            self.text, re.M,
        )
        self.assertIsNotNone(line)
        mutated = self.text.replace(line.group(0) + "\n", "", 1)
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)

    def test_negative_control_uncited_filled_line_is_rejected(self):
        """A filled slot line without its change citation must fail."""
        line = re.search(
            r"^- \*\*abort:\*\* .*\(change: CHG-\d{4}\)$",
            self.text, re.M,
        )
        self.assertIsNotNone(line)
        stripped = re.sub(r" \(change: CHG-\d{4}\)$", "", line.group(0))
        mutated = self.text.replace(line.group(0), stripped, 1)
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)

    def test_negative_control_mixed_marker_and_filled_is_rejected(self):
        """An area mixing an open marker with filled content must fail."""
        heading = re.search(r"^### Area 1 — .+$", self.text, re.M)
        self.assertIsNotNone(heading)
        mutated = self.text.replace(
            heading.group(0) + "\n",
            heading.group(0) + "\n<!-- propagate:CHK-01:command -->\n",
            1,
        )
        with self.assertRaises(AssertionError):
            parse_checklist(mutated)


def load_delta_ids():
    return {
        json.loads(line)["change_id"]
        for line in DELTA_JSONL.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }


def assert_inventory_matches(payload, states, open_markers, delta_ids):
    """Inventory and document must describe the same fill state (invariant 14).

    Shared core: the real test runs it against the committed artifacts; the
    negative control runs it against a deliberately drifted copy.
    """
    entries = payload.get("markers", [])
    canonical = [(area, slot) for area in AREAS for slot in SLOTS]
    actual = [(entry["area"], entry["slot"]) for entry in entries]
    if actual != canonical:
        raise AssertionError("state/MARKERS.json is not in canonical area/slot order")
    doc_open = [
        (entry["area"], entry["slot"]) for entry in entries
        if entry.get("state") == "open"
    ]
    if doc_open != list(open_markers):
        raise AssertionError(
            "open inventory entries drifted from the markers still in docs/CHECKLIST.md")
    for entry in entries:
        state = entry.get("state")
        area_id, slot = entry["area"], entry["slot"]
        area_state = states.get(area_id)
        if area_state is None:
            raise AssertionError(f"{area_id} missing from the checklist document")
        if state == "filled":
            if area_state["kind"] != "filled":
                raise AssertionError(
                    f"{entry['marker']} marked filled but {area_id} is {area_state['kind']}")
            if (slot, entry.get("change_id")) not in area_state["slots"]:
                raise AssertionError(
                    f"{entry['marker']} change_id does not match its filled line")
            if entry.get("change_id") not in delta_ids:
                raise AssertionError(
                    f"{entry['marker']} cites {entry.get('change_id')!r} absent from state/DELTA.jsonl")
        elif state == "open":
            if area_state["kind"] != "open":
                raise AssertionError(
                    f"{entry['marker']} marked open but {area_id} is {area_state['kind']}")
        elif state == "resolved-na":
            if area_state["kind"] != "na":
                raise AssertionError(
                    f"{entry['marker']} marked resolved-na but {area_id} is not na")
        else:
            raise AssertionError(f"{entry['marker']} has invalid state {state!r}")


class MarkerInventoryTests(unittest.TestCase):
    def setUp(self):
        self.payload = json.loads(MARKERS_JSON.read_text(encoding="utf-8"))
        _, self.open_markers, self.states = parse_checklist(
            CHECKLIST.read_text(encoding="utf-8"))

    def test_inventory_matches_checklist(self):
        entries = self.payload.get("markers", [])
        self.assertEqual(len(entries), 84)
        assert_inventory_matches(
            self.payload, self.states, self.open_markers, load_delta_ids())

    def test_inventory_is_hashed_and_typed(self):
        entries = self.payload["markers"]
        delta_ids = load_delta_ids()
        for entry in entries:
            self.assertIn(entry["state"], {"open", "filled", "resolved-na"})
            if entry["state"] == "open":
                self.assertIsNone(entry["change_id"])
            elif entry["state"] == "filled":
                self.assertRegex(entry["change_id"], r"^CHG-\d{4}$")
                self.assertIn(entry["change_id"], delta_ids)
            else:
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

    def test_negative_control_inventory_state_drift_is_detected(self):
        """Flipping one inventory state away from the document must fail."""
        mutated = json.loads(json.dumps(self.payload))
        entry = next(
            e for e in mutated["markers"] if e["marker"] == "CHK-01:command")
        entry["state"] = "open"
        entry["change_id"] = None
        with self.assertRaises(AssertionError):
            assert_inventory_matches(
                mutated, self.states, self.open_markers, load_delta_ids())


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
