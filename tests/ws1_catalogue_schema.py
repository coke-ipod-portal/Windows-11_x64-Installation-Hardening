"""Shared schema/validation rules for the WS1 static catalogue (WIM-Servicer-Catalogue.json).

Pure-Python, zero dependencies (no PowerShell). The contract test in
tests/test_ws1_catalogue_contract.py uses this module to assert that the shipped
catalogue is structurally sound and every row's claims resolve to state/CLAIMS.csv.
It doubles as the negative-control fixture generator: mutate a valid document and
assert the validator raises.
"""
from pathlib import Path
import csv
import json

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE = ROOT / "WIM-Servicer-Catalogue.json"
GOLDEN = ROOT / "tests" / "ws1-catalogue-golden.json"
CLAIMS = ROOT / "state" / "CLAIMS.csv"

EXPECTED_CLAIMS_HEADER = [
    "id", "date", "label", "claim", "source_url", "publisher",
    "published_or_updated", "accessed", "supporting_excerpt", "limits",
    "recheck_by",
]
EXPECTED_SCHEMA_VERSION = 1
EXPECTED_HIVE = "SOFTWARE"
EXPECTED_TYPES = ("REG_DWORD", "REG_SZ")
EXPECTED_CATEGORIES = ("Hardening", "Privacy", "Edge", "WindowsAI", "WindowsUpdate", "AntiMDM")
EXPECTED_STATIC_ROWS = 159
# Original 0-based positions of the four param-driven rows (in the pre-refactor array).
# These are intentionally absent from the static catalogue.
PARAM_DRIVEN_POSITIONS = (81, 87, 159, 160)


def load_json(path):
    raw = Path(path).read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return json.loads(raw.decode("utf-8"))


def load_claims(claims_path=CLAIMS):
    """Return the set of claim ids present in CLAIMS.csv."""
    raw = Path(claims_path).read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    with open(claims_path, encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream)
        header = next(reader, None)
        if header != EXPECTED_CLAIMS_HEADER:
            raise ValueError("CLAIMS.csv must use the eleven expected columns")
        # Reject a malformed row here rather than silently indexing past it.
        ids = set()
        for line_number, row in enumerate(reader, start=2):
            if not row:
                continue
            if len(row) != 11:
                raise ValueError(f"CLAIMS.csv line {line_number} has {len(row)} fields; expected 11")
            ids.add(row[0])
        return ids


class CatalogueSchemaError(ValueError):
    pass


def validate_catalogue(doc, claims_ids=None):
    """Raise CatalogueSchemaError on any structural problem. Raises nothing if valid."""
    if not isinstance(doc, dict):
        raise CatalogueSchemaError("catalogue must be a top-level object")
    if doc.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise CatalogueSchemaError(f"schema_version must be {EXPECTED_SCHEMA_VERSION}")
    settings = doc.get("settings")
    if not isinstance(settings, list) or not settings:
        raise CatalogueSchemaError("'settings' must be a non-empty array")

    seen_ids = set()
    seen_positions = set()
    seen_keys = set()
    for index, row in enumerate(settings):
        where = f"settings[{index}]"
        if not isinstance(row, dict):
            raise CatalogueSchemaError(f"{where}: row must be an object")
        row_id = row.get("id")
        if not isinstance(row_id, str) or not row_id:
            raise CatalogueSchemaError(f"{where}: missing 'id'")
        label = row.get("label")
        if not isinstance(label, str) or not label:
            raise CatalogueSchemaError(f"{where}: missing 'label'")
        if row_id in seen_ids:
            raise CatalogueSchemaError(f"{where}: duplicate id {row_id!r}")
        seen_ids.add(row_id)

        pos = row.get("position")
        if not isinstance(pos, int) or isinstance(pos, bool) or pos < 0:
            raise CatalogueSchemaError(f"{where}: 'position' must be an int >= 0")
        if pos in seen_positions:
            raise CatalogueSchemaError(f"{where}: duplicate position {pos}")
        seen_positions.add(pos)
        if pos in PARAM_DRIVEN_POSITIONS:
            raise CatalogueSchemaError(f"{where}: position {pos} belongs to a param-driven row")

        hive = row.get("hive")
        if hive != EXPECTED_HIVE:
            raise CatalogueSchemaError(f"{where}: hive must be {EXPECTED_HIVE!r}")

        path = row.get("path")
        if not isinstance(path, str) or not path or path != path.strip():
            raise CatalogueSchemaError(f"{where}: 'path' must be a non-empty trimmed string")
        segments = [s for s in path.split("\\") if s]
        if len(segments) < 1 or any(s != s.strip() for s in segments):
            raise CatalogueSchemaError(f"{where}: 'path' has an empty or mis-formatted segment")

        name = row.get("name")
        if not isinstance(name, str) or not name:
            raise CatalogueSchemaError(f"{where}: missing 'name'")

        key = (path, name)
        if key in seen_keys:
            raise CatalogueSchemaError(f"{where}: duplicate path+name {key!r}")
        seen_keys.add(key)

        type_ = row.get("type")
        if type_ not in EXPECTED_TYPES:
            raise CatalogueSchemaError(f"{where}: type must be one of {EXPECTED_TYPES}")

        data = row.get("data")
        if type_ == "REG_DWORD":
            if not isinstance(data, int) or isinstance(data, bool):
                raise CatalogueSchemaError(f"{where}: REG_DWORD 'data' must be an int")
        else:
            if not isinstance(data, str):
                raise CatalogueSchemaError(f"{where}: REG_SZ 'data' must be a string")

        category = row.get("category")
        if category not in EXPECTED_CATEGORIES:
            raise CatalogueSchemaError(f"{where}: category must be one of {EXPECTED_CATEGORIES}")

        original_line = row.get("original_line")
        if not isinstance(original_line, int) or isinstance(original_line, bool) or original_line < 0:
            raise CatalogueSchemaError(f"{where}: 'original_line' must be an int >= 0")

        claims = row.get("claims")
        if not isinstance(claims, list) or not claims or not all(isinstance(c, str) and c for c in claims):
            raise CatalogueSchemaError(f"{where}: 'claims' must be a non-empty list of id strings")
        if claims_ids is not None:
            missing = [c for c in claims if c not in claims_ids]
            if missing:
                raise CatalogueSchemaError(
                    f"{where}: claims not present in state/CLAIMS.csv: {missing!r}"
                )

    if claims_ids is not None:
        # Every AntiMDM row must carry its C-00xx claim (not just a category claim).
        for row in settings:
            if row.get("category") == "AntiMDM":
                specific = [c for c in row.get("claims", []) if c.startswith("C-")]
                if not specific:
                    raise CatalogueSchemaError(
                        f"AntiMDM row {row.get('id')!r} must carry a C-00xx claim anchor"
                    )
    return settings


def load_catalogue(claims_ids=None):
    return validate_catalogue(load_json(CATALOGUE), claims_ids=claims_ids)
