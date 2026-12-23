"""Shared schema/validation rules for the WS1 static catalogue (WIM-Servicer-Catalogue.json).

Pure-Python, zero dependencies (no PowerShell). The contract test in
tests/test_ws1_catalogue_contract.py uses this module to assert that the shipped
catalogue is structurally sound and every row's claims resolve to state/CLAIMS.csv.
It doubles as the negative-control fixture generator: mutate a valid document and
assert the validator raises.
"""
from datetime import date
from pathlib import Path
import csv
import io
import json
import re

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
EXPECTED_CATEGORIES = ("Hardening", "Privacy", "Edge", "WindowsAI", "WindowsUpdate", "AntiMDM", "Compatibility", "RemoteManagement")
EXPECTED_STATIC_ROWS = 177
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


def load_claim_recheck_rows(claims_path=CLAIMS):
    """Return {claim_id: {label, recheck_by, accessed, date}} for freshness checks.

    Complements load_claims (ids only) with the fields section 5 needs: the
    recheck_by expiry date and its access/date anchor.
    """
    out = {}
    raw = Path(claims_path).read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    stream = io.StringIO(raw.decode("utf-8"))
    reader = csv.reader(stream)
    header = next(reader, None)
    if header != EXPECTED_CLAIMS_HEADER:
        raise ValueError("CLAIMS.csv must use the eleven expected columns")
    for row in reader:
        if not row:
            continue
        if len(row) != len(EXPECTED_CLAIMS_HEADER):
            raise ValueError(f"CLAIMS.csv has {len(row)} fields; expected 11")
        out[row[0]] = {
            "label": row[2],
            "recheck_by": row[10].strip(),
            "accessed": row[7].strip(),
            "date": row[1].strip(),
        }
    return out


def expired_default_on_claim_refs(settings, claim_rows, today):
    """Section 5: a claim whose recheck_by has passed may not gate a write.

    Returns [(row_id, claim_id, recheck_by)] for every default-on catalogue row
    that references a claim with a non-empty recheck_by strictly before ``today``.
    Claims without recheck_by are governed by the time-sensitive coverage rule in
    tools/validate_state.py; this function is the expiry half only. Missing claim
    ids are reported by test_every_row_claim_resolves, not duplicated here.
    """
    violations = []
    for row in settings:
        if str(row.get("default_state", "")).strip().lower() != "on":
            continue
        for claim_id in row.get("claims") or []:
            info = claim_rows.get(str(claim_id))
            if not info:
                continue
            recheck = info.get("recheck_by", "")
            if not recheck:
                continue
            try:
                recheck_date = date.fromisoformat(recheck)
            except ValueError:
                continue  # malformed dates are rejected by the state gate
            if recheck_date < today:
                violations.append((row.get("id"), str(claim_id), recheck))
    return violations


class CatalogueSchemaError(ValueError):
    pass


REQUIRED_ROW_FIELDS = (
    "goal", "scope", "role", "purpose", "mechanism", "skip_switch", "default_state",
    "impact", "uncovered", "offline_validation", "runtime_validation",
    "requires_before_first_boot", "applicability", "tier", "window",
)
ALLOWED_GOALS = {"G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9"}
ALLOWED_DEFAULT_STATES = {"on", "off", "opt-in"}
ALLOWED_SCOPES = {"machine", "default-user"}
ALLOWED_TIERS = {"A", "B", "C"}
ALLOWED_WINDOWS = {"W1", "W2", "W3"}


def row_documentation_issues(row):
    """Every catalogue row must carry the documented decision fields.

    The mission requires each row to state its goal, scope, purpose, mechanism, impact,
    uncovered paths, validation method, and default. Rows without them cannot be reviewed.
    """
    issues = []
    for field in REQUIRED_ROW_FIELDS:
        if field not in row:
            issues.append(f"missing '{field}'")
            continue
        value = row[field]
        if field == "requires_before_first_boot":
            if not isinstance(value, bool):
                issues.append(f"'{field}' must be a boolean")
            continue
        if not isinstance(value, str) or not value.strip():
            issues.append(f"'{field}' must be a non-empty string")
    if row.get("goal") not in ALLOWED_GOALS:
        issues.append(f"goal {row.get('goal')!r} is not G1-G9")
    if row.get("default_state") not in ALLOWED_DEFAULT_STATES:
        issues.append(f"default_state {row.get('default_state')!r} is not on/off/opt-in")
    if row.get("scope") not in ALLOWED_SCOPES:
        issues.append(f"scope {row.get('scope')!r} is not machine/default-user")
    if row.get("tier") not in ALLOWED_TIERS:
        issues.append(f"tier {row.get('tier')!r} is not A/B/C")
    if row.get("window") not in ALLOWED_WINDOWS:
        issues.append(f"window {row.get('window')!r} is not W1/W2/W3")
    if row.get("label") == "SOURCED" and (not isinstance(row.get("source_mapping"), dict) or not row.get("source_mapping")):
        issues.append("SOURCED row is missing source_mapping")
    return issues


def catalogue_path_allowed(path):
    """Portable mirror of Test-CatalogueRegistryPath (SOFTWARE-hive or NTUSER.DAT relative)."""
    if not isinstance(path, str) or not path or path != path.strip():
        return False
    if not re.fullmatch(r"[A-Za-z0-9_. -]+(?:\\[A-Za-z0-9_. -]+)*", path):
        return False
    if any(segment in (".", "..") or segment != segment.strip() for segment in path.split("\\")):
        return False
    return (re.match(r"^(?:Software\\)?Policies\\Microsoft(?:\\|$)", path, re.IGNORECASE) is not None or
            path.lower() in (r"policies\windowsnotepad", r"microsoft\windows\currentversion\policies\paint"))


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
        documentation = row_documentation_issues(row)
        if documentation:
            raise CatalogueSchemaError(f"{where}: " + "; ".join(documentation))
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
        scope = row.get("scope")
        # hive and scope are one decision: SOFTWARE rows are machine-scope and
        # HKCU rows are default-user-scope (the loaded Users\Default\NTUSER.DAT).
        if scope == "machine" and hive != EXPECTED_HIVE:
            raise CatalogueSchemaError(f"{where}: machine-scope row must use hive {EXPECTED_HIVE!r} (got {hive!r})")
        if scope == "default-user" and hive != "HKCU":
            raise CatalogueSchemaError(f"{where}: default-user-scope row must use hive 'HKCU' (got {hive!r})")
        if hive not in (EXPECTED_HIVE, "HKCU"):
            raise CatalogueSchemaError(f"{where}: hive must be {EXPECTED_HIVE!r} or 'HKCU' (got {hive!r})")

        path = row.get("path")
        if not isinstance(path, str) or not path or path != path.strip():
            raise CatalogueSchemaError(f"{where}: 'path' must be a non-empty trimmed string")
        if not catalogue_path_allowed(path):
            raise CatalogueSchemaError(f"{where}: 'path' is outside the reviewed relative SOFTWARE allow-list: {path!r}")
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
