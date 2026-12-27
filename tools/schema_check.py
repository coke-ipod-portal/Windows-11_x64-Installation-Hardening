#!/usr/bin/env python3
"""Validate the repository's JSON documents against schemas/*.schema.json.

Implements only the JSON Schema 2020-12 keywords these schemas use, with no
third-party dependency. An unrecognised keyword is an error, so a constraint
can never be silently skipped.

Usage: python3 tools/schema_check.py                    # the repository documents
       python3 tools/schema_check.py SCHEMA DOCUMENT    # any one pair
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DOCUMENTS = {
    "schemas/settings.schema.json": "WIM-Servicer-Catalogue.json",
    "schemas/classes.schema.json": "catalog/classes.json",
    "schemas/actions.schema.json": "catalog/actions.json",
    "schemas/release.schema.json": "state/RELEASE.json",
    "schemas/firmware.schema.json": "catalog/firmware.json",
    "schemas/probes.schema.json": "catalog/probes.json",
}

ANNOTATIONS = {"$schema", "$id", "title", "description", "$comment"}
KEYWORDS = {"type", "required", "properties", "additionalProperties", "items",
            "enum", "const", "pattern", "minLength", "minItems", "minimum"}

TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "null": lambda v: v is None,
}


class SchemaError(ValueError):
    """The schema itself uses something this checker does not implement."""


def _same(a, b) -> bool:
    return type(a) is type(b) and a == b


def errors(value, schema: dict, path: str = "$") -> list[str]:
    unknown = [k for k in schema if k not in KEYWORDS | ANNOTATIONS and not k.startswith("x-")]
    if unknown:
        raise SchemaError(f"unimplemented schema keyword(s) at {path}: {sorted(unknown)}")
    found: list[str] = []
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(TYPES[n](value) for n in names):
            return [f"{path}: expected {'/'.join(names)}"]
    if "const" in schema and not _same(value, schema["const"]):
        found.append(f"{path}: expected constant {schema['const']!r}")
    if "enum" in schema and not any(_same(value, e) for e in schema["enum"]):
        found.append(f"{path}: {value!r} is not an allowed value")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{path}: does not match {schema['pattern']}")
        if len(value) < schema.get("minLength", 0):
            found.append(f"{path}: shorter than {schema['minLength']}")
    if TYPES["number"](value) and "minimum" in schema and value < schema["minimum"]:
        found.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            found.append(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for i, item in enumerate(value):
                found += errors(item, schema["items"], f"{path}[{i}]")
    if isinstance(value, dict):
        found += [f"{path}: missing {k}" for k in schema.get("required", []) if k not in value]
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                found += errors(item, properties[key], f"{path}.{key}")
            elif extra is False:
                found.append(f"{path}: unexpected property {key}")
            elif isinstance(extra, dict):
                found += errors(item, extra, f"{path}.{key}")
    return found


def load(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8-sig"))


def check_all() -> list[str]:
    return [f"{doc} {e}" for schema, doc in DOCUMENTS.items() for e in errors(load(doc), load(schema))]


def main(argv: list[str]) -> int:
    if argv and len(argv) != 2:
        print("usage: schema_check.py [SCHEMA DOCUMENT]")
        return 2
    if argv:
        schema, document = (json.loads(Path(a).read_text(encoding="utf-8-sig")) for a in argv)
        problems = [f"{argv[1]} {e}" for e in errors(document, schema)]
    else:
        problems = check_all()
    for line in problems[:50]:
        print(line)
    print(f"{len(problems)} schema violation(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
