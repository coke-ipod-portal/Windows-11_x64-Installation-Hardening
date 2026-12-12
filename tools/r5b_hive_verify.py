#!/usr/bin/env python3
"""R5b independent byte-level hive verification (Part 7 R5b).

Parses a registry hive (.hiv) with regipy (a different-stack parser than the
reg.exe/.NET path the servicer writes through) and asserts targeted values
against a JSON expect manifest.

The servicer writes REG_DWORD and REG_SZ values into offline hives loaded via
reg.exe LOAD; write-readback through the same stack only proves bytes, not
independent verification. This verifier is the independent stack.

Usage:
    python3 tools/r5b_hive_verify.py --hive <hive.hiv> --expect <manifest.json>

Manifest schema (JSON, a list of entries):
    [{"path": "Policies\\Microsoft\\Edge",     # required, subkey path; "" = hive root
      "name":  "AllowTelemetry",               # required, value name (exact)
      "type":  "REG_DWORD" | "REG_SZ",          # required
      "data":  1 | "somestring"}]               # required

Exit codes:
    0  all expectations verified
    1  verification failed (reason reported)
    2  usage error (bad arguments/manifest/hive preconditions)

Output: single-line JSON to stdout, e.g.
    {"result": "pass", "hive": "...", "verified": [{path, name, type, data}]}
    {"result": "fail", "reason": "..."}
"""

import argparse
import json
import sys
from pathlib import Path

MAGIC = b"regf"
SUPPORTED_TYPES = ("REG_DWORD", "REG_SZ")


def emit(obj):
    print(json.dumps(obj))


def fail(reason, code=1):
    emit({"result": "fail", "reason": reason})
    sys.exit(code)


def load_manifest(path):
    p = Path(path)
    if not p.is_file():
        fail(f"expect manifest not found: {path}", code=2)
    try:
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        fail(f"expect manifest is not valid JSON ({e})", code=2)
    except OSError as e:
        fail(f"expect manifest unreadable: {e}", code=2)
    if not isinstance(data, list):
        fail("expect manifest must be a JSON list of expectations", code=2)
    if not data:
        fail("expect manifest is empty", code=2)
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            fail(f"expect manifest entry {i} must be an object", code=2)
        for key in ("path", "name", "type", "data"):
            if key not in entry:
                fail(f"expect manifest entry {i} is missing required key '{key}'", code=2)
        if entry["type"] not in SUPPORTED_TYPES:
            fail(f"expect manifest entry {i}: unsupported type '{entry['type']}' (supported: {SUPPORTED_TYPES})", code=2)
        if not isinstance(entry["path"], str):
            fail(f"expect manifest entry {i}: 'path' must be a string (empty string = hive root)", code=2)
        if not isinstance(entry["name"], str):
            fail(f"expect manifest entry {i}: 'name' must be a string", code=2)
        if entry["type"] == "REG_DWORD":
            if isinstance(entry["data"], bool) or not isinstance(entry["data"], int):
                fail(f"expect manifest entry {i}: REG_DWORD data must be an integer, got {type(entry['data']).__name__}", code=2)
            if not 0 <= entry["data"] <= 0xFFFFFFFF:
                fail(f"expect manifest entry {i}: REG_DWORD data {entry['data']} out of range 0..0xFFFFFFFF", code=2)
        else:
            if not isinstance(entry["data"], str):
                fail(f"expect manifest entry {i}: REG_SZ data must be a string, got {type(entry['data']).__name__}", code=2)
    return data


def check_hive_preconditions(hive_path):
    p = Path(hive_path)
    if not p.is_file():
        fail(f"hive not found: {hive_path}", code=2)
    try:
        with p.open("rb") as f:
            header = f.read(len(MAGIC))
    except OSError as e:
        fail(f"hive unreadable: {e}", code=2)
    if header != MAGIC:
        fail(f"not a registry hive (expected regf magic, got {header!r}): {hive_path}", code=2)
    return p


def verify(hive_path, manifest):
    try:
        from regipy.registry import RegistryHive
    except ImportError:
        fail("regipy is not installed; cannot verify (pip install regipy==6.5.0)", code=2)

    try:
        hive = RegistryHive(str(hive_path))
    except Exception as e:
        fail(f"regipy could not parse hive ({type(e).__name__}: {e})")

    verified = []
    for i, entry in enumerate(manifest):
        expect_type = entry["type"]
        expect_data = entry["data"]

        key_path = entry["path"].strip()
        is_root = key_path in ("", "\\")
        try:
            if is_root:
                # A partial hive (e.g. produced by reg.exe save of one key) has its
                # saved key as the root NK record; path "" or "\\" means that root.
                key = hive.root
            else:
                key = hive.get_key(key_path.lstrip("\\"))
        except Exception as e:
            fail(f"expect entry {i} ({entry['path'] or '<root>'}): subkey not found ({type(e).__name__}: {e})")

        if key is None:
            fail(f"expect entry {i} ({entry['path'] or '<root>'}): subkey not found")

        matches = []
        for v in key.iter_values():
            if v.name == entry["name"]:
                matches.append(v)

        if not matches:
            fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): value not found in hive")
        if len(matches) > 1:
            fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): {len(matches)} duplicate values of the same name; cannot verify")

        value = matches[0]
        if value.value_type != expect_type:
            fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): type mismatch - expected {expect_type}, hive says {value.value_type}")

        if expect_type == "REG_DWORD":
            if not isinstance(value.value, int) or isinstance(value.value, bool):
                fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): REG_DWORD value is not an int ({type(value.value).__name__})")
            if value.value != expect_data:
                fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): data mismatch - expected {expect_data}, hive says {value.value}")
        else:
            if not isinstance(value.value, str):
                fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): REG_SZ value is not a string ({type(value.value).__name__})")
            if value.value != expect_data:
                fail(f"expect entry {i} ({entry['path']}\\{entry['name']}): data mismatch - expected {expect_data!r}, hive says {value.value!r}")

        verified.append({
            "path": entry["path"],
            "name": entry["name"],
            "type": expect_type,
            "data": expect_data,
        })

    emit({"result": "pass", "hive": str(hive_path), "verified": verified})


def main():
    parser = argparse.ArgumentParser(
        description="R5b: verify targeted values in a hive using an independent parser (regipy)."
    )
    parser.add_argument("--hive", required=True, help="Path to the .hiv hive file")
    parser.add_argument("--expect", required=True, help="Path to the expect manifest JSON")
    args = parser.parse_args()

    hive_path = check_hive_preconditions(args.hive)
    manifest = load_manifest(args.expect)
    verify(hive_path, manifest)


if __name__ == "__main__":
    main()
