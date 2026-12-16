#!/usr/bin/env python3
"""R5b verifier rejection-path contract tests (portable, no regipy required).

The verifier (tools/r5b_hive_verify.py) is regipy-dependent for the positive
assertion path; this test deliberately covers only the rejection paths so it
runs on any machine (including the portable CI runner) without regipy. The
positive path is exercised live in the Windows CI step (tests/r5b-hive-verify.ps1).
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER = REPO_ROOT / "tools" / "r5b_hive_verify.py"


def run_verifier(args):
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


class RejectionAssertions:
    """Shared verifier-rejection assertions for both test classes."""

    def assert_rejects(self, result, expected_code, expected_reason_substring):
        self.assertIn(result.returncode, (1, 2), f"verifier should exit nonzero; got {result.returncode}\n{result.stdout}\n{result.stderr}")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip().count("\n"), 0, "expected single-line JSON output")
        out = json.loads(result.stdout)
        self.assertEqual(out.get("result"), "fail")
        self.assertIn(expected_reason_substring, out.get("reason", ""))


class TestR5bRejectionPaths(RejectionAssertions, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, content, binary=False):
        p = self.tmp_path / name
        if binary:
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def _write_manifest(self, obj, name="expect.json"):
        text = obj if isinstance(obj, str) else json.dumps(obj)
        return self._write(name, text)

    def _magic_hive(self, name="fake.hiv"):
        # Passes the regf magic pre-check; regipy itself is not invoked because
        # the manifest is rejected first (or the magic is intentionally wrong).
        return self._write(name, b"regf" + b"\x00" * 64, binary=True)

    def test_missing_hive_file_rejected(self):
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": 1}])
        result = run_verifier(["--hive", str(self.tmp_path / "nonexistent.hiv"), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "hive not found")

    def test_non_hive_file_rejected_by_magic_check(self):
        fake = self._write("fake.hiv", b"not a hive file", binary=True)
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": 1}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "not a registry hive")

    def test_missing_manifest_rejected(self):
        fake = self._magic_hive()
        result = run_verifier(["--hive", str(fake), "--expect", str(self.tmp_path / "missing.json")])
        self.assert_rejects(result, 2, "expect manifest not found")

    def test_malformed_json_manifest_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest("{ not valid json")
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "not valid JSON")

    def test_non_list_manifest_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest({"path": "A", "name": "B", "type": "REG_DWORD", "data": 1})
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "must be a JSON list")

    def test_empty_manifest_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "empty")

    def test_entry_missing_key_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD"}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "missing required key 'data'")

    def test_unsupported_type_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_QWORD", "data": 1}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "unsupported type")

    def test_non_string_path_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": 42, "name": "B", "type": "REG_DWORD", "data": 1}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "'path' must be a string")

    def test_dword_string_data_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": "1"}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "REG_DWORD data must be an integer")

    def test_dword_boolean_data_rejected(self):
        # bool is a subclass of int; the verifier must reject it explicitly.
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": True}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "REG_DWORD data must be an integer")

    def test_dword_out_of_range_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": 0x100000000}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "out of range")

    def test_sz_non_string_data_rejected(self):
        fake = self._magic_hive()
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_SZ", "data": 1}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assert_rejects(result, 2, "REG_SZ data must be a string")

    def test_rejection_output_is_single_line_json(self):
        # A key assertion: the rejection must be parseable single-line JSON,
        # never a traceback, so CI can surface the reason tersely.
        fake = self._write("fake.hiv", b"not a hive file", binary=True)
        manifest = self._write_manifest([{"path": "A", "name": "B", "type": "REG_DWORD", "data": 1}])
        result = run_verifier(["--hive", str(fake), "--expect", str(manifest)])
        self.assertNotIn("Traceback", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        out = json.loads(result.stdout.strip())
        self.assertEqual(out.get("result"), "fail")

    def test_verifier_module_imports_without_regipy(self):
        # The CLI rejection path must not import regipy at module load time.
        script = "import importlib.util; spec = importlib.util.spec_from_file_location('r5b_hive_verify', r'''%s'''); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); print('ok')" % VERIFIER
        result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Positive path: synthetic hive + independent parser (regipy), local rung.
#
# The Windows CI r5b job exercises the positive path against a real
# reg.exe-exported hive. This class closes the sandbox gap: it builds a tiny
# but valid regf hive in pure Python (struct layout mirrors regipy's own
# REGF/HBIN/CM_KEY_NODE/VALUE_KEY definitions) and runs the SAME verifier,
# so the positive branch, the data-mismatch branch, the missing-value branch,
# the missing-key branch, and the regipy-parse-failure branch all execute
# without Windows. Skipped honestly where regipy is absent (portable CI
# runners); run locally with: python3 -m venv .venv-r5b && .venv-r5b/bin/pip
# install regipy==6.5.0 && .venv-r5b/bin/python -m unittest discover -s tests
# ---------------------------------------------------------------------------
import importlib.util
import struct as _struct

REGIPY_AVAILABLE = importlib.util.find_spec("regipy") is not None


def _cell(payload: bytes) -> bytes:
    """Allocated hive cell: 4-byte negative size + payload, 8-byte aligned."""
    total = 4 + len(payload)
    pad = (-total) % 8
    payload = payload + b"\x00" * pad
    total += pad
    return _struct.pack("<i", -total) + payload


def _nk(name: str, *, flags: int, parent: int, subkeys_off: int, subkey_count: int,
        values_off: int, value_count: int) -> bytes:
    name_b = name.encode("ascii")
    body = b"nk" + _struct.pack("<H", flags)
    body += _struct.pack("<Q", 0)              # last modified
    body += b"\x00" * 4                        # access bits
    body += _struct.pack("<I", parent)
    body += _struct.pack("<I", subkey_count)
    body += _struct.pack("<I", 0)              # volatile subkey count
    body += _struct.pack("<I", subkeys_off)
    body += _struct.pack("<I", 0xFFFFFFFF)     # volatile subkey list
    body += _struct.pack("<I", value_count)
    body += _struct.pack("<I", values_off)
    body += _struct.pack("<I", 0xFFFFFFFF)     # security key (unused by reader)
    body += _struct.pack("<I", 0xFFFFFFFF)     # class name
    body += _struct.pack("<I", 0) * 4          # largest_* counters
    body += _struct.pack("<I", 0)              # unknown
    body += _struct.pack("<H", len(name_b))
    body += _struct.pack("<H", 0)              # class name size
    body += name_b
    return body


def _lh(elements) -> bytes:
    body = b"lh" + _struct.pack("<H", len(elements))
    for koff, h in elements:
        body += _struct.pack("<II", koff, h)
    return body


def _vk(name: str, *, data_size: int, data_offset: int, dtype: int) -> bytes:
    name_b = name.encode("ascii")
    return (b"vk" + _struct.pack("<H", len(name_b))
            + _struct.pack("<I", data_size)
            + _struct.pack("<I", data_offset)
            + _struct.pack("<I", dtype)
            + _struct.pack("<HH", 1, 0)         # VALUE_COMP_NAME, pad
            + name_b)


def build_synthetic_hive() -> bytes:
    """Minimal regf: ROOT -> Test{ Answer(REG_DWORD 42, inline), Greeting(REG_SZ) }."""
    # Cell payloads with placeholder offsets; sizes are offset-independent so a
    # second pass can stamp real offsets in without changing layout.
    root = _nk("ROOT", flags=0x2C, parent=0xFFFFFFFF, subkeys_off=0, subkey_count=1,
               values_off=0xFFFFFFFF, value_count=0)
    lh = _lh([(0, 0)])
    child = _nk("Test", flags=0x20, parent=0, subkeys_off=0xFFFFFFFF, subkey_count=0,
                values_off=0, value_count=2)
    vlist = _struct.pack("<II", 0, 0)
    vk_answer = _vk("Answer", data_size=0x80000004, data_offset=42, dtype=4)
    hello = "hello".encode("utf-16-le") + b"\x00\x00"
    vk_greeting = _vk("Greeting", data_size=len(hello), data_offset=0, dtype=1)
    data_cell_payload = hello

    # Pass 1: measure cell totals (8-byte aligned).
    payloads = [root, lh, child, vlist, vk_answer, vk_greeting, data_cell_payload]
    cells = [_cell(p) for p in payloads]
    sizes = [len(c) for c in cells]
    base = 0x1000 + 32                      # first hbin data start
    starts = []
    pos = base
    for s in sizes:
        starts.append(pos)
        pos += s
    offs = [s - 0x1000 for s in starts]     # stored cell offsets (size-field pos)

    # Pass 2: stamp real offsets.
    root = _nk("ROOT", flags=0x2C, parent=0xFFFFFFFF, subkeys_off=offs[1],
               subkey_count=1, values_off=0xFFFFFFFF, value_count=0)
    lh = _lh([(offs[2], 0)])
    child = _nk("Test", flags=0x20, parent=offs[0], subkeys_off=0xFFFFFFFF,
                subkey_count=0, values_off=offs[3], value_count=2)
    vlist = _struct.pack("<II", offs[4], offs[5])
    vk_answer = _vk("Answer", data_size=0x80000004, data_offset=42, dtype=4)
    vk_greeting = _vk("Greeting", data_size=len(hello), data_offset=offs[6], dtype=1)
    payloads = [root, lh, child, vlist, vk_answer, vk_greeting, data_cell_payload]
    cells = [_cell(p) for p in payloads]
    assert [len(c) for c in cells] == sizes, "layout must be stable across passes"

    # hbin header: sig, offset, size, 2x unknown, timestamp, unknown = 32 bytes.
    hbin = b"hbin" + _struct.pack("<IIIIQI", 0, 4096, 0, 0, 0, 0)
    body = hbin + b"".join(cells)

    # regf header (4096 bytes) with spec checksum (XOR of DWORDs 0..0x1FB).
    hdr = bytearray(4096)
    hdr[0:4] = b"regf"
    _struct.pack_into("<II", hdr, 4, 1, 1)              # sequence numbers
    _struct.pack_into("<IIIIII", hdr, 0x14, 1, 3, 0, 1, offs[0], 4096)
    _struct.pack_into("<I", hdr, 0x28, 1)               # clustering factor
    fname = "TEST.HIV".encode("utf-16-le")
    hdr[0x2C:0x2C + len(fname)] = fname
    checksum = 0
    for i in range(0, 0x1FC, 4):
        checksum ^= _struct.unpack_from("<I", hdr, i)[0]
    _struct.pack_into("<I", hdr, 0x1FC, checksum)
    return bytes(hdr) + body


@unittest.skipUnless(REGIPY_AVAILABLE, "regipy not installed (pip install regipy==6.5.0)")
class TestR5bPositivePathSyntheticHive(RejectionAssertions, unittest.TestCase):
    """Independent-stack positive + rejection rung, runnable in this sandbox."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.hive = self.tmp_path / "synthetic.hiv"
        self.hive.write_bytes(build_synthetic_hive())

    def tearDown(self):
        self.tmp.cleanup()

    def _manifest(self, obj):
        p = self.tmp_path / "expect.json"
        p.write_text(json.dumps(obj), encoding="utf-8")
        return p

    def _run(self, hive=None, manifest=None):
        return run_verifier([
            "--hive", str(hive or self.hive),
            "--expect", str(manifest or self._manifest(
                [{"path": "Test", "name": "Answer", "type": "REG_DWORD", "data": 42},
                 {"path": "Test", "name": "Greeting", "type": "REG_SZ", "data": "hello"}])),
        ])

    def test_positive_verification_passes(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["result"], "pass")
        self.assertEqual(len(out["verified"]), 2)
        names = {v["name"] for v in out["verified"]}
        self.assertEqual(names, {"Answer", "Greeting"})

    def test_data_mismatch_fails(self):
        manifest = self._manifest([{"path": "Test", "name": "Answer",
                                    "type": "REG_DWORD", "data": 43}])
        result = self._run(manifest=manifest)
        self.assert_rejects(result, 1, "data mismatch")

    def test_missing_value_fails(self):
        manifest = self._manifest([{"path": "Test", "name": "Nope",
                                    "type": "REG_SZ", "data": "x"}])
        result = self._run(manifest=manifest)
        self.assert_rejects(result, 1, "value not found")

    def test_missing_key_fails(self):
        manifest = self._manifest([{"path": "NoSuchKey", "name": "Answer",
                                    "type": "REG_DWORD", "data": 42}])
        result = self._run(manifest=manifest)
        self.assert_rejects(result, 1, "subkey not found")

    def test_corrupt_hive_takes_parse_failure_branch(self):
        # Keep the regf magic so preconditions pass, destroy the hbin so regipy
        # itself fails: exercises the 'regipy could not parse hive' branch.
        corrupt = self.tmp_path / "corrupt.hiv"
        raw = bytearray(self.hive.read_bytes())
        raw[0x1000:0x1004] = b"XXXX"
        corrupt.write_bytes(bytes(raw))
        result = self._run(hive=corrupt)
        self.assert_rejects(result, 1, "regipy could not parse hive")
