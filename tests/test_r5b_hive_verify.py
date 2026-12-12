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


class TestR5bRejectionPaths(unittest.TestCase):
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

    def assert_rejects(self, result, expected_code, expected_reason_substring):
        self.assertIn(result.returncode, (1, 2), f"verifier should exit nonzero; got {result.returncode}\n{result.stdout}\n{result.stderr}")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip().count("\n"), 0, "expected single-line JSON output")
        out = json.loads(result.stdout)
        self.assertEqual(out.get("result"), "fail")
        self.assertIn(expected_reason_substring, out.get("reason", ""))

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
