"""F3: every catalogue source_mapping.file must resolve on disk.

The 236 ADMX `staging_*.admx.txt` files are the evidence base referenced by SOURCED
catalogue rows via `source_mapping.file` (filename only). They now live under `vendor/admx/`.
A rename/delete of a referenced file would otherwise silently break 94 SOURCED claims.
This test fails loudly on such drift.
"""
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE = ROOT / "WIM-Servicer-Catalogue.json"
ADMX_CORPUS = ROOT / "vendor" / "admx"


class AdmxPresenceTests(unittest.TestCase):
    def setUp(self):
        self.catalogue = json.loads(CATALOGUE.read_text(encoding="utf-8"))

    def test_corpus_directory_exists(self):
        self.assertTrue(ADMX_CORPUS.is_dir(), "vendor/admx corpus directory is missing")

    def test_every_sourced_source_mapping_file_resolves(self):
        missing = []
        count = 0
        for setting in self.catalogue["settings"]:
            sm = setting.get("source_mapping")
            if not isinstance(sm, dict):
                continue
            fname = sm.get("file")
            if not fname:
                continue
            count += 1
            target = ADMX_CORPUS / fname
            if not target.is_file():
                missing.append((setting.get("id"), fname))
        self.assertGreater(count, 0, "expected at least one source_mapping.file reference")
        self.assertEqual(
            missing, [],
            "catalogue references ADMX files that do not exist on disk: %r" % missing,
        )

    def test_no_source_mapping_file_is_a_directory(self):
        for setting in self.catalogue["settings"]:
            sm = setting.get("source_mapping")
            if not isinstance(sm, dict):
                continue
            fname = sm.get("file")
            if fname and (ADMX_CORPUS / fname).is_dir():
                self.fail("source_mapping.file points at a directory: %s" % fname)


if __name__ == "__main__":
    unittest.main()
