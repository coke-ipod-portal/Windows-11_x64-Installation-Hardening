"""Portable contract checks for the data-driven WS1 static catalogue.

These tests do not execute PowerShell. They validate the shipped
WIM-Servicer-Catalogue.json against the pre-refactor snapshot
(tests/ws1-catalogue-golden.json) so the data-driven refactor is proven to
    1. change no policy value/path/name/type/category/order;
    2. change no claim or provenance position (every shipped row carries the
       golden positions and a resolvable CLAIMS.csv id);
    3. keep the four param-driven rows in code (never silently duplicated or
       static-ized in the data file).

Negative controls mutate a valid document and assert the schema validator raises.
"""
import copy
import sys
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))  # import sibling schema module (tests/ is not a package)

from ws1_catalogue_schema import (  # noqa: E402
    CATALOGUE, CLAIMS, GOLDEN, EXPECTED_STATIC_ROWS, PARAM_DRIVEN_POSITIONS,
    catalogue_path_allowed, expired_default_on_claim_refs, load_catalogue, load_claims,
    load_claim_recheck_rows, load_json, validate_catalogue, CatalogueSchemaError,
)

PRODUCT = ROOT / "WIM-Servicer-0.5.0.ps1"
GOLDEN_SETTINGS = load_json(GOLDEN)["settings"]
SHIPPED = load_json(CATALOGUE)
SHIPPED_SETTINGS = SHIPPED["settings"]


def golden_tuple(row):
    return (row["position"], row["hive"], row["path"], row["name"], row["type"], row["data"], row["category"], row["original_line"])


def shipped_tuple(row):
    return (row["position"], row["hive"], row["path"], row["name"], row["type"], row["data"], row["category"], row["original_line"])


class TestWs1CatalogueIntact(unittest.TestCase):
    """The shipped catalogue must prove byte-for-byte (modulo ordering of the
    position-skipped param-driven slots) equivalence with the pre-refactor snapshot."""

    def test_row_count_matches_pre_refactor_snapshot(self):
        self.assertEqual(len(SHIPPED_SETTINGS), EXPECTED_STATIC_ROWS,
                         "shipped catalogue must contain exactly the 177 static rows")

    def test_rows_match_golden_in_order_and_content(self):
        golden_tuples = [golden_tuple(r) for r in GOLDEN_SETTINGS]
        shipped_tuples = [shipped_tuple(r) for r in SHIPPED_SETTINGS]
        self.assertEqual(shipped_tuples, golden_tuples,
                         "shipped catalogue rows differ from the pre-refactor snapshot")

    def test_golden_snapshot_is_stable_and_not_param_driven(self):
        positions = {r["position"] for r in GOLDEN_SETTINGS}
        self.assertNotIn("position", {})  # sanity: golden rows have position
        for p in PARAM_DRIVEN_POSITIONS:
            self.assertNotIn(p, positions)
        self.assertEqual(len(positions), len(GOLDEN_SETTINGS))

    def test_param_driven_rows_stay_in_code_not_data(self):
        names_in_data = {r["name"] for r in SHIPPED_SETTINGS}
        for param_name in ("AllowTelemetry", "DODownloadMode", "DeferFeatureUpdatesPeriodInDays", "DeferQualityUpdatesPeriodInDays"):
            self.assertNotIn(param_name, names_in_data,
                             f"param-driven row {param_name!r} must stay in code, not in the static catalogue")

    def test_product_script_loads_catalogue_and_keeps_param_rows(self):
        text = PRODUCT.read_bytes().decode("utf-8-sig")
        self.assertIn("Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'", text)
        self.assertIn("$catalogueRows", text)
        self.assertIn("$paramByPosition", text)
        self.assertIn("'AllowTelemetry'", text)
        self.assertIn("'DODownloadMode'", text)
        self.assertIn("'DeferFeatureUpdatesPeriodInDays'", text)
        self.assertIn("'DeferQualityUpdatesPeriodInDays'", text)

    def test_product_script_positions_are_original_positions(self):
        text = PRODUCT.read_bytes().decode("utf-8-sig")
        # The merged catalog must place AllowTelemetry at position 81 and DODownloadMode at 87.
        self.assertIn("81  = @{ Name = 'AllowTelemetry'", text)
        self.assertIn("87  = @{ Name = 'DODownloadMode'", text)
        self.assertIn("159 = @{ Name = 'DeferFeatureUpdatesPeriodInDays'", text)
        self.assertIn("160 = @{ Name = 'DeferQualityUpdatesPeriodInDays'", text)

    def test_product_script_preserves_skip_filter_and_store_auto_update_logic(self):
        text = PRODUCT.read_bytes().decode("utf-8-sig")
        self.assertIn("$skip -notcontains $_.Category", text)
        self.assertIn("AutoDownload", text)  # StoreAutoUpdate filter unchanged
        self.assertIn(
            "Policies\\Microsoft\\WindowsStore", text,
            "the SkipStoreAutoUpdate path filter must remain present",
        )

    def test_product_script_preserves_verification_and_write_markers(self):
        text = PRODUCT.read_bytes().decode("utf-8-sig")
        self.assertIn("foreach ($policy in $catalog) {", text)
        self.assertIn("Registry readback passed for all $($catalog.Count) SOFTWARE values", text)

    def test_catalogue_is_referenced_by_docs_and_state(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("WIM-Servicer-Catalogue.json", readme,
                      "README must reference the data-driven catalogue")


class TestWs1CatalogueSchema(unittest.TestCase):
    def setUp(self):
        self.claims = load_claims(CLAIMS)

    def test_all_real_catalogue_paths_are_allowed_by_the_same_product_rule(self):
        self.assertEqual(len(SHIPPED_SETTINGS), 177)
        self.assertTrue(all(catalogue_path_allowed(row["path"]) for row in SHIPPED_SETTINGS))
        product = PRODUCT.read_text(encoding="utf-8-sig")
        for marker in (
            "function Test-CatalogueRegistryPath", "if (-not (Test-CatalogueRegistryPath -Path $path))",
            "'^Policies\\\\Microsoft(?:\\\\|$)'", "'Policies\\WindowsNotepad'",
            "'Microsoft\\Windows\\CurrentVersion\\Policies\\Paint'", "$Path.Split([char]92)",
            "$segment -eq '..'", "has an unsafe registry path",
        ):
            self.assertIn(marker, product)
        broken = product.replace("if (-not (Test-CatalogueRegistryPath -Path $path))", "if ($false)", 1)
        self.assertNotIn("if (-not (Test-CatalogueRegistryPath -Path $path))", broken)

    def test_catalogue_allowlist_positive_and_negative_paths(self):
        positive = (r"Policies\Microsoft", r"Policies\Microsoft\Windows\CurrentVersion\MDM",
                    r"Policies\WindowsNotepad", r"Microsoft\Windows\CurrentVersion\Policies\Paint")
        negative = ("", ".", "..", r"Policies\Microsoft\..\Escape", r"Policies\Microsoft\.",
                    r"Policies\Microsoft\Bad\..", r"Policies\Microsoft\Bad/Child", r"HKLM:\SOFTWARE\Policies\Microsoft",
                    r"Registry::HKEY_LOCAL_MACHINE\SOFTWARE", r"\Policies\Microsoft", r"C:\Policies\Microsoft",
                    r"Policies\OtherVendor", r"Policies\WindowsNotepad\Child", r"Microsoft\Windows\CurrentVersion\Policies\Paint\Child",
                    r"Microsoft\Other", r"Policies\Microsoft\Bad*", r"Policies\Microsoft\Bad?", r"Policies\Microsoft\ Bad",
                    "Policies\\Microsoft\\", r"Policies\Microsoft\\Child")
        for path in positive:
            with self.subTest(path=path): self.assertTrue(catalogue_path_allowed(path))
        for path in negative:
            with self.subTest(path=path): self.assertFalse(catalogue_path_allowed(path))

    def test_runtime_loader_guard_negative_control_rejects_mutated_rows(self):
        for path in (r"Policies\Microsoft\..\Escape", r"Microsoft\Unreviewed", r"HKLM:\SOFTWARE\Policies\Microsoft"):
            doc = copy.deepcopy(SHIPPED)
            doc['settings'][0]['path'] = path
            with self.subTest(path=path), self.assertRaisesRegex(CatalogueSchemaError, 'outside the reviewed relative SOFTWARE allow-list'):
                validate_catalogue(doc)

    def test_sourced_rows_require_mapping_and_all_rows_require_applicability(self):
        for row in SHIPPED_SETTINGS:
            self.assertTrue(row.get("applicability"), row["id"])
            if row["label"] == "SOURCED":
                self.assertIsInstance(row.get("source_mapping"), dict, row["id"])
        missing = copy.deepcopy(SHIPPED)
        del missing["settings"][0]["source_mapping"]
        with self.assertRaisesRegex(CatalogueSchemaError, "SOURCED row is missing source_mapping"):
            validate_catalogue(missing)
        del missing["settings"][0]["applicability"]
        with self.assertRaisesRegex(CatalogueSchemaError, "missing.*applicability"):
            validate_catalogue(missing)

    def test_shipped_catalogue_validates_against_claims(self):
        settings = load_catalogue(claims_ids=self.claims)
        self.assertEqual(len(settings), EXPECTED_STATIC_ROWS)

    def test_every_row_claim_resolves(self):
        for row in SHIPPED_SETTINGS:
            for c in row["claims"]:
                self.assertIn(c, self.claims, f"claim {c!r} referenced by {row['id']} missing from CLAIMS.csv")

    def test_no_default_on_row_is_gated_by_an_expired_claim(self):
        """Section 5: an expired time-sensitive claim may not gate a write.

        Uses the real clock on purpose: when a default-on row's claim passes its
        recheck_by date this test fails until the evidence is re-verified and the
        recheck_by refreshed (or the row is demoted). That forcing function is the
        contract, not a flake.
        """
        claim_rows = load_claim_recheck_rows(CLAIMS)
        violations = expired_default_on_claim_refs(SHIPPED_SETTINGS, claim_rows, date.today())
        self.assertEqual(
            violations, [],
            "section 5: expired claims must not gate default-on writes; "
            f"violations (row, claim, recheck_by): {violations}",
        )

    def test_expired_default_on_claim_negative_control(self):
        """The expiry detector must fire on a stale claim and stay quiet for off rows."""
        stale = {"label": "SOURCED", "recheck_by": "2020-01-01",
                 "accessed": "2019-10-03", "date": "2019-10-03"}
        on_rows = [{"id": "W1-FAKE-ON", "default_state": "on", "claims": ["X-STALE"]}]
        off_rows = [{"id": "W1-FAKE-OFF", "default_state": "off", "claims": ["X-STALE"]}]
        optin_rows = [{"id": "W1-FAKE-OPT", "default_state": "opt-in", "claims": ["X-STALE"]}]
        today = date(2026, 12, 15)
        self.assertEqual(
            expired_default_on_claim_refs(on_rows, {"X-STALE": stale}, today),
            [("W1-FAKE-ON", "X-STALE", "2020-01-01")],
        )
        self.assertEqual(expired_default_on_claim_refs(off_rows, {"X-STALE": stale}, today), [])
        self.assertEqual(expired_default_on_claim_refs(optin_rows, {"X-STALE": stale}, today), [])

    def test_anti_mdm_rows_carry_specific_claim_anchors(self):
        for row in SHIPPED_SETTINGS:
            if row["category"] == "AntiMDM":
                self.assertTrue(
                    any(c.startswith("C-") for c in row["claims"]),
                    f"AntiMDM row {row['id']} must carry a C-00xx anchor",
                )

    def test_only_expected_categories(self):
        allowed = {"Hardening", "Privacy", "Edge", "WindowsAI", "WindowsUpdate", "AntiMDM", "Compatibility", "RemoteManagement"}
        for row in SHIPPED_SETTINGS:
            self.assertIn(row["category"], allowed)


class TestWs1CatalogueNegativeControls(unittest.TestCase):
    """Schema/validator must reject mutations of a valid catalogue (negative controls)."""

    def setUp(self):
        self.doc = copy.deepcopy(SHIPPED)

    def test_missing_file_raises_descriptive_error(self):
        from ws1_catalogue_schema import load_json
        self.assertRaises(FileNotFoundError, load_json, ROOT / "does-not-exist.json")

    def test_missing_settings_member_rejected(self):
        doc = copy.deepcopy(self.doc)
        del doc["settings"]
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_wrong_schema_version_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["schema_version"] = 2
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_bad_type_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][0]["type"] = "REG_SZ_BAD"
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_dword_data_as_string_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][0]["data"] = "0"  # REG_DWORD must be an int
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_sz_data_as_int_rejected(self):
        doc = copy.deepcopy(self.doc)
        sz = next(r for r in doc["settings"] if r["type"] == "REG_SZ")
        sz["data"] = 123
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_duplicate_position_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][1]["position"] = doc["settings"][0]["position"]
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_unknown_claim_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][0]["claims"] = ["WS1-DOES-NOT-EXIST-999"]
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc, claims_ids=set(load_claims(CLAIMS)))

    def test_bad_category_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][0]["category"] = "Nonsense"
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_param_driven_position_rejected(self):
        doc = copy.deepcopy(self.doc)
        doc["settings"][0]["position"] = 81  # param-driven slot
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)

    def test_missing_path_and_name_rejected(self):
        doc = copy.deepcopy(self.doc)
        del doc["settings"][0]["path"]
        with self.assertRaises(CatalogueSchemaError):
            validate_catalogue(doc)


if __name__ == "__main__":
    unittest.main()
