"""Contract tests for the documented WS1 catalogue rows.

The mission requires every catalogue row to state the decision it encodes: goal, scope,
registry role, purpose, mechanism, skip switch, default state, impact, the paths it does NOT
cover, how it is validated offline, how it is validated at runtime, and whether it must land
before first boot. It also requires that an operator can trace every written byte to a
reviewable origin.

These tests do not execute PowerShell. They assert three things:

1. the shipped catalogue carries all documented fields with valid values (negative controls
   mutate a valid document and assert the shared validator raises);
2. the product loader enforces the same contract at runtime and refuses an under-documented
   row (negative controls mutate the product source and assert the detector fires);
3. rows labelled UNVERIFIED are disclosed in the plan, the preview and the evidence envelope
   instead of being applied silently.

The single UNVERIFIED row (W1-0157) is a deliberate allowlist entry, not an oversight: the
value comes from an operator-authored catalogue whose current behaviour is unproven, and the
product's job is to disclose that, not to delete the operator's row.
"""
import copy
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))  # tests/ is not a package

from ws1_catalogue_schema import (  # noqa: E402
    ALLOWED_DEFAULT_STATES,
    ALLOWED_GOALS,
    ALLOWED_SCOPES,
    CATALOGUE,
    CLAIMS,
    REQUIRED_ROW_FIELDS,
    load_json,
    load_claims,
    row_documentation_issues,
    validate_catalogue,
    CatalogueSchemaError,
)

PRODUCT = ROOT / "WIM-Servicer-0.8.0.ps1"
SHIPPED = load_json(CATALOGUE)
ROWS = SHIPPED["settings"]

# The only row whose evidence label is UNVERIFIED. Reported, disclosed, never hidden.
UNVERIFIED_ALLOWLIST = {"W1-0157"}


def product_text():
    return PRODUCT.read_bytes().decode("utf-8-sig")


def loader_block(text):
    start = text.find("function Get-PolicyCatalog")
    if start < 0:
        return ""
    end = text.find("# Main", start)
    return text[start:end if end > 0 else len(text)]


def documented_contract_issues(text):
    """The loader must enforce the documented-row contract, not merely the JSON shape."""
    issues = []
    block = loader_block(text)
    if not block:
        return ["Get-PolicyCatalog missing"]
    if "$documentedFields" not in block:
        issues.append("loader does not enumerate the documented row fields")
    for field in REQUIRED_ROW_FIELDS:
        if f"'{field}'" not in block:
            issues.append(f"loader does not validate documented field '{field}'")
    if "missing documented field" not in block:
        issues.append("loader does not refuse a row missing a documented field")
    if "has an empty documented field" not in block:
        issues.append("loader does not refuse a row with an empty documented field")
    if "$documentedGoals -notcontains" not in block:
        issues.append("loader does not validate the row goal")
    if "$documentedDefaults -notcontains" not in block:
        issues.append("loader does not validate default_state")
    if "$documentedLabels" not in block:
        issues.append("loader does not validate the evidence label")
    if "carries no claim anchor" not in block:
        issues.append("loader does not require a claim anchor per row")
    if "must state runtime validation" not in block:
        issues.append("loader does not require a runtime-validation statement")
    if "non-boolean 'requires_before_first_boot'" not in block:
        issues.append("loader does not type-check requires_before_first_boot")
    return issues


def provenance_manifest_issues(text):
    """Each evidence record must carry the origin of the value it records."""
    issues = []
    start = text.find("function Write-EvidenceManifest")
    end = text.find("function Get-OfflineScheduledTaskInventory", start)
    manifest = text[start:end] if start >= 0 and end > start else ""
    if not manifest:
        return ["Write-EvidenceManifest missing"]
    for marker in (
        "catalogue_id      = $row.CatalogueId",
        "claims            = $row.Claims",
        "evidence_label    = $row.Label",
        "runtime_validation = $row.RuntimeValidation",
        "still_needs_runtime_validation = $true",
    ):
        if marker not in manifest:
            issues.append(f"evidence record omits '{marker.split('=')[0].strip()}'")
    if "catalogue_id       = 'WPBT-DISABLEWPBTEXECUTION'" not in manifest:
        issues.append("WPBT record has no catalogue id")
    if "'UNVERIFIED'" not in manifest:
        issues.append("WPBT record does not label the value UNVERIFIED")
    return issues


def loader_provenance_issues(text):
    """Catalogue provenance must reach the catalog entries that the writer consumes."""
    issues = []
    block = loader_block(text)
    if not block:
        return ["Get-PolicyCatalog missing"]
    for marker in (
        "CatalogueId = [string]$setting.id",
        "Claims = @($setting.claims)",
        "Label = [string]$setting.label",
        "RuntimeValidation = [string]$setting.runtime_validation",
        "RequiresBeforeFirstBoot = [bool]$setting.requires_before_first_boot",
    ):
        if marker not in block:
            issues.append(f"catalog entry omits '{marker.split('=')[0].strip()}'")
    if "OPERATOR-PARAM" not in block:
        issues.append("param-driven rows carry no distinct evidence label")
    return issues


def unverified_disclosure_issues(text):
    """UNVERIFIED rows must be named before any write and in the evidence envelope."""
    issues = []
    if "$script:CatalogueUnverifiedRows" not in text:
        issues.append("no accumulator for UNVERIFIED catalogue rows")
    if "$script:CatalogueUnverifiedRows.Clear()" not in text:
        issues.append("accumulator is not reset per catalogue load (counts would double)")
    if "UNVERIFIED catalogue rows in this effective plan" not in text:
        issues.append("plan does not disclose UNVERIFIED rows before writing")
    if "[UNVERIFIED: " not in text:
        issues.append("-WhatIf preview does not mark UNVERIFIED values")
    if "catalogue_unverified_rows = " not in text:
        issues.append("evidence envelope does not record the UNVERIFIED row ids")
    if "Catalogue rows applied with an UNVERIFIED evidence label" not in text:
        issues.append("evidence envelope limitations do not name the UNVERIFIED rows")
    if "Catalogue rows requiring a write before first boot" not in text:
        issues.append("plan does not state how many rows must land before first boot")
    if "Every row carries an R7 runtime-validation gate" not in text:
        issues.append("plan does not state the runtime-validation gate for catalogue rows")
    return issues


class TestShippedRowsAreDocumented(unittest.TestCase):
    def test_every_row_carries_the_documented_fields(self):
        for row in ROWS:
            self.assertEqual(row_documentation_issues(row), [],
                             f"row {row.get('id')} is not fully documented")

    def test_field_values_are_within_the_declared_vocabulary(self):
        for row in ROWS:
            self.assertIn(row["goal"], ALLOWED_GOALS, row["id"])
            self.assertIn(row["scope"], ALLOWED_SCOPES, row["id"])
            self.assertIn(row["default_state"], ALLOWED_DEFAULT_STATES, row["id"])
            self.assertIsInstance(row["requires_before_first_boot"], bool, row["id"])

    def test_every_row_states_runtime_validation_as_a_human_gate(self):
        for row in ROWS:
            self.assertRegex(row["runtime_validation"], r"R7|human gate|booted",
                             f"row {row['id']} does not point at the R7 human gate")

    def test_every_row_names_what_it_does_not_cover(self):
        for row in ROWS:
            self.assertGreater(len(row["uncovered"].strip()), 20,
                               f"row {row['id']} does not say what remains uncovered")

    def test_missing_documented_field_is_rejected(self):
        doc = copy.deepcopy(SHIPPED)
        del doc["settings"][0]["mechanism"]
        with self.assertRaises(CatalogueSchemaError) as ctx:
            validate_catalogue(doc)
        self.assertIn("mechanism", str(ctx.exception))

    def test_empty_documented_field_is_rejected(self):
        doc = copy.deepcopy(SHIPPED)
        doc["settings"][0]["impact"] = "   "
        with self.assertRaises(CatalogueSchemaError) as ctx:
            validate_catalogue(doc)
        self.assertIn("impact", str(ctx.exception))

    def test_unknown_goal_is_rejected(self):
        doc = copy.deepcopy(SHIPPED)
        doc["settings"][0]["goal"] = "G99"
        with self.assertRaises(CatalogueSchemaError) as ctx:
            validate_catalogue(doc)
        self.assertIn("G1-G9", str(ctx.exception))

    def test_non_boolean_first_boot_flag_is_rejected(self):
        doc = copy.deepcopy(SHIPPED)
        doc["settings"][0]["requires_before_first_boot"] = "yes"
        with self.assertRaises(CatalogueSchemaError) as ctx:
            validate_catalogue(doc)
        self.assertIn("requires_before_first_boot", str(ctx.exception))


class TestUnverifiedRowsAreDisclosed(unittest.TestCase):
    def test_allowlist_matches_the_catalogue_exactly(self):
        unverified = {row["id"] for row in ROWS if str(row["label"]).startswith("UNVERIFIED")}
        self.assertEqual(unverified, UNVERIFIED_ALLOWLIST,
                         "an UNVERIFIED row was added or removed without updating the allowlist")

    def test_allowlisted_row_resolves_to_a_claims_entry(self):
        claims = load_claims(CLAIMS)
        row = next(r for r in ROWS if r["id"] == "W1-0157")
        for claim_id in row["claims"]:
            self.assertIn(claim_id, claims, "UNVERIFIED row must still have a provenance row")

    def test_product_discloses_unverified_rows(self):
        self.assertEqual(unverified_disclosure_issues(product_text()), [])

    def test_silent_unverified_write_negative_control(self):
        text = product_text()
        damaged = text.replace("UNVERIFIED catalogue rows in this effective plan", "Noted catalogue rows", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("plan does not disclose UNVERIFIED rows",
                      " ".join(unverified_disclosure_issues(damaged)))

    def test_double_counting_negative_control(self):
        text = product_text()
        damaged = text.replace("$script:CatalogueUnverifiedRows.Clear()", "", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("not reset per catalogue load", " ".join(unverified_disclosure_issues(damaged)))


class TestProductEnforcesDocumentation(unittest.TestCase):
    def test_loader_enforces_the_documented_contract(self):
        self.assertEqual(documented_contract_issues(product_text()), [])

    def test_loader_without_field_check_negative_control(self):
        text = product_text()
        damaged = text.replace("missing documented field", "unexpected documented field", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("does not refuse a row missing a documented field",
                      " ".join(documented_contract_issues(damaged)))

    def test_loader_without_claim_anchor_check_negative_control(self):
        text = product_text()
        damaged = text.replace("carries no claim anchor", "carries a claim anchor", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("does not require a claim anchor",
                      " ".join(documented_contract_issues(damaged)))

    def test_loader_enforces_schema_matched_field_list(self):
        """The loader's field list must be the same set the Python schema requires."""
        block = loader_block(product_text())
        start = block.find("$documentedFields = @(")
        end = block.find(")", start)
        declared = {
            token.strip().strip("'")
            for token in block[start + len("$documentedFields = @("):end].split(",")
            if token.strip()
        }
        self.assertEqual(declared, set(REQUIRED_ROW_FIELDS),
                         "the product and the schema disagree about the documented row contract")


def arraylist_mutation_issues(text):
    """$catalog is an ArrayList; `+=` would rebind it to Object[] and mix element types."""
    issues = []
    block = loader_block(text)
    if not block:
        return ["Get-PolicyCatalog missing"]
    if "$catalog = [System.Collections.ArrayList]::new()" not in block:
        issues.append("catalog is no longer an ArrayList")
    if re.search(r"\$catalog\s*\+=\s*@\{", block):
        issues.append("catalog is appended with '+=' (rebinds ArrayList to Object[])")
    if block.count("$null = $catalog.Add(@{") < 2:
        issues.append("static and/or pin rows are not appended with ArrayList.Add")
    return issues


def target_release_pin_issues(text):
    """The opt-in release pin must carry provenance and stay opt-in."""
    issues = []
    block = loader_block(text)
    if not block:
        return ["Get-PolicyCatalog missing"]
    for marker in (
        "DefaultState = 'opt-in'",
        "PARAM-TRV-PRODUCTVERSION",
        "PARAM-TRV-TARGETRELEASEVERSION",
        "PARAM-TRV-INFO",
    ):
        if marker not in block:
            issues.append(f"release pin omits '{marker}'")
    if "$TargetReleaseVersionInfo" not in block:
        issues.append("release pin no longer reads the operator parameter")
    return issues


class TestProvenanceReachesEvidence(unittest.TestCase):
    def test_catalog_entries_carry_provenance(self):
        self.assertEqual(loader_provenance_issues(product_text()), [])

    def test_evidence_records_carry_provenance(self):
        self.assertEqual(provenance_manifest_issues(product_text()), [])

    def test_stripped_provenance_negative_control(self):
        text = product_text()
        damaged = text.replace("catalogue_id      = $row.CatalogueId", "", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("evidence record omits 'catalogue_id'",
                      " ".join(provenance_manifest_issues(damaged)))

    def test_param_rows_are_labelled_as_operator_parameters(self):
        block = loader_block(product_text())
        self.assertIn("$paramProvenance = @{ Label = 'SOURCED'; Role = 'OPERATOR-PARAM'", block)
        self.assertIn("ProvenanceRole = $paramProvenance.Role", block)
        self.assertIn("PARAM-ALLOWTELEMETRY", block)
        self.assertIn("PARAM-TRV-INFO", block)

    def test_param_row_provenance_has_a_claims_anchor(self):
        """Code-side rows must resolve to a provenance row too."""
        claims = load_claims(CLAIMS)
        self.assertIn("WS1-PARAM-ADMX-MAPPING-001", claims)
        self.assertIn("WS1-CATALOGUE-PARAM-ROW-113", claims,
                      "OPERATOR-PARAM provenance needs its own CLAIMS.csv anchor")

    def test_catalog_stays_an_arraylist(self):
        self.assertEqual(arraylist_mutation_issues(product_text()), [])

    def test_arraylist_rebind_negative_control(self):
        text = product_text()
        damaged = text.replace("$null = $catalog.Add(@{\n                Hive = 'SOFTWARE'; Path = 'Policies", "$catalog += @{\n                Hive = 'SOFTWARE'; Path = 'Policies", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("appended with '+='", " ".join(arraylist_mutation_issues(damaged)))

    def test_release_pin_carries_provenance_and_stays_opt_in(self):
        self.assertEqual(target_release_pin_issues(product_text()), [])

    def test_release_pin_optin_negative_control(self):
        text = product_text()
        damaged = text.replace("DefaultState = 'opt-in'", "DefaultState = 'on'", 1)
        self.assertNotEqual(damaged, text, "negative control must mutate its fixture")
        self.assertIn("release pin omits 'DefaultState = 'opt-in''",
                      " ".join(target_release_pin_issues(damaged)))

    def test_all_rows_declare_valid_tier_and_window_with_negative_controls(self):
        import copy
        from ws1_catalogue_schema import CatalogueSchemaError, validate_catalogue
        doc = load_json(CATALOGUE)
        for row in doc["settings"]:
            self.assertIn(row.get("tier"), ("A", "B", "C"), row["id"])
            self.assertIn(row.get("window"), ("W1", "W2", "W3"), row["id"])
        bad_tier = copy.deepcopy(doc)
        bad_tier["settings"][0]["tier"] = "Z"
        with self.assertRaisesRegex(CatalogueSchemaError, "tier"):
            validate_catalogue(bad_tier)
        bad_window = copy.deepcopy(doc)
        bad_window["settings"][0]["window"] = "W9"
        with self.assertRaisesRegex(CatalogueSchemaError, "window"):
            validate_catalogue(bad_window)
        missing_tier = copy.deepcopy(doc)
        del missing_tier["settings"][0]["tier"]
        with self.assertRaisesRegex(CatalogueSchemaError, "missing 'tier'"):
            validate_catalogue(missing_tier)


if __name__ == "__main__":
    unittest.main()
