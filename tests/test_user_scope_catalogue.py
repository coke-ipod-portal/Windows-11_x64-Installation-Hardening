"""22nd-increment contract: default-user (user-scope) catalogue rows and write path.

The 22nd increment added the first user-scope rows (hive ``HKCU`` written to the
default-user ``NTUSER.DAT`` template) plus the offline write path for them. This
file pins the four-way contract: schema coupling, ADMX exact-mapping evidence,
source-level write-path guards, and README reporting of the default-on counts.
"""

import csv
import json
import unittest
from pathlib import Path

from test_catalogue_admx_semantics import check_setting
from ws1_catalogue_schema import EXPECTED_STATIC_ROWS, load_catalogue

ROOT = Path(__file__).resolve().parents[1]
CATALOGUE = ROOT / 'WIM-Servicer-Catalogue.json'
README = ROOT / 'README.md'
SCRIPT = ROOT / 'WIM-Servicer-2.0.0.ps1'
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'


def rows():
    # load_catalogue() validates and returns the settings list
    return load_catalogue()


def user_rows():
    return [r for r in rows() if r['hive'] == 'HKCU']


def machine_rows():
    return [r for r in rows() if r['hive'] == 'SOFTWARE']


class UserScopeCatalogue(unittest.TestCase):
    def test_user_policy_rows_use_the_admx_software_policies_key(self):
        # Rows are written relative to the NTUSER.DAT root (HKCU), where Windows
        # reads user policy from Software\\Policies (vendor CloudContent.admx).
        # A bare Policies\\ path is silently inert.
        for row in user_rows():
            with self.subTest(row=row['id']):
                self.assertTrue(row['path'].startswith('Software\\Policies\\'), row['path'])

    def test_catalogue_counts_and_hive_split(self):
        all_rows = rows()
        self.assertEqual(len(all_rows), EXPECTED_STATIC_ROWS)
        self.assertEqual(EXPECTED_STATIC_ROWS, 177)
        users = user_rows()
        self.assertEqual(len(users), 8)
        # every HKCU row is default-user; every other row is machine + SOFTWARE
        for r in users:
            self.assertEqual(r['scope'], 'default-user')
        for r in machine_rows():
            self.assertEqual(r['hive'], 'SOFTWARE')
            self.assertEqual(r['scope'], 'machine')

    def test_user_rows_pass_admx_exact_mapping(self):
        for r in user_rows():
            self.assertEqual(
                check_setting(r), [],
                'default-user row %s fails the ADMX exact-mapping contract' % r['id'])

    def test_user_rows_resolve_their_claims(self):
        with open(CLAIMS, encoding='utf-8', newline='') as fh:
            claim_ids = {row['id'] for row in csv.DictReader(fh)}
        for r in user_rows():
            self.assertTrue(r['claims'], r['id'])
            for cid in r['claims']:
                self.assertIn(cid, claim_ids)

    def test_machine_rows_unaffected_by_scope_extension(self):
        sample = [r for r in machine_rows() if r['id'] in ('W1-0168', 'W1-0169')]
        self.assertEqual(len(sample), 2)
        for r in sample:
            self.assertEqual(check_setting(r), [], r['id'])


class DefaultUserWritePath(unittest.TestCase):
    """Source-level pins for the write path (Pester/CI covers execution)."""

    @classmethod
    def setUpClass(cls):
        cls.src = SCRIPT.read_text(encoding='utf-8-sig')

    def test_get_policy_catalog_accepts_hku_and_enforces_scope_coupling(self):
        self.assertIn("$rowHive -notin @('SOFTWARE', 'HKCU')", self.src)
        self.assertIn("targets unsupported hive '$rowHive'", self.src)
        self.assertIn("pairs hive SOFTWARE with scope '$rowScope'", self.src)
        self.assertIn("pairs hive HKCU with scope '$rowScope'", self.src)

    def test_add_offline_policy_value_allows_default_user_alias(self):
        guard = ("if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName"
                 " -and $HiveName -ne $script:DefaultUserHiveName)")
        self.assertIn(guard, self.src)

    def test_apply_splits_user_rows_and_writes_default_user_block(self):
        self.assertIn("$userCatalog = @($catalog | Where-Object { [string]$_.Hive -eq 'HKCU' })", self.src)
        self.assertIn('$script:EvidenceRows[$catalog.Count + $userIdx]', self.src)
        self.assertIn('--- Default-User hive: user-scope policy registry values', self.src)
        self.assertIn("is missing from the mounted image", self.src)
        # mount -> write -> verify -> unload, mirroring the SOFTWARE hive contract
        self.assertIn("Dismount-OfflineHive -HiveName $script:DefaultUserHiveName -Confirm:$false", self.src)
        self.assertIn('$script:DefaultUserHiveLoaded = $false', self.src)

    def test_whatif_preview_labels_default_user_rows(self):
        self.assertIn("'HKCU (default-user template)'", self.src)


class DefaultOnReporting(unittest.TestCase):
    def test_readme_reports_new_counts_and_user_rows(self):
        readme = README.read_text(encoding='utf-8')
        self.assertIn("92 of the catalogue's 177 static rows", readme)
        self.assertIn('(84 `off`, 1 `opt-in`)', readme)
        for r in user_rows():
            self.assertIn(r['id'], readme, 'default-on row %s missing from README table' % r['id'])

    def test_dossier_records_the_23rd_through_26th_increments(self):
        dossier = json.loads((ROOT / 'docs' / 'antimdm-artifact-dossier.json').read_text(encoding='utf-8'))
        self.assertEqual(len(dossier['entries']), 87)
        self.assertEqual(dossier['dispositions'],
                         {'REMOVE': 12, 'DISABLE': 6, 'SET': 18, 'LEAVE': 51})
        ids = {e['id'] for e in dossier['entries']}
        self.assertTrue({'AM-055', 'AM-056', 'AM-057', 'AM-058', 'AM-059'} <= ids)
        # 23rd increment: MDM platform services / Company Portal / deep-link
        # handler / WinDC / tenant toggle / Autopilot records.
        self.assertTrue({'AM-069', 'AM-070', 'AM-071', 'AM-072', 'AM-073', 'AM-074'} <= ids)
        # 24th increment: enrollment-residue removal (second REMOVE) plus the
        # EntAppSvc / UevAgentService LEAVE records from the services-table
        # research negatives.
        self.assertTrue({'AM-075', 'AM-076', 'AM-077'} <= ids)
        # 25th increment: MDM enrollment certificates + legacy agent residue
        # (fourth/fifth REMOVE disposition).
        self.assertTrue({'AM-078', 'AM-079'} <= ids)
        # 26th increment: device-join identity + Autopilot profile residue +
        # Intune Management Extension (sixth/seventh/eighth REMOVE).
        self.assertTrue({'AM-080', 'AM-081', 'AM-082'} <= ids)
        # 28th increment: WAM/token-broker cache removal (ninth REMOVE).
        self.assertTrue({'AM-087'} <= ids)


if __name__ == '__main__':
    unittest.main()
