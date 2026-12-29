#!/usr/bin/env python3
"""25th increment: MDM enrollment-certificate + legacy-residue opt-ins (2026-12-17).

The re-sent operator directive explicitly enumerated Certificates, Programs,
file-extensions, Packages, Package-Types and Configurations among the surfaces
to cross-validate and implement. This module pins the 25th-increment
contracts:

* -RemoveMdmEnrollmentCertificates (new default-off opt-in): issuer-family
  guarded deletion of certificate entries under the machine and machine-policy
  My and CA SystemCertificates stores whose ISSUER matches the two documented
  MDM enrollment CA names (CN=Microsoft Intune MDM Device CA,
  CN=SC_Online_Issuing); MS-Organization-Access and every other issuer are
  preserved by construction; unparsable Blobs are preserved, never deleted;
  bounded snapshot (public metadata + DER base64) before delete; reg.exe
  DELETE per thumbprint subkey; all-roots readback that refuses the commit
  (claims C-0046/C-0047 SOURCED, C-0051 SOURCED-THIRD-PARTY,
  C-0053 SOURCED MS-GPEF Certificate BLOB encoding).
* -RemoveLegacyMdmResidue (new default-off opt-in): presence-guarded removal
  of the Microsoft\\OnlineManagement tree (C-0048), the legacy Intune PC-agent
  MSI product key Classes\\Installer\\Products\\6985F0077D3EEB44AB6849B5D7913E95
  (C-0049), and MmpcEnrollmentFlag set to 0 (C-0050, value-only: the
  Enrollments key and its GUID children are never written by this switch).
* KitchenSink/WhatIf/WS2-refusal/manifest wiring for both switches, and the
  MS-GPEF blob parser helper.

Negative controls: the certificate writer must never DELETE a store root or a
non-thumbprint key; the legacy writer must never DELETE the Enrollments parent
or the flag value (it only ADDs DWORD 0); neither block may touch
ProgramData\\Microsoft\\Crypto or MachineKeys private-key material.
"""
import re
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'WIM-Servicer-2.0.0.ps1').read_text(encoding='utf-8')
CLAIMS = ROOT / 'state' / 'CLAIMS.csv'
README = ROOT / 'README.md'
PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."

CERT_START = "# --- Opt-in MDM enrollment-certificate removal"
LEGACY_START = "# --- Opt-in legacy MDM residue removal"
WS1_STREAM = "# --- Opt-in device join identity removal"

EXPECTED_CLAIMS = {
    'C-0046': ('SOURCED', '2027-03-17'),
    'C-0047': ('SOURCED', '2027-03-17'),
    'C-0048': ('SOURCED', '2027-03-17'),
    'C-0049': ('SOURCED', '2027-03-17'),
    'C-0050': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0051': ('SOURCED-THIRD-PARTY', '2027-03-17'),
    'C-0052': ('SOURCED', '2027-03-17'),
    'C-0053': ('SOURCED', '2027-03-17'),
}


def _slice(start, end):
    i = SRC.find(start)
    assert i != -1, "missing slice start: %s" % start
    j = SRC.find(end, i + len(start))
    assert j != -1, "missing slice end after %s" % end
    return SRC[i:j]


def _cert_block():
    return _slice(CERT_START, LEGACY_START)


def _legacy_block():
    return _slice(LEGACY_START, WS1_STREAM)


class ClaimsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import csv as _csv
        with CLAIMS.open(newline='', encoding='utf-8') as fh:
            cls.rows = list(_csv.reader(fh))
        cls.by_id = {r[0]: r for r in cls.rows[1:]}

    def test_claims_pin_count(self):
        # Pin tracks the directive-mandated claim additions (173 -> 198 -> 211 -> 213 with A-001 -> 214 with DeviceLinkBlob/Utc claim -> 222 with the round-11 research rows R11-RES-001..008).
        self.assertEqual(len(self.rows) - 1, 232)

    def test_every_25th_claim_present_with_label_and_recheck(self):
        for cid, (label, recheck) in EXPECTED_CLAIMS.items():
            with self.subTest(cid=cid):
                self.assertIn(cid, self.by_id, cid)
                row = self.by_id[cid]
                self.assertEqual(len(row), 11, cid)
                self.assertEqual(row[2], label, cid)
                self.assertEqual(row[10], recheck, cid)

    def test_servicer_references_every_25th_claim(self):
        for cid in EXPECTED_CLAIMS:
            with self.subTest(cid=cid):
                self.assertIn(cid, SRC, cid)


class ParamDeclarationContract(unittest.TestCase):
    def test_both_switches_declared_once_offlineimage(self):
        for name in ('RemoveMdmEnrollmentCertificates', 'RemoveLegacyMdmResidue'):
            with self.subTest(name=name):
                self.assertEqual(SRC.count("[switch] $%s," % name), 1, name)
                pos = SRC.find("[switch] $%s," % name)
                header = SRC[max(0, pos - 4200):pos]
                self.assertIn("ParameterSetName = 'OfflineImage'", header, name)

    def test_default_off_single_kitchen_assignment(self):
        for name in ('RemoveMdmEnrollmentCertificates', 'RemoveLegacyMdmResidue'):
            with self.subTest(name=name):
                assignments = [m.start() for m in re.finditer(
                    r"\$%s = \$true" % name, SRC)]
                self.assertEqual(len(assignments), 1, name)
                kitchen = SRC.find("if ($KitchenSink) {")
                self.assertGreater(assignments[0], kitchen, name)

    def test_help_carries_claims_guards_and_opt_out(self):
        pos = SRC.find("[switch] $RemoveMdmEnrollmentCertificates,")
        header = SRC[max(0, pos - 4600):pos]
        for token in (
            "C-0046", "C-0047", "C-0051", "C-0053",
            "CN=Microsoft Intune MDM Device CA", "CN=SC_Online_Issuing",
            "MS-GPEF Certificate BLOB encoding",
            "MS-Organization-Access",
            "private-key containers under ProgramData",
            "Requires -EvidenceManifestPath or -LogPath",
            "an explicit -RemoveMdmEnrollmentCertificates:$false alongside "
            "-KitchenSink opts that one out",
        ):
            self.assertIn(token, header, token)
        pos = SRC.find("[switch] $RemoveLegacyMdmResidue,")
        header = SRC[max(0, pos - 4600):pos]
        for token in (
            "C-0048", "C-0049", "C-0050",
            "Microsoft\\OnlineManagement",
            "6985F0077D3EEB44AB6849B5D7913E95",
            "MmpcEnrollmentFlag",
            "the Enrollments key itself and its GUID children are never touched",
            "Requires -EvidenceManifestPath or -LogPath",
            "an explicit -RemoveLegacyMdmResidue:$false alongside "
            "-KitchenSink opts that one out",
        ):
            self.assertIn(token, header, token)


class CertificateWriterContract(unittest.TestCase):
    def test_roots_and_issuers_under_amendment_007(self):
        # Spec amendment 007 items 3 and 5 (operator-approved): five roots; the
        # issuer list adds the Device Management CA and the two Entra device
        # identity names; CA intermediates are matched by subject.
        block = _cert_block()
        for root in (
            r"Microsoft\SystemCertificates\My\Certificates",
            r"Microsoft\SystemCertificates\CA\Certificates",
            r"Microsoft\SystemCertificates\AAD Token Issuer\Certificates",
            r"Policies\Microsoft\SystemCertificates\My\Certificates",
            r"Policies\Microsoft\SystemCertificates\CA\Certificates",
        ):
            self.assertIn(root, block, root)
        self.assertIn(
            "$mdmCertIssuers = @('CN=Microsoft Intune MDM Device CA', "
            "'CN=SC_Online_Issuing', 'CN=Microsoft Device Management Device CA', "
            "'CN=MS-Organization-Access', 'CN=MS-Organization-P2P-Access')", block)
        self.assertIn("$mdmCertCaSubjects = @('CN=Microsoft Intune MDM Device CA', "
                      "'CN=SC_Online_Issuing', 'CN=Microsoft Device Management Device CA')", block)
        self.assertIn("$mdmCertRoot -like '*\\CA\\Certificates'", block)

    def test_blob_parse_guard_preserves_unparsable(self):
        block = _cert_block()
        self.assertIn("Get-MdmEnrollmentCertificateFromBlob", block)
        self.assertIn("$mdmCertUnparsed++", block)
        # An entry that fails the kind/length check or the parse is preserved
        # (continue) before any target list append.
        self.assertIn("if ($mdmCertBlobKind -ne 'Binary'", block)
        parsed = block.find("$mdmCertParsed = Get-MdmEnrollmentCertificateFromBlob")
        target_add = block.find("$mdmCertTargets.Add(")
        unparsed = block.find("$mdmCertUnparsed++")
        self.assertNotEqual(parsed, -1)
        self.assertNotEqual(target_add, -1)
        self.assertNotEqual(unparsed, -1)
        self.assertLess(unparsed, target_add)
        self.assertLess(parsed, target_add)

    def test_snapshot_before_gc_before_delete(self):
        block = _cert_block()
        snap = block.find("WriteAllText($mdmCertSnapshotPath")
        gc = block.find("[System.GC]::Collect()")
        delete = block.find("reg.exe DELETE issuer-family MDM enrollment certificate entry")
        self.assertNotEqual(snap, -1)
        self.assertNotEqual(gc, -1)
        self.assertNotEqual(delete, -1)
        self.assertLess(snap, gc)
        self.assertLess(gc, delete)

    def test_delete_targets_thumbprint_subkey_only(self):
        block = _cert_block()
        deletes = re.findall(r"@\('DELETE'.*?'/f'\)", block)
        self.assertGreaterEqual(len(deletes), 1)
        for call in deletes:
            self.assertIn(r"$($mdmCertTarget.root)\$($mdmCertTarget.entry)", call,
                          "unscoped certificate DELETE: %s" % call)
        # Negative controls: no store root and no bare root-path DELETE.
        for root in (
            r"Microsoft\SystemCertificates\My\Certificates",
            r"Policies\Microsoft\SystemCertificates\CA\Certificates",
        ):
            self.assertNotIn('"%s", \'/f\'' % root, block, root)
            self.assertNotIn("'%s', '/f'" % root, block, root)

    def test_readback_refusal_and_not_applicable(self):
        block = _cert_block()
        self.assertIn("MDM enrollment certificate readback found survivor(s)", block)
        self.assertIn("refusing to commit.", block)
        self.assertIn("Pre-delete scan blocked", block)
        self.assertIn("refusing to delete what cannot be fully enumerated", block)
        self.assertIn("no issuer-family MDM enrollment certificate entries in any of",
                      block)
        self.assertIn("(NotApplicable; no write)", block)

    def test_no_private_key_material_writes(self):
        # Crypto/MachineKeys may be named in disclosure notes only; no write
        # call may ever target private-key material.
        for block in (_cert_block(), _legacy_block()):
            self.assertNotIn("MachineKeys", block)
            for call in re.findall(r"@\('(?:DELETE|ADD)'.*?'/f'\)", block):
                self.assertNotIn("Crypto", call, call)
        self.assertNotIn("Microsoft\\\\Crypto", block)


class LegacyResidueContract(unittest.TestCase):
    def test_three_targets_present(self):
        block = _legacy_block()
        self.assertIn(r"$legacyOnlinePath = 'Microsoft\OnlineManagement'", block)
        self.assertIn(
            r"$legacyProductPath = "
            r"'Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95'",
            block)
        self.assertIn("MmpcEnrollmentFlag", block)
        self.assertIn("$legacyValueTargets.Add(", block)

    def test_presence_guards_and_not_applicable(self):
        block = _legacy_block()
        self.assertIn("if ($legacyOnlinePresent) { $legacyKeyTargets.Add(", block)
        self.assertIn("if ($legacyProductPresent) { $legacyKeyTargets.Add(", block)
        self.assertIn("no legacy MDM/Intune agent residue targets present",
                      block)
        self.assertIn("(NotApplicable; no write)", block)

    def test_flag_written_as_dword_zero_not_deleted(self):
        block = _legacy_block()
        adds = re.findall(r"@\('ADD'.*?'/f'\)", block)
        self.assertGreaterEqual(len(adds), 1, adds)
        self.assertIn("/t', 'REG_DWORD', '/d', '0'", adds[0])
        self.assertIn("[string]$legacyValueTarget.value", adds[0])
        self.assertIn("reg.exe ADD MmpcEnrollmentFlag = 0", block)
        # Negative control: the flag value is never deleted, and the
        # Enrollments parent key is never a DELETE target.
        deletes = re.findall(r"@\('DELETE'.*?'/f'\)", block)
        self.assertGreaterEqual(len(deletes), 1)
        for call in deletes:
            self.assertNotIn("'/v'", call, "legacy block must not DELETE values")
            self.assertNotIn("'Microsoft\\Enrollments', '/f'", call, call)
            self.assertNotIn("$($legacyValueTarget.key)", call, call)
        self.assertNotIn(
            '"HKLM\\$($script:SoftwareHiveName)\\Microsoft\\Enrollments", \'/f\'',
            block)

    def test_deletes_only_the_two_exact_key_targets(self):
        block = _legacy_block()
        deletes = re.findall(r"@\('DELETE'.*?'/f'\)", block)
        for call in deletes:
            self.assertTrue(
                "$legacyKeyTarget" in call,
                "legacy DELETE must be driven by the presence-guarded target "
                "list: %s" % call)

    def test_snapshot_before_gc_before_write(self):
        block = _legacy_block()
        snap = block.find("WriteAllText($legacySnapshotPath")
        gc = block.find("[System.GC]::Collect()")
        delete = block.find("reg.exe DELETE legacy MDM residue key")
        add = block.find("reg.exe ADD MmpcEnrollmentFlag = 0")
        self.assertNotEqual(snap, -1)
        self.assertNotEqual(gc, -1)
        self.assertNotEqual(delete, -1)
        self.assertNotEqual(add, -1)
        self.assertLess(snap, gc)
        self.assertLess(gc, delete)
        self.assertLess(gc, add)

    def test_snapshot_caps_and_refusals(self):
        block = _legacy_block()
        self.assertIn("snapshot walk visited-cap reached", block)
        self.assertIn("snapshot record cap reached", block)
        self.assertIn("Prestate snapshot incomplete", block)
        self.assertIn("refusing to delete without a complete backup", block)

    def test_readback_refusal(self):
        block = _legacy_block()
        self.assertIn("Legacy MDM residue readback found survivor(s)", block)
        self.assertIn("MmpcEnrollmentFlag missing or not 0 after write", block)
        self.assertIn("key survived delete", block)


class ParserHelperContract(unittest.TestCase):
    def test_helper_walks_ms_gpef_records(self):
        pos = SRC.find("function Get-MdmEnrollmentCertificateFromBlob {")
        self.assertNotEqual(pos, -1, "parser helper missing")
        end = SRC.find("\nfunction ", pos + 10)
        helper = SRC[pos:end if end != -1 else pos + 4000]
        self.assertIn("[BitConverter]::ToUInt32", helper)
        self.assertIn("$recordId -eq 0x20", helper)
        self.assertIn("$recordReserved -eq 1", helper)
        self.assertIn("New-Object System.Security.Cryptography.X509Certificates."
                      "X509Certificate2 -ArgumentList (, $derBytes)", helper)
        # Failure path returns $null (preserved), never a partial object.
        self.assertIn("catch {", helper)
        self.assertIn("return $null", helper)
        self.assertIn("IsNullOrWhiteSpace([string]$parsed.Issuer)", helper)

    def test_helper_is_referenced_by_writer_and_readback(self):
        block = _cert_block()
        self.assertGreaterEqual(
            block.count("Get-MdmEnrollmentCertificateFromBlob"), 2,
            "writer scan and readback must both parse through the helper")


class PreviewAndManifestContract(unittest.TestCase):
    def test_whatif_disclosures_reachable(self):
        kitchen = SRC.find("if ($KitchenSink) {")
        terminal = SRC.find(PREVIEW_TERMINAL)
        for token in ("Would remove MDM enrollment and Entra device identity certificate entries",
                      "Would remove legacy MDM/Intune agent residue"):
            pos = SRC.find(token)
            self.assertNotEqual(pos, -1, token)
            self.assertGreater(pos, kitchen, token)
            self.assertLess(pos, terminal, token)

    def test_manifest_records(self):
        self.assertIn("catalogue_id = 'MDM-ENROLLMENT-CERTIFICATES-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0046', 'C-0047', 'C-0051', 'C-0053')",
                      SRC)
        self.assertIn("catalogue_id = 'LEGACY-MDM-RESIDUE-REMOVE'", SRC)
        self.assertIn("claims      = @('C-0048', 'C-0049', 'C-0050')", SRC)
        self.assertIn(
            "$script:MdmEnrollmentCertificatesEvidence", SRC)
        self.assertIn("$script:LegacyMdmResidueEvidence", SRC)
        self.assertIn(
            "passed      = ([string]$mdmCertEv.result -eq 'AppliedOffline')", SRC)
        self.assertIn(
            "passed      = ([string]$legacyEv.result -eq 'AppliedOffline')", SRC)

    def test_skipped_lines_when_not_selected(self):
        self.assertIn(
            "MDM enrollment certificate removal skipped: opt-in switch not selected",
            SRC)
        self.assertIn(
            "Legacy MDM residue removal skipped: opt-in switch not selected",
            SRC)


if __name__ == '__main__':
    unittest.main()
