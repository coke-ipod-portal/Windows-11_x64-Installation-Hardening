#!/usr/bin/env python3
"""23rd increment: anti-MDM platform-surface contracts (2026-12-17).

The operator directive required implementing Disable/Remove/Set for every
applicable related Windows surface not already addressed (apps, tasks,
services, values, protocols, hooks, features). Three opt-in actions shipped:

* -DisableMdmPlatformServices  (dmwappushservice / DmEnrollmentSvc / dcsvc;
  claims C-0035/C-0036 SOURCED, C-0037 SOURCED-THIRD-PARTY)
* -RemoveCompanyPortalAppx     (DISM /Remove-ProvisionedAppxPackage for
  Package Name prefix Microsoft.CompanyPortal_*; claims C-0031/C-0038
  SOURCED, C-0039 UNVERIFIED community-consistent prefix)
* -DisableEnrollmentUriHandler (bounded SOFTWARE\\Classes
  ms-device-enrollment key-tree delete; claims C-0040 SOURCED,
  C-0041 SOURCED-THIRD-PARTY)

Pinned here: default-off param declaration, KitchenSink expansion plus
opt-out help, WhatIf disclosure reachability and ordering, the exact
service target list with boot-critical exclusion, evidence-directory
refusal for the two snapshot writers, bounded-walk and readback mechanics,
manifest record ids, and the new claim labels. WS2 refusal and KitchenSink
segment coverage live in test_kitchen_sink.py.

24th increment (2026-12-17) deltas pinned here: the service target list
grew to four (OMADMClient, claim C-0044) and claims C-0042..C-0045 joined
the expected label map; enrollment-residue writer contracts live in
tests/test_enrollment_residue.py.
"""
import csv
import re
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "WIM-Servicer-2.0.0.ps1"
SRC = SCRIPT.read_text(encoding="utf-8-sig")
CLAIMS = ROOT / "state" / "CLAIMS.csv"

PREVIEW_TERMINAL = "Preview only: no log, backup, directory, mount or registry writes."
SWITCHES = (
    "DisableMdmPlatformServices",
    "RemoveCompanyPortalAppx",
    "DisableEnrollmentUriHandler",
)


class ParamContract(unittest.TestCase):
    def test_declared_once_offlineimage_default_off(self):
        for name in SWITCHES:
            decls = re.findall(r"\[switch\] \$%s,?" % name, SRC)
            self.assertEqual(len(decls), 1, (name, len(decls)))
            self.assertNotRegex(
                SRC, r"\[switch\] \$%s\s*=\s*\$true" % name)

    def test_kitchen_sink_expansion_and_opt_out_help(self):
        for name in SWITCHES:
            self.assertIn(
                "if (-not $PSBoundParameters.ContainsKey('%s'))"
                " { $%s = $true }" % (name, name), SRC)
            self.assertIn(
                "an explicit -%s:$false alongside -KitchenSink opts that one out"
                % name, SRC)

    def test_whatif_disclosures_before_preview_return(self):
        tokens = (
            "Would disable remote management services (set Start=4",
            "Would disable MDM platform services (set Start=4",
            "Would remove provisioned Company Portal app packages",
            "Would remove the ms-device-enrollment deep-link protocol"
            " handler key",
        )
        terminal = SRC.find(PREVIEW_TERMINAL)
        self.assertGreater(terminal, 0)
        previous = SRC.find("if ($KitchenSink) {")
        for token in tokens:
            self.assertIn(token, SRC)
            pos = SRC.find(token)
            self.assertGreater(pos, previous,
                               "%s must be after KitchenSink block" % token)
            self.assertLess(pos, terminal,
                            "%s must be preview-reachable" % token)
            previous = pos


class ServiceTargetContract(unittest.TestCase):
    # 24th increment: OMADMClient added (C-0044 SOURCED-THIRD-PARTY, same
    # Patch My PC article as dcsvc; MicrosoftDocs table has no OMADMClient
    # row, recorded in the claim limits; presence-guarded like dcsvc).
    TARGETS = [
        ("dmwappushservice", "C-0035", "SOURCED"),
        ("DmEnrollmentSvc", "C-0036", "SOURCED"),
        ("dcsvc", "C-0037", "SOURCED-THIRD-PARTY"),
        ("OMADMClient", "C-0044", "SOURCED-THIRD-PARTY"),
    ]

    def _targets(self):
        block = re.search(
            r"\$script:MdmPlatformServiceTargets = @\((.*?)\n\)",
            SRC, re.DOTALL)
        self.assertIsNotNone(block, "MDM platform target list missing")
        return re.findall(
            r"\{ Name = '([^']+)'; Claim = '(C-\d{4})'; Label = '([^']+)' \}",
            block.group(1))

    def test_exact_target_list_with_claims_and_labels(self):
        # 24th increment: four targets (OMADMClient appended); exact-set
        # equality remains the extras detector.
        self.assertEqual(self._targets(), self.TARGETS)

    def test_boot_critical_services_never_listed(self):
        names = [n for n, _, _ in self._targets()]
        for banned in ("RpcSs", "Dhcp", "Dnscache", "eventlog",
                       "LanmanServer", "LanmanWorkstation", "winmgmt",
                       "W32Time", "WinDefend", "wuauserv", "BFE"):
            self.assertNotIn(banned, names,
                             "boot-critical service leaked into list: %s"
                             % banned)
        joined = "\n".join(names)
        for banned in ("never-disable", "RpcSs"):
            self.assertNotIn(banned, joined)

    def test_boot_critical_exclusion_is_documented(self):
        # Both the target-array comment and the apply-block comment state
        # the never-disable exclusion explicitly.
        self.assertIn("never-disable services (RpcSs, HTTP, Lanman*,"
                      " wuauserv, WinDefend,", SRC)
        self.assertIn("never-disable services stay excluded by this"
                      " explicit name list.", SRC)


class WriteMechanicsContract(unittest.TestCase):
    def _apply_block(self):
        start = SRC.index("if ($DisableMdmPlatformServices) {",
                          SRC.find(PREVIEW_TERMINAL))
        end = SRC.index("# --- Opt-in egress block rules", start)
        return SRC[start:end]

    def test_apply_block_status_vocabulary_and_readback(self):
        body = self._apply_block()
        for token in ("NotApplicable", "Blocked", "NoChange",
                      "WriteAttempted", "AppliedOffline",
                      "<missing key>", "<missing value>",
                      "-notmatch '^\\d+$'",
                      "refusing to overwrite without operator review",
                      "Registry readback verification failed for MDM"
                      " platform service",
                      "Start write attempted (verification skipped;"
                      " UNVERIFIED)",
                      "runtime non-start after reboot is an R7"
                      " observation",
                      "$script:MdmPlatformServicesEvidence +="):
            self.assertIn(token, body)
        # The non-numeric guard must never coerce or overwrite blindly.
        self.assertNotIn("Start = '4'", body)

    def test_evidence_directory_refusal_for_snapshot_writers(self):
        self.assertIn(
            "Company Portal removal requested but no evidence directory"
            " exists: set -EvidenceManifestPath or -LogPath so the"
            " pre-removal package snapshot can be stored.", SRC)
        self.assertIn(
            "Enrollment URI handler removal requested but no evidence"
            " directory exists: set -EvidenceManifestPath or -LogPath so"
            " the key-tree snapshot can be stored.", SRC)


class CompanyPortalRemovalContract(unittest.TestCase):
    def test_single_invocation_inside_opt_in_gate(self):
        gate = SRC.index("if ($RemoveCompanyPortalAppx) {")
        quoted = "'/Remove-ProvisionedAppxPackage'"
        self.assertEqual(SRC.count(quoted), 1)
        self.assertGreater(SRC.index(quoted), gate)

    def test_prefix_match_is_scoped_to_company_portal(self):
        self.assertIn("-like 'Microsoft.CompanyPortal_*'", SRC)
        # The bare wildcard family is never used as a match pattern.
        self.assertNotIn("-like '*CompanyPortal*'", SRC)

    def test_prestate_snapshot_and_fresh_readback(self):
        self.assertIn("companyportal-appx-prestate-", SRC)
        # Inventory pass, pre-removal snapshot, post-removal readback.
        self.assertGreaterEqual(SRC.count("'/Get-ProvisionedAppxPackages'"),
                                3)
        self.assertIn("package(s) still present after"
                      " /Remove-ProvisionedAppxPackage. Refusing to commit.",
                      SRC)


class EnrollmentUriHandlerContract(unittest.TestCase):
    KEY = "Classes\\ms-device-enrollment"

    def test_key_and_snapshot_wired(self):
        self.assertIn("$uriKeyPath = '%s'" % self.KEY, SRC)
        self.assertIn("enrollment-uri-handler-prestate-", SRC)
        self.assertIn("$uriTree = New-Object", SRC)

    def test_bounded_walk_limits_present(self):
        # Bounded queue walk: visited cap, tree cap, per-key value/subkey
        # caps, and statuses that record unreadable keys instead of
        # aborting (never guess at a manifest-based registration).
        for token in ("$uriVisited = 0",
                      "$uriVisited -ge 512",
                      "$uriTree.Count -ge 4096",
                      "walk cap reached with keys remaining",
                      "-MaximumValues 64",
                      "-MaximumSubKeys 64",
                      "Get-OfflineRegistryKeySnapshot",
                      "Get-OfflineRegistrySubKeySnapshot",
                      "recorded, never guessed"):
            self.assertIn(token, SRC)

    def test_delete_is_native_and_preceded_by_gc(self):
        start = SRC.index("if ($DisableEnrollmentUriHandler) {")
        delete_call = ("Invoke-NativeCommand -FilePath $script:RegExe"
                       " -ArgumentList @('DELETE',")
        self.assertIn(delete_call, SRC)
        seg = SRC[start:SRC.index(delete_call, start)]
        gc = seg.index("[System.GC]::Collect()")
        finalizers = seg.index("[System.GC]::WaitForPendingFinalizers()")
        self.assertLess(gc, finalizers)
        self.assertIn("/f')", SRC)
        self.assertIn("'reg.exe DELETE ms-device-enrollment protocol"
                      " handler key'", SRC)
        # Readback proves absence, never assumed.
        self.assertIn("still present after reg.exe DELETE. Refusing to"
                      " commit.", SRC)
        self.assertIn("readback confirms key absence", SRC)


class ManifestRecordContract(unittest.TestCase):
    def test_three_record_groups_present(self):
        for cid in ("MDM-PLATFORM-SERVICES-DISABLE",
                    "COMPANYPORTAL-APPX-REMOVE",
                    "ENROLLMENT-URI-HANDLER-DISABLE"):
            self.assertEqual(SRC.count("catalogue_id = '%s'" % cid), 1, cid)
        for var in ("mdmSvcEv", "cpEv", "uriEv"):
            self.assertEqual(
                SRC.count("passed      = ($%s.result -eq 'AppliedOffline')"
                          % var),
                1, var)


class ClaimsProvenanceContract(unittest.TestCase):
    EXPECTED = {
        "C-0035": "SOURCED",
        "C-0036": "SOURCED",
        "C-0037": "SOURCED-THIRD-PARTY",
        "C-0038": "SOURCED",
        "C-0039": "UNVERIFIED",
        "C-0040": "SOURCED",
        "C-0041": "SOURCED-THIRD-PARTY",
        # 24th increment claims.
        "C-0042": "SOURCED",
        "C-0043": "SOURCED-THIRD-PARTY",
        "C-0044": "SOURCED-THIRD-PARTY",
        "C-0045": "SOURCED",
    }

    def _rows(self):
        with CLAIMS.open(encoding="utf-8", newline="") as stream:
            return {r["id"]: r for r in csv.DictReader(stream)}

    def test_new_claims_exist_with_expected_labels(self):
        rows = self._rows()
        for cid, label in self.EXPECTED.items():
            self.assertIn(cid, rows, cid)
            self.assertEqual(rows[cid]["label"], label, cid)
            self.assertTrue(rows[cid]["recheck_by"], cid)
            self.assertGreater(date.fromisoformat(rows[cid]["recheck_by"]),
                               date.today(), "%s recheck expired" % cid)

    def test_claims_are_referenced_by_the_new_code(self):
        for cid in self.EXPECTED:
            self.assertIn(cid, SRC, "%s not referenced in the servicer" % cid)


if __name__ == "__main__":
    unittest.main()
