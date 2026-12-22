"""WS2 servicing-transaction ownership and journal contracts (spec TX-03, TX-07).

Source-level only: no image is copied or mounted. The runtime behaviour of the
owner is a human gate.
"""
import re
import unittest
from pathlib import Path

PRODUCT = Path(__file__).resolve().parents[1] / "WIM-Servicer-2.0.0.ps1"

COPY = "[System.IO.File]::Copy($source, $working, $false)"
MOUNT = "-Description 'DISM /Mount-Image' | Out-Host"
COMMIT = "'/Commit', '/CheckIntegrity') -Description 'DISM /Unmount-Image /Commit'"
AUTH = "Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required."


def body(source, name):
    start = source.index("function %s {" % name)
    return source[start:source.index("\n}\n", start) + 3]


def ordered(text, *markers):
    at = -1
    for marker in markers:
        at = text.find(marker, at + 1)
        if at < 0:
            return False
    return True


def journal_precedes_every_image_command(source):
    """Each DISM mount/unmount call follows its own intent and start records."""
    lines = source.split("\n")
    calls = [i for i, line in enumerate(lines)
             if "Invoke-NativeCommand -FilePath $script:DismExe" in line
             and re.search(r"DISM /(Mount-Image|Unmount-Image)", line)]
    if not calls:
        return False
    for i in calls:
        window = "\n".join(lines[max(0, i - 6):i])
        if "'IntentRecorded'" not in window or "'ExecutionStarted'" not in window:
            return False
    return True


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_journal_is_created_new_and_appended_durably(self):
        create = body(self.source, "New-ServicingJournal")
        self.assertIn("[System.IO.FileMode]::CreateNew", create)
        append = body(self.source, "Add-ServicingJournalRecord")
        self.assertIn("[System.IO.FileMode]::Append", append)
        self.assertIn("$stream.Flush($true)", append)
        self.assertIn("ConfirmedAtUtc         = if ($confirms) { $now } else { $null }", append)
        self.assertIn("if ($Required) { throw", append)

    def test_hive_and_mount_records_carry_ownership(self):
        # TX-06 / 34.4: identity, status from load to unload, and the cleanup contract.
        record = body(self.source, "New-OfflineHiveOwnershipRecord")
        for field in ("HiveId", "OriginalPath", "TemporaryName", "LoadStatus", "HandleStatus", "UnloadStatus"):
            self.assertRegex(record, r"%s\s+= " % field)
        unload = body(self.source, "Dismount-OfflineHive")
        self.assertTrue(ordered(unload, "'UnloadStatus'] = 'Failed'", "-Observed 'UnloadFailed'", 'throw "$lastError Hive handles'))
        self.assertTrue(ordered(unload, "-Description \"reg.exe UNLOAD", "'HandleStatus'] = 'Released'"))
        append = body(self.source, "Add-ServicingJournalRecord")
        for marker in ("OwningRunId            = $Journal['OwningRunId']", "Detail                 = $Detail"):
            self.assertIn(marker, append)
        self.assertEqual(2, len(re.findall(r"-Operation 'MountImage' -RecordType 'IntentRecorded'.*CleanupContract = \$script:MountCleanupContract", self.source)))

    def test_only_observed_outcomes_advance_the_confirmed_state(self):
        append = body(self.source, "Add-ServicingJournalRecord")
        self.assertIn("$confirms = $RecordType -in @('OutcomeObserved', 'PostconditionVerified', 'OutcomeCommitted')", append)
        self.assertIn("if ($confirms -and $Observed) { $Journal['ConfirmedState'] = $Observed }", append)

    def test_every_image_command_is_preceded_by_intent_and_start_records(self):
        self.assertTrue(journal_precedes_every_image_command(self.source))
        # Negative control: dropping one start record is detected.
        damaged = self.source.replace("-RecordType 'ExecutionStarted' -Resources @($mountPath)", "-RecordType 'OutcomeObserved'", 1)
        self.assertNotEqual(damaged, self.source)
        self.assertFalse(journal_precedes_every_image_command(damaged))


class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")
        self.owner = body(self.source, "Invoke-WS2ImageTransaction")

    def test_gates_run_before_anything_is_copied(self):
        self.assertTrue(ordered(self.owner, AUTH, "Get-WS2OfflineRiskGateSummary", "Read-WS2ReviewedPlan -PlanPath",
                                "Refusing to overwrite existing evidence file", "Assert-WS2MountDirectory -Path $mountPath",
                                "$PSCmdlet.ShouldProcess(", "New-ServicingJournal -Path", COPY, MOUNT))

    def test_hives_are_loaded_after_mount_and_unloaded_before_commit(self):
        self.assertTrue(ordered(self.owner, COPY, "Working-copy SHA-256 mismatch", MOUNT,
                                "Mount-OfflineHive -HiveName $script:SystemHiveName",
                                "Invoke-WS2OfflineRemediation -BoundParameters",
                                "Dismount-OfflineHive -HiveName $script:SoftwareHiveName -Confirm:$false",
                                "Dismount-OfflineHive -HiveName $script:SystemHiveName -Confirm:$false",
                                COMMIT, "DISM still lists"))

    def test_only_a_successful_apply_commits(self):
        self.assertIn("$commits = $phase -eq 'Apply' -and -not [bool]$request['Discard']", self.owner)
        self.assertIn("if ($commits -and $phaseExit -eq 0) {", self.owner)
        self.assertEqual(1, self.owner.count(COMMIT))

    def test_cleanup_never_discards_after_a_commit_attempt(self):
        cleanup = self.owner[self.owner.index("\n    finally {"):]
        self.assertTrue(ordered(cleanup, "if ($mounted) {", "a hive is still loaded", "elseif ($unmountAttempted)",
                                "the image state is uncertain", "else {", "'/Discard') -Description"))
        # The attempt flag is set only once the intent is durable.
        for state in ("Committed", "Discarded"):
            self.assertRegex(self.owner, r"-Intended '%s'[^\n]*\n\s+\$unmountAttempted = \$true\n" % state)

    def test_failed_record_write_after_commit_reports_the_commit(self):
        self.assertTrue(ordered(self.owner, COMMIT, "-Operation 'PublishTransactionRecord' -RecordType 'IntentRecorded'",
                                "try { $null = Write-NewReportFile", "'PublicationFailed'",
                                "but its transaction record was not written", "(ApplyFailed)\""))

    def test_verify_and_rollback_are_bound_to_the_recorded_apply(self):
        reader = body(self.source, "Read-WS2TransactionRecord")
        for field in ("disposition", "source_image_sha256", "committed_image_sha256", "image_index"):
            self.assertIn("'%s'" % field, reader)
        self.assertIn("[string]$applied.committed_image_sha256 -ne $sourceSha", self.owner)
        self.assertIn("[string]$applied.source_image_sha256 -ne $sourceSha", self.owner)
        # Rollback returns before anything is copied or mounted.
        rollback = self.owner.index("if ($phase -eq 'Rollback') {\n        Show-IrWarning")
        self.assertLess(rollback, self.owner.index("return 0", rollback))
        self.assertLess(self.owner.index("return 0", rollback), self.owner.index(COPY))


class PhaseBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.source = PRODUCT.read_text(encoding="utf-8-sig")

    def test_phases_accept_only_a_complete_handle(self):
        guard = body(self.source, "Assert-WS2TransactionHandle")
        for field in ("TransactionId", "OwningRunId", "MountPath", "SourceImageIdentity", "WorkingImageIdentity",
                      "IndexIdentity", "HiveRecords", "TransactionState", "LifecycleStage", "ReviewedPlan",
                      "AuthorizationReference", "EvidenceDirectory"):
            self.assertIn("'%s'" % field, guard)
        phase = body(self.source, "Invoke-WS2OfflineRemediation")
        self.assertLess(phase.index("Assert-WS2TransactionHandle"), phase.index("Get-OfflineControlSet"))

    def test_working_copy_is_a_new_wim_distinct_from_the_source(self):
        resolve = body(self.source, "Resolve-WS2WorkingCopyPath")
        for marker in ("-ine '.wim'", "$SourcePath, [System.StringComparison]::OrdinalIgnoreCase",
                       "already exists", "Assert-NoReparsePointPath"):
            self.assertIn(marker, resolve)

    def test_evidence_hides_run_specific_mount_paths_and_hive_aliases(self):
        portable = body(self.source, "ConvertTo-WS2PortableJson")
        for marker in ("'<image>'", "'<SYSTEM>'", "'<SOFTWARE>'"):
            self.assertIn(marker, portable)


if __name__ == "__main__":
    unittest.main()
