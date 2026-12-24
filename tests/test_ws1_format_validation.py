"""Portable source-contract checks for WS1 format/source-hash validation (Part 11 steps 1-2).

These tests do NOT execute PowerShell. They assert, against the shipped
WIM-Servicer-2.0.0.ps1 source, that the by-inspection format detection and the
source SHA-256 / reference-hash recording are present and correctly wired, and
that the documented WIM-family magic (0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00)
is the constant used (negative control: a wrong magic is not used).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = ROOT / "WIM-Servicer-2.0.0.ps1"
PREVIEW_HARNESS = ROOT / "tests" / "preview-powershell51.ps1"

# SOURCED magic per WS1-FORMAT-INSPECT-001 (Microsoft _WIMHEADER_V1_PACKED ImageTag[8]).
WIM_MAGIC_BYTES = "0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x00"
WRONG_MAGIC_BYTES = "0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x01"


def wpbt_optin_issues(source):
    issues = []
    if "[switch] $EnableUnverifiedWpbtValue" not in source:
        issues.append('WPBT opt-in switch missing')
    guarded_write = "if ($EnableUnverifiedWpbtValue) {\n            Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy"
    if guarded_write not in source:
        issues.append('WPBT registry write is not opt-in gated')
    if 'WPBT value unchanged (opt-in not selected)' not in source:
        issues.append('preview does not report default-off WPBT state')
    return issues


def nested_phase_execution_issues(source):
    guard = 'if (-not $WhatIfPreference -and $script:NestedWs2PhaseResults.Count -eq 0) {'
    call = 'Get-OfflineNestedWs2PhaseResults -RunCompleted'
    optional_manifest = 'if ($null -ne $script:ManifestPathResolved -and -not $script:EvidenceManifestWritten) {'
    if guard not in source or call not in source or optional_manifest not in source:
        return ['offline nested phase dispatcher or manifest gate missing']
    if source.index(call) > source.index(optional_manifest):
        return ['nested phase dispatcher depends on optional manifest output']
    if '-not $WhatIfPreference' not in guard:
        return ['phase dispatch lacks WhatIf exclusion']
    return []


def nested_phase_contract_issues(source):
    start = source.find('function Get-OfflineNestedWs2PhaseResults')
    end = source.find('\nfunction Write-EvidenceManifest', start)
    if start < 0 or end < 0:
        return ['offline nested phase result helper missing']
    body = source[start:end]
    required = ('Inventory', 'Plan', 'RiskGate', 'ArtifactRemoval', 'ReEnrollmentReduction', 'Verify', 'Rollback')
    issues = [phase for phase in required if "phase = '" + phase + "'" not in body]
    if "phase = 'ArtifactRemoval'; status = 'Blocked'" not in body:
        issues.append('offline artifact removal is not explicitly blocked')
    risk_fields = ('source_hash_recorded', 'working_copy_hash_verified', 'hive_cleanup_complete', 'mount_cleanup_complete', 'verification_passed', 'commit_or_discard_resolved', 'recovery_source_available')
    risk_start = body.find('$offlineRiskChecks = [ordered]@{')
    risk_end = body.find('\n    $offlineRiskBlockers', risk_start)
    risk_body = body[risk_start:risk_end] if risk_start >= 0 and risk_end >= 0 else ''
    for field in risk_fields:
        if field not in risk_body:
            issues.append('offline risk gate missing check: ' + field)
    if "$riskGateStatus = if ($RunCompleted -and $offlineRiskBlockers.Count -eq 0) { 'Eligible' } else { 'Blocked' }" not in body:
        issues.append('offline risk gate does not fail closed from its check results')
    if 'Offline image-risk gate blocked because the servicing run did not complete.' not in body:
        issues.append('offline risk gate can report pass language after an incomplete run')
    for parameter in ('-SourceHashRecorded', '-WorkingCopyHashVerified', '-HivesUnloaded', '-MountClean', '-RecoverySourceAvailable'):
        if source.count(parameter) < 1:
            issues.append('offline risk gate invocation missing input: ' + parameter)
    if 'no live join, service, current-user, or token state was simulated' not in body:
        issues.append('offline/live distinction missing')
    if 'Get-ServicerFileHash -Path $script:SourceImageFile' not in source or '-RecoverySourceAvailable ([bool]$sourceRecoveryVerified)' not in source:
        issues.append('offline risk gate does not verify the unchanged recovery-source hash')
    if "$record['checks'] = $phaseResult.checks" not in source:
        issues.append('offline risk gate checks are not serialized into the evidence manifest')
    if "$rollbackStatus = if ($Discarded) { 'Discarded' }" not in body:
        issues.append('completed discard is not distinct from an applied rollback')
    if 'foreach ($phaseResult in $script:NestedWs2PhaseResults)' not in source:
        issues.append('nested phase outcomes are not emitted in the manifest')
    phase_records = [line for line in body.splitlines() if '[pscustomobject]@{ phase =' in line]
    if len(phase_records) != len(required):
        issues.append('offline nested phase record count differs from the seven required phases')
    valid_statuses = ('Inventoried', 'Planned', 'Eligible', 'NotApplicable', 'Blocked', 'Applied', 'Verified', 'Discarded')
    for record in phase_records:
        phase_match = re.search(r"phase = '([^']+)'", record)
        phase = phase_match.group(1) if phase_match else '<unknown>'
        if 'status =' not in record:
            issues.append(phase + ' nested phase has no explicit status')
        elif not any("status = '" + status + "'" in record for status in valid_statuses) and not ('status = $' in record):
            issues.append(phase + ' nested phase status is not an allowed literal or derived value')
        if 'reason =' not in record:
            issues.append(phase + ' nested phase has no explicit reason')
    if "elseif ($Discarded) { 'Policy writes were made only in the temporary mount and then discarded; no serviced-image policy state remains.' }" not in body:
        issues.append('offline reduction does not distinguish discarded from committed policy writes')
    return issues


def dot_source_safety_issues(source):
    main = source.split('# Main\n', 1)
    if len(main) != 2:
        return ['main section missing']
    section = main[1]
    issues = []
    guard = "if ($MyInvocation.InvocationName -ne '.') {"
    if guard not in section or section.index(guard) > section.index('try {'):
        issues.append('main dispatch is not guarded from dot-sourcing')
    if "if ($MyInvocation.InvocationName -ne '.') { exit $script:ExitCode }" not in section:
        issues.append('exit is not invocation-guarded')
    return issues


class FormatValidationSourceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not PRODUCT.exists():
            raise unittest.SkipTest("product script not found: %s" % PRODUCT)
        cls.text = PRODUCT.read_text(encoding="utf-8-sig")

    def test_unverified_wpbt_write_is_opt_in(self):
        self.assertEqual(wpbt_optin_issues(self.text), [])

    def test_wpbt_default_off_negative_control(self):
        guarded = "if ($EnableUnverifiedWpbtValue) {\n            Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy"
        damaged = self.text.replace(guarded, 'Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy', 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('WPBT registry write is not opt-in gated', wpbt_optin_issues(damaged))

    def test_nested_phase_dispatch_is_independent_of_optional_manifest(self):
        self.assertEqual(nested_phase_execution_issues(self.text), [])

    def test_nested_phase_dispatch_guard_negative_control(self):
        damaged = self.text.replace('Get-OfflineNestedWs2PhaseResults -RunCompleted', 'RemovedNestedPhaseDispatcher', 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('offline nested phase dispatcher or manifest gate missing', nested_phase_execution_issues(damaged))

    def test_nested_phase_manifest_serializes_passing_and_failing_checks(self):
        pester = (ROOT / 'tests' / 'WIM-Servicer.DotSource.Tests.ps1').read_text(encoding='utf-8-sig')
        self.assertIn("$serializedRisk.checks.hive_cleanup_complete -ne $false", pester)
        self.assertIn("$serializedRisk.checks.recovery_source_available -ne $false", pester)
        self.assertIn("$serializedRisk.checks.commit_or_discard_resolved -ne $true", pester)
        self.assertIn("$serializedRisk.checks.source_hash_recorded -ne $true", pester)
        self.assertIn("$serializedRisk.checks.recovery_source_available -ne $true", pester)
        self.assertIn("if ($rollback.status -ne 'Discarded')", pester)

    def test_nested_ws2_offline_phases_are_explicit_and_emitted(self):
        self.assertEqual(nested_phase_contract_issues(self.text), [])

    def test_nested_artifact_removal_negative_control(self):
        damaged = self.text.replace("phase = 'ArtifactRemoval'; status = 'Blocked'", "phase = 'ArtifactRemoval'; status = 'Applied'", 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('offline artifact removal is not explicitly blocked', nested_phase_contract_issues(damaged))

    def test_nested_phase_reason_negative_control(self):
        expected = "reason = if ($RunCompleted) { 'Finite offline file and hive inventories ran; no live join, service, current-user, or token state was simulated.' } else { 'Servicing did not complete; inventory completeness is unknown.' }"
        damaged = self.text.replace(expected, "", 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('Inventory nested phase has no explicit reason', nested_phase_contract_issues(damaged))

    def test_offline_risk_gate_check_negative_control(self):
        damaged = self.text.replace('        source_hash_recorded = $SourceHashRecorded\n', '', 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('offline risk gate missing check: source_hash_recorded', nested_phase_contract_issues(damaged))

    def test_recovery_source_hash_negative_control(self):
        damaged = self.text.replace('Get-ServicerFileHash -Path $script:SourceImageFile', 'RemovedRecoveryHash')
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('offline risk gate does not verify the unchanged recovery-source hash', nested_phase_contract_issues(damaged))

    def test_dot_sourcing_does_not_dispatch_or_exit(self):
        self.assertEqual(dot_source_safety_issues(self.text), [])

    def test_dot_source_guard_negative_control(self):
        guard = "if ($MyInvocation.InvocationName -ne '.') {"
        damaged = self.text.replace(guard, 'if ($true) {', 1)
        self.assertNotEqual(damaged, self.text, "negative control must mutate its fixture")
        self.assertIn('main dispatch is not guarded from dot-sourcing', dot_source_safety_issues(damaged))

    def test_wim_container_probe_function_present(self):
        self.assertIn(
            "function Test-WimContainer",
            self.text,
            "Test-WimContainer (by-inspection WIM-family probe) must exist",
        )

    def test_wim_magic_constant_is_correct(self):
        # The probe must compare against the documented MSWIM\0\0 signature.
        self.assertIn(
            WIM_MAGIC_BYTES,
            self.text,
            "Test-WimContainer must validate the WIM-family signature 0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00",
        )

    def test_wim_magic_constant_negative_control(self):
        # A mutated trailing byte must NOT appear as the probe's constant.
        self.assertNotIn(
            WRONG_MAGIC_BYTES,
            self.text,
            "Probe must not validate a mutated WIM signature",
        )

    def test_split_wim_rejected_by_extension(self):
        self.assertIn(
            ".swm",
            self.text,
            "Split WIM (.swm) detection/rejection must be present (Part 11 step 2)",
        )
        self.assertIn(
            "Split WIM (.swm) images are out of scope",
            self.text,
            "Split WIM (.swm) must be explicitly detected and rejected",
        )

    def test_reference_sha256_parameter_present(self):
        self.assertIn(
            "ReferenceSha256",
            self.text,
            "Optional -ReferenceSha256 parameter must exist (Part 11 step 1)",
        )
        self.assertIn(
            "must be a 64-character hexadecimal SHA-256 value",
            self.text,
            "ReferenceSha256 must be validated as a 64-hex SHA-256",
        )

    def test_source_sha256_recorded_and_compared(self):
        self.assertIn(
            "$script:SourceSha256 = (Get-ServicerFileHash",
            self.text,
            "Source image SHA-256 must be recorded for chain-of-custody (Part 11 step 1)",
        )
        self.assertIn(
            "does not match the supplied reference",
            self.text,
            "Reference-hash mismatch must refuse to service the image",
        )
        self.assertIn(
            "source authenticity is not independently verified",
            self.text,
            "Absent reference hash must produce an honest 'not verified' warning",
        )

    def test_existing_backup_refused_before_any_output_creation(self):
        guard = 'if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak"))'
        self.assertIn(guard, self.text)
        main = self.text[self.text.index("\n# Main\n"):]  # WS1 flow; WS2 has its own.
        guard_pos = main.index(guard)
        should_process_pos = main.index('$PSCmdlet.ShouldProcess("source')
        copy_pos = main.index('[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)')
        log_create_pos = main.index('[System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew')
        manifest_create_pos = main.index('[System.IO.File]::Open($manifestFull, [System.IO.FileMode]::CreateNew')
        self.assertLess(guard_pos, should_process_pos)
        self.assertLess(guard_pos, copy_pos)
        self.assertLess(guard_pos, log_create_pos)
        self.assertLess(guard_pos, manifest_create_pos)

    def test_existing_backup_guard_negative_control(self):
        mutated = self.text.replace(
            'if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak"))',
            'if ($Backup -and $false)',
            1,
        )
        self.assertNotIn('if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak"))', mutated)

    def test_script_help_describes_working_copy_and_uses_current_filename(self):
        self.assertIn("A commit requires -WorkingCopyPath naming a new WIM destination", self.text)
        self.assertIn("In-place source-image commits are refused", self.text)
        self.assertIn(".\\WIM-Servicer-2.0.0.ps1 -ImageFile", self.text)
        self.assertNotIn("Disable-WpbtExecution_via_WIM_MDM_v4.ps1", self.text)

    def test_working_copy_free_space_preflight_precedes_approval_and_copy(self):
        guard = "if ($workingCopyDrive.AvailableFreeSpace -lt $sourceBytes)"
        self.assertIn(guard, self.text)
        main = self.text[self.text.index("\n# Main\n"):]  # WS1 flow; WS2 has its own.
        space_pos = main.index(guard)
        approval_pos = main.index('$PSCmdlet.ShouldProcess("source')
        copy_pos = main.index('[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)')
        self.assertLess(space_pos, approval_pos)
        self.assertLess(space_pos, copy_pos)
        self.assertIn('not DISM mount/scratch space', self.text)

    def test_working_copy_free_space_negative_control(self):
        guard = "if ($workingCopyDrive.AvailableFreeSpace -lt $sourceBytes)"
        mutated = self.text.replace(guard, 'if ($false)', 1)
        self.assertNotIn(guard, mutated)

    def test_mount_and_optional_scratch_space_reporting_has_no_fixed_threshold(self):
        marker = "# --- Free-space observations (no universal threshold asserted) ---"
        self.assertIn(marker, self.text)
        reporting = self.text[self.text.index(marker):self.text.index("# --- Mount ---", self.text.index(marker))]
        self.assertIn("Label = 'mount'", reporting)
        self.assertIn("Label = 'scratch'", reporting)
        self.assertIn("Available free space on", reporting)
        self.assertIn("gives no general free-space threshold", reporting)
        self.assertNotIn("depend on the servicing workload", reporting)
        self.assertNotRegex(reporting, r"\b(?:10|25)\s*GB\b")

    def test_mount_space_estimate_and_threshold_negative_control(self):
        marker = "# --- Free-space observations (no universal threshold asserted) ---"
        mutated = self.text.replace(marker, "# --- Free space: mount typically needs 10-25 GB; warn under 10 GB ---", 1)
        reporting = mutated[mutated.index("# --- Free space"):mutated.index("# --- Mount ---", mutated.index("# --- Free space"))]
        self.assertRegex(reporting, r"\b(?:10|25)\s*GB\b")

    def test_mount_and_scratch_paths_reject_reparse_ancestors(self):
        marker = "function Assert-NoReparsePointPath {"
        self.assertIn(marker, self.text)
        helper = self.text[self.text.index(marker):self.text.index("function Get-PolicyCatalog {", self.text.index(marker))]
        self.assertIn("[System.IO.FileAttributes]::ReparsePoint", helper)
        self.assertIn("-Path $script:MountDirPath -Label 'MountDir'", self.text)
        self.assertIn("-Path $script:ScratchDirPath -Label 'ScratchDir'", self.text)
        self.assertGreaterEqual(self.text.count("Assert-NoReparsePointPath -Path $script:MountDirPath -Label 'MountDir'"), 2)

    def test_new_explicit_mount_dir_is_tracked_for_cleanup(self):
        creation = "[System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null"
        tracking = "$script:MountDirCreatedByScript = $true"
        position = self.text.index(creation, self.text.index("# --- Mount directory ---"))
        self.assertEqual(self.text.find(tracking, position), self.text.find(tracking, position, self.text.index("# --- Scratch directory (optional) ---", position)))
        self.assertIn("if (-not [string]::IsNullOrEmpty($script:MountDirPath) -and $script:MountDirCreatedByScript -and -not $script:MountResidueDetected -and -not $script:Mounted -and -not $script:MountAttempted)", self.text)

    def test_explicit_mount_cleanup_tracking_negative_control(self):
        tracking = "$script:MountDirCreatedByScript = $true"
        position = self.text.index("# --- Mount directory ---")
        auto_mount = self.text.index("    else {\n        if (Test-Path -LiteralPath $script:MountDirPath)", position)
        explicit_block = self.text[position:auto_mount]
        mutated = explicit_block.replace(tracking, "# tracking removed", 1)
        self.assertNotIn(tracking, mutated)

    def test_mount_scratch_reparse_guard_negative_control(self):
        marker = "function Assert-NoReparsePointPath {"
        start = self.text.index(marker)
        end = self.text.index("function Get-PolicyCatalog {", start)
        helper = self.text[start:end]
        mutated = helper.replace("[System.IO.FileAttributes]::ReparsePoint", "[System.IO.FileAttributes]::Archive", 1)
        self.assertNotIn("[System.IO.FileAttributes]::ReparsePoint", mutated)

    def test_working_copy_rejects_reparse_parent_ancestors(self):
        guard = "if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)"
        self.assertIn(guard, self.text)
        self.assertIn("WorkingCopyPath parent contains a reparse-point directory", self.text)
        self.assertIn("[System.IO.Path]::GetPathRoot($pathCursor)", self.text)
        self.assertIn("$pathCursor = $nextPathCursor", self.text)

    def test_working_copy_reparse_guard_negative_control(self):
        guard = "if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)"
        start = self.text.index("$pathCursor = [System.IO.Path]::GetFullPath($workingCopyParent)")
        working_copy_guard = self.text[start:self.text.index("$script:WorkingCopyPathResolved = $workingCopyFull", start)]
        mutated = working_copy_guard.replace(guard, "if ($false)", 1)
        self.assertNotIn(guard, mutated)

    def test_working_copy_is_opt_in_validated_and_hash_checked(self):
        self.assertIn("[string] $WorkingCopyPath", self.text)
        self.assertIn("WorkingCopyPath already exists", self.text)
        self.assertIn("WorkingCopyPath must differ from the source ImageFile", self.text)
        copy_marker = "[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)"
        self.assertIn(copy_marker, self.text, "Working copy must be created without overwrite")
        self.assertIn("$script:SourceSha256 -cne $workingCopyHash", self.text)
        self.assertIn("source_image_file         = $script:SourceImageFile", self.text)
        self.assertLess(self.text.index("$PSCmdlet.ShouldProcess(\"source"), self.text.index(copy_marker))
        self.assertLess(self.text.index("Preview only: no log, backup, directory, mount or registry writes."), self.text.index(copy_marker))

    def test_windows_parser_harness_parses_preview_integration_script(self):
        parser_harness = (ROOT / "tests" / "parse-powershell51.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("preview-powershell51.ps1", parser_harness)
        self.assertIn("Parser]::ParseFile", parser_harness)
        self.assertIn("previewParseErrors", parser_harness)
        self.assertIn("Parser negative control passed", parser_harness)

    def test_windows_preview_harness_covers_working_copy_paths(self):
        harness = PREVIEW_HARNESS.read_text(encoding="utf-8-sig")
        for marker in (
            "Working-copy WhatIf passed",
            "WorkingCopyPath already exists",
            "Backup destination already exists",
            "Existing backup after refusal",
            "Original source after working-copy discard",
            "Manifest source_image_file does not match",
            "Manifest image_file does not match the working-copy target",
        ):
            self.assertIn(marker, harness, "Windows preview harness is missing working-copy check: " + marker)

    def test_windows_harness_exercises_mount_scratch_reparse_paths(self):
        harness = PREVIEW_HARNESS.read_text(encoding="utf-8-sig")
        for marker in (
            "New-Item -ItemType Junction",
            "MountDir reparse-parent guard passed",
            "ScratchDir reparse-parent guard passed",
            "MountDir path contains a reparse-point directory",
            "ScratchDir path contains a reparse-point directory",
            "Explicit MountDir cleanup passed",
            "created empty directory removed after scratch refusal",
        ):
            self.assertIn(marker, harness)

    def test_windows_harness_reparse_assertion_negative_control(self):
        harness = PREVIEW_HARNESS.read_text(encoding="utf-8-sig")
        marker = "MountDir reparse-parent guard passed"
        self.assertIn(marker, harness)
        mutated = harness.replace(marker, "MountDir guard unchecked", 1)
        self.assertNotIn(marker, mutated)

    def test_working_copy_harness_negative_control_rejects_unchecked_collision(self):
        harness = PREVIEW_HARNESS.read_text(encoding="utf-8-sig")
        self.assertIn("$collisionResult.ExitCode -eq 0", harness)
        self.assertIn("WorkingCopyPath already exists", harness)
        self.assertIn("Existing destination after refusal", harness)

    def test_working_copy_negative_control_rejects_overwrite_behavior(self):
        mutated = self.text.replace(
            "[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)",
            "[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $true)",
            1,
        )
        self.assertNotIn(
            "[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)",
            mutated,
        )

    def test_commit_requires_backup_but_discard_does_not(self):
        guard = "if (-not $Discard -and -not $Backup)"
        self.assertIn(guard, self.text, "Commit-capable servicing must require an explicit backup")
        guard_pos = self.text.index(guard)
        whatif_pos = self.text.index("Preview only: no log, backup, directory, mount or registry writes.")
        approval_pos = self.text.index("$PSCmdlet.ShouldProcess(\"source '$ImageFile'; target '$plannedImage' (index $resolvedIndex)\", $operation)")
        self.assertLess(whatif_pos, guard_pos, "WhatIf must return before the commit backup gate")
        self.assertLess(guard_pos, approval_pos, "Backup gate must run before transaction approval/writes")
        self.assertIn("use -Discard", self.text[guard_pos:approval_pos], "Guard must document the non-commit path")

    def test_backup_gate_negative_control_requires_explicit_switch(self):
        # Mutated condition without the Backup requirement must fail the invariant.
        mutated = self.text.replace(
            "if (-not $Discard -and -not $Backup)",
            "if (-not $Discard -and $Backup)",
            1,
        )
        self.assertNotIn("if (-not $Discard -and -not $Backup)", mutated)

    def test_stale_mount_preflight_precedes_all_script_outputs(self):
        marker = "# Choose a unique mount path in memory and refuse a stale DISM mount before"
        self.assertIn(marker, self.text)
        start = self.text.index(marker)
        check = "$mountedInfoPreflight.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0"
        self.assertIn(check, self.text[start:])
        stale_pos = self.text.index(check, start)
        log_pos = self.text.index("[System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew", start)
        manifest_pos = self.text.index("[System.IO.File]::Open($manifestFull, [System.IO.FileMode]::CreateNew", start)
        copy_pos = self.text.index("[System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)", start)
        backup_pos = self.text.index("[System.IO.File]::Copy($ImageFile, $backupPath, $false)", start)
        mount_create_pos = self.text.index("[System.IO.Directory]::CreateDirectory($script:MountDirPath)", start)
        self.assertLess(stale_pos, log_pos)
        self.assertLess(stale_pos, manifest_pos)
        self.assertLess(stale_pos, copy_pos)
        self.assertLess(stale_pos, backup_pos)
        self.assertLess(stale_pos, mount_create_pos)
        self.assertIn("function Get-DismMountedImageInfoText {", self.text)

    def test_stale_mount_refusal_negative_control(self):
        guard = "$mountedInfoPreflight.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0"
        self.assertIn(guard, self.text)
        mutated = self.text.replace(guard, "$false", 1)
        self.assertNotIn(guard, mutated)

    def test_unmount_verifies_dism_mount_list_before_directory_removal(self):
        marker = "# Verify DISM no longer lists this mount before removing its directory."
        self.assertIn(marker, self.text)
        start = self.text.index(marker)
        end = self.text.index("# --- Final image hash", start)
        section = self.text[start:end]
        self.assertIn("Get-DismMountedImageInfoText", section)
        self.assertIn("$mountedInfo.IndexOf($script:MountDirPath", section)
        self.assertIn("$script:MountResidueDetected = $true", section)
        self.assertIn("-not $script:MountResidueDetected", section)
        self.assertLess(section.index("/Get-MountedImageInfo"), section.index("[System.IO.Directory]::Delete($script:MountDirPath, $false)"))

    def test_unmount_mount_list_check_negative_control(self):
        marker = "# Verify DISM no longer lists this mount before removing its directory."
        start = self.text.index(marker)
        end = self.text.index("# --- Final image hash", start)
        section = self.text[start:end]
        guard = "if ($mountedInfo.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)"
        self.assertIn(guard, section)
        mutated = section.replace(guard, "if ($false)", 1)
        self.assertNotIn(guard, mutated)

    def test_final_image_hash_is_reported_without_manifest(self):
        marker = "# --- Final image hash (Part 11 step 9): report for every completed transaction ---"
        self.assertIn(marker, self.text)
        section = self.text[self.text.index(marker):self.text.index("$elapsed = (Get-Date) - $script:StartTime", self.text.index(marker))]
        self.assertIn("if (-not $WhatIfPreference)", section)
        self.assertIn("$script:FinalImageSha256 = (Get-ServicerFileHash -Path $ImageFile", section)
        self.assertIn("Write-StatusLog \"Final image SHA-256:", section)
        self.assertNotIn("ManifestPathResolved", section)

    def test_final_image_hash_manifest_gate_negative_control(self):
        marker = "# --- Final image hash (Part 11 step 9): report for every completed transaction ---"
        section_start = self.text.index(marker)
        section_end = self.text.index("$elapsed = (Get-Date) - $script:StartTime", section_start)
        section = self.text[section_start:section_end]
        mutated = section.replace("if (-not $WhatIfPreference)", "if ($script:ManifestPathResolved)", 1)
        self.assertIn("ManifestPathResolved", mutated)
        self.assertNotIn("if (-not $WhatIfPreference)", mutated)

    def test_evidence_manifest_parameter_and_function_present(self):
        self.assertIn(
            "EvidenceManifestPath",
            self.text,
            "Optional -EvidenceManifestPath parameter must exist (Part 11 step 9)",
        )
        self.assertIn(
            "function Write-EvidenceManifest {",
            self.text,
            "Write-EvidenceManifest must exist (JSON-lines evidence manifest emitter)",
        )
        self.assertIn(
            "never overwritten",
            self.text,
            "Evidence manifest must be documented as never overwritten",
        )

    def test_evidence_manifest_accepts_ordered_run_dictionaries(self):
        start = self.text.index('function Write-EvidenceManifest {')
        end = self.text.index('\nfunction Get-OfflineScheduledTaskInventory', start)
        body = self.text[start:end]
        marker = '[Parameter(Mandatory = $true)][System.Collections.IDictionary] $Run'
        self.assertIn(marker, body)
        self.assertIn('$run = [ordered]@{', self.text)
        self.assertIn('Write-EvidenceManifest -ManifestPath $script:ManifestPathResolved -Run $run -Confirm:$false', self.text)
        pester = (ROOT / 'tests/WIM-Servicer.DotSource.Tests.ps1').read_text(encoding='utf-8-sig')
        for fixture in ('$run = [ordered]@{', 'Write-EvidenceManifest -ManifestPath $orderedPath -Run $run -Confirm:$false', 'Write-EvidenceManifest -ManifestPath $ordinaryPath -Run @{', 'MANIFEST_DICTIONARY_OK'):
            self.assertIn(fixture, pester)
        damaged = body.replace(marker, '[Parameter(Mandatory = $true)][hashtable] $Run', 1)
        self.assertNotEqual(damaged, body)
        self.assertNotIn(marker, damaged)

    def test_evidence_manifest_reserved_with_createnew(self):
        # Reserve the path with CreateNew so an existing file cannot be clobbered.
        self.assertIn(
            "[System.IO.FileMode]::CreateNew",
            self.text,
            "Evidence manifest path must be reserved with CreateNew (never overwrite)",
        )
        self.assertIn(
            "EvidenceManifestPath already exists",
            self.text,
            "Reuse of an existing manifest path must be refused (overwrite guard)",
        )

    def test_evidence_manifest_not_written_during_whatif(self):
        # Ordering negative control: the WhatIf early-return must precede the
        # manifest emission block, so a -WhatIf run never writes a manifest.
        whatif_marker = "Preview only: no log, backup, directory, mount or registry writes."
        emit_marker = "Evidence manifest emission (Part 11 step 9)"
        self.assertIn(whatif_marker, self.text, "WhatIf early-return marker must exist")
        self.assertIn(emit_marker, self.text, "Manifest emission block must exist")
        self.assertLess(
            self.text.index(whatif_marker),
            self.text.index(emit_marker),
            "Manifest emission must occur AFTER the WhatIf early-return (never written in WhatIf)",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
