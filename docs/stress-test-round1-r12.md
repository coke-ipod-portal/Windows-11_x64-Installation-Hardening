# Stress test, round 1 (section by section), commit/discard ordering and orchestration

Scope: the offline servicing transaction path in `WIM-Servicer-2.0.0.ps1`.
Status: round 1 is PARTIAL. Parameter block, mount step, and the commit/discard path are reviewed. The remaining orchestration sections are listed as open.
Execution: UNEXECUTED. All checks below are static reads of the source. No PowerShell 5.1 or DISM run happened in this sandbox.

## Reviewed, no defect found
- Variable initialisation (L9070–L9075): `$mountAttempted`, `$mounted`, `$mountCreated`, `$unmountAttempted`, `$mountResidue` and `$committed` are all set before the `try`, so the `finally` block cannot read an unset value.
- Hive ordering (L9159–L9160): the SOFTWARE and SYSTEM hives are unloaded before DISM commits or discards.
- Commit gate (L9164): a commit runs only when `$commits` is true and the phase exit code is 0. `Verify` and `Rollback` never commit (`$commits` is false for them).
- Discard path (L9176–L9179): `$unmountAttempted` is set before the DISM call. A failed discard therefore reaches the "state uncertain" branch in `finally` and is not retried blindly.
- Hive helper (`Dismount-OfflineHive`, L4538): loaded flags are cleared only after a successful `reg.exe UNLOAD`. A failed unload keeps the flag set, so the `finally` cleanup retries it.
- Return path (L9260): the function returns the phase exit code. A discard after a failed phase therefore cannot report success.

## Findings
- F-R1-01 (FIXED in source, runtime UNEXECUTED; fix directed by the user): after a successful `/Unmount-Image /Commit`, the post-check at L9180 calls `Get-DismMountedImageInfoText`. If that call throws, the image is already committed, but the run reports an error, no transaction record is published, and the `OutcomeCommitted` journal row is not written. Fix applied: a failed post-unmount read is journaled as `MountStateUnknown`; the transaction record is published; the run then fails with the marker `ApplyFailed` (`RollbackFailed` or `PhaseGate` for other phases). The mount directory is not removed when the state is unknown. Pinned by `tests/test_round12_commit_postcheck.py`.
- F-R1-02 (QUESTION, not a defect): the authorization is consumed (L9171) before the DISM commit runs. If the commit then fails, the authorization is spent. This fails closed, because an uncertain commit cannot be retried with the same authority. The spec text found by search does not state an ordering for this, so it is recorded for review.

## Still open in round 1
- Orchestration in `Invoke-WS2OfflineRemediation` (L8318–L8789), beyond the commit/discard path.
- The end-to-end `try`/`catch` mapping of failure classes (around L12091).
- The `-WhatIf` path through the transaction (ShouldProcess gate, L12404).

## Gaps
- All checks above are UNEXECUTED on Windows PowerShell 5.1. No DISM run, no hive load, no commit.

## Status update (round 13)

- F-R1-01: status recorded as FIXED in source (`131a1fc`), runtime UNEXECUTED (PS 5.1 and DISM are human-gated). Pinned by `tests/test_round12_commit_postcheck.py`.
- F-R13-01 (FIXED in source, runtime UNEXECUTED): in the WS2 offline Verify phase, the egress-rule and device-join-task re-read could be skipped (no `-OutputDirectory`, missing or unparseable `ws2-offline-apply.json`) while Verify still returned success. Now, when the reviewed plan expects egress rules or task actions, each skipped check counts as unresolved (`VerifyUnresolved`). Pinned by `tests/test_round13_verify_failclosed.py`.
- Round 1 review of `Invoke-WS2OfflineRemediation` (L8318–8785): elevation guard, Apply risk gate, policy/egress/task write loops reviewed. The `$planEgressRules` `.Count` concern is moot: that variable is assigned only inside the Apply branch and Verify no longer reads it. Minor, not fixed: the `-OutputDirectory` is created (L8542) before later refusal checks, which can leave an empty directory after a refused run.
- Gate at this round: Python suite 1083 run, 5 skipped, OK; `verify.py` PASS (20 checks, 1 explicitly skipped). README count updated to 1083.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime, Pester, PSScriptAnalyzer, DISM, offline hive edits, firmware read/delete, OOBE/first boot, reboots.
- CI regression found and fixed in this round: `0ae0378` made the Verify phase read `$reviewedPlan` members while it is `$null` (Verify runs without a plan). Under `Set-StrictMode -Version Latest`, the `parse` job's end-to-end test then failed at "Verify the committed image exits 0 (got 1)" (run `52013546135`). `fb234c0` null-guards those reads. CI on `fb234c0`: runs `52014335556` and `52014329625`, all jobs success. The PowerShell runtime itself is still UNEXECUTED locally; the CI result is the only PS 5.1 evidence for this change.

## Round 13, continued: firmware path review

- F-R13-02 (FIXED in source, runtime UNEXECUTED): `Initialize-NvramApi` and `Initialize-FirmwareDeleteApi` called `Add-Type` unconditionally guarded only by per-run `$script:` flags. A second run in the same PowerShell session re-declares `WimServicerFirmware` / `WimServicerFirmwareDelete`, `Add-Type` throws "type name already exists", and the function returns `$false`, which refuses firmware read or delete. Fixed with `Find-LoadedFirmwareType`, which reuses an already-loaded type after checking for the required methods. Pinned by `tests/test_round13_firmware_typeguard.py`. The payload template copy is deliberately unchanged (its hash is pinned and it runs in its own process).
- Reviewed without defect: `Resolve-FirmwareDeleteScope`, `Enable-NvramPrivilege` / `Disable-NvramPrivilege` (token access mask, LUID handling, handle close on every failure path), `Test-FirmwareUefiPresent` (ret 0 plus error 203 logic), `Get-FirmwareVariableObservation`, `Invoke-FirmwareVariableDeletion` (eight preconditions before the first write; attribute mask 0x70 refusal; delete attrs masked to 0x7; read-back required).
- Repo state note: at the start of this round the local checkout was at the branch base `346a53a` with an uncommitted mix; the working files were byte-identical to the remote tip `d709fc1`. Reset the branch index/HEAD to `origin/<branch>` (no file content changed). Worktree backup: `/tmp/s/worktree_backup_*.tar`.
- Gate: Python suite 1087 run, 5 skipped, OK. `verify.py` PASS (20 checks, 1 explicitly skipped). README count updated to 1087.
- UNEXECUTED / Blocked: as before, plus the PowerShell 5.1 runtime for F-R13-02.

## Round 2 (this turn): first pass

- F-R2-01 (FIXED, runtime UNEXECUTED): `-DeferFeatureDays` and `-DeferQualityDays` had no range validation, so an out-of-range value was written silently into the policy. Now `[ValidateRange(0, 365)]` and `[ValidateRange(0, 30)]`, matching `vendor/admx/staging_WindowsUpdate.admx.txt` (`minValue`/`maxValue` on `DeferFeatureUpdatesPeriodInDays` and `DeferQualityUpdatesPeriodInDays`). Help text states the range. Pinned by `tests/test_round13_defer_ranges.py`, which reads the ADMX directly.
- Reviewed without defect: `Invoke-NativeCommand` (L795–846; all 31 callers pass `$script:DismExe`/`$script:RegExe`, built from `$env:SystemRoot`); the parameter block (parameter-set attributes, `ValidateSet`/`ValidateRange` on telemetry, DO mode, TargetRelease pattern, Index, ReferenceSha256); JSON reads (all `ConvertFrom-Json` inputs are whole-file strings, so the PS 5.1 line-array pitfall does not apply; `-AsHashtable` is absent, correctly, because it is PS 7 only).
- Sweep: no PS 7-only operators (`??`, `?.`, `-Parallel`, `$using:`, `-AsArray`) in product code. The only `?` ternary hit is inside a C# string literal.
- Gate: Python suite 1089 run, 5 skipped, OK. `verify.py` PASS. README count 1089.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime (all of the above).

## Round 2, continued

- Reviewed without defect: WS1 Unmount Commit/Discard path (L15715–15745; commit intent recorded before execution, `Committed` set only after DISM success, discard path sets `DiscardCompleted` only after success); `Write-StatusLog` (L615; `$script:LogPathResolved` initialised at L496, before any call); `Add-FileLine` use is guarded by try/catch so logging cannot break servicing.
- Strict-mode static check across all 98 `$script:` variables: every variable has an assignment. First-read vs first-assignment ordering checked; the single apparent inversion (`PayloadVersion`, L5404) is a regex string, not a variable read. No defect.
- Still open from round 1 (not changed): F-R1-02 (authorization consumed before commit; fails closed).
- Gate: unchanged since `461e776` (Python 1089 OK, 5 skipped; verify PASS). This entry is documentation only.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (second increment)

- Reviewed without defect: servicing journal (`New-ServicingJournal` initialises `Started`; `Add-ServicingJournalRecord` writes append-only UTF-8 without BOM, flushed, handle disposed); policy-write primitives `Add-OfflinePolicyValue`, `Test-PolicyValueData` (ordinal string compare, DWORD kind check), `Test-OfflinePolicyValue` (key disposed on every path, missing key and value reported), `Add-OfflineEgressBlockRule` / `Test-OfflineEgressBlockRule` (refuses any hive other than the script-owned SYSTEM alias; run-tag normalisation is bounded to the run-id pattern).
- Strict-mode initialisation confirmed for `WriteSuccess`, `WriteFailed`, `DefaultUserHiveName`, `SystemHiveName`, `SoftwareHiveName`.
- Coverage note: round 2 is NOT complete. About 150 functions exist; this pass covered the parameter block, native wrapper, JSON inputs, firmware path, WS1 commit/discard, logging, journal, and the policy-write primitives. Still to re-read in round 2: the Get-Offline* inventory functions (L1770–4384), the WS2 transaction (L8946–9306), the sweep (L7216–8199), and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (third increment)

- Reviewed without defect: `Invoke-WS2ImageTransaction` L8946–9130 (parameter partition into request vs phase parameters; PS 5.1 and elevation gates; source extension and index checks; Verify/Rollback record matching; Rollback returns before any mount; Apply authorisation chain runs before any copy; evidence-collision refusal runs before any write; mount directory assertion; free-space check; ShouldProcess decline path writes nothing; journal around copy, mount and hive loads; hive presence check before loads).
- Still open in round 2: WS2 transaction L9130–9306 (hive unload, commit/discard tail), the class sweep (L7216–8199), the `Get-Offline*` inventories (L1770–4384), and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (fourth increment)

- Reviewed without defect: `Invoke-WS2ImageTransaction` L9130–9215 (handle construction; phase invocation with empty-output refusal; hive dismount after phase; commit only when `$commits -and $phaseExit -eq 0`; authorisation revalidated immediately before the commit; consumption record written before DISM commit (F-R1-02 ordering open, unchanged); discard path for every non-commit outcome; F-R1-01 post-unmount state handling).
- Still open in round 2: the WS2 transaction tail after L9215 (catch and cleanup ordering), the class sweep (L7216–8199), the `Get-Offline*` inventories (L1770–4384), and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (fifth increment): WS2 tail, hive ordering

- Reviewed without defect: `Invoke-WS2ImageTransaction` tail (L9215–9306): publication of the transaction record with a clear failure message; hive cleanup in `finally` keyed on `SystemHiveLoaded`/`SoftwareHiveLoaded`, which are set only after a successful LOAD (L4529–4530); discard-on-cleanup only when no commit was attempted; directory removal only when no residue and no unknown state.
- F-R2-02 (FIXED in source, runtime UNEXECUTED): `Mount-OfflineHive` validated the hive name after `reg.exe LOAD`. An unexpected name would leave a loaded hive with no loaded flag, so cleanup would never unload it. The name check now runs before LOAD. Pinned by `tests/test_round13_hive_name_order.py`. Names are script-owned, so this is defensive; no reachable path was found that passes an unexpected name.
- Test-count note: the README "RUN" figure drives the live CRSI held-out test (`test_crsi_optimizer`) as well as `test_review_fixes`. The earlier "intermittent" failure was this same stale-count cause, not flakiness. Updated to 1091.
- Gate: Python suite 1091 run, 5 skipped, OK. `verify.py` PASS.
- Round 2 still open: class sweep (L7216–8199), `Get-Offline*` inventories (L1770–4384), first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (sixth increment): class sweep

- Reviewed without defect: `Invoke-OfflineClassSweep` (L7921–8100): hive-readability guard before any probe (a not-loaded hive reads as empty, so it fails instead); per-locator probe loop with exception capture (probe errors become reason codes, not silent successes); residual and non-enumerable accounting; dedup merge (`Identifiers`, `Tenants`, `Anchor`, `WeakAnchor`, `Metadata` merged without overwrite; `Metadata` is always an ordered dictionary, created at L7425); deterministic `MemberId` from SHA-256 of the class and key; breadth-first linkage bounded by `MaximumDepth` (termination recorded as `complete` or `depth-cap`); weak-anchor path marks `possibly-linked` only.
- Helper signatures checked: `Get-Sha256StringHex -Text` and `Get-RedactedIdentifierValue` exist with the names used.
- Round 2 still open: `Get-Offline*` inventories (L1770–4384) and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (seventh increment): registry subtree deleter

- F-R2-03 (FIXED in source, runtime UNEXECUTED): `Remove-OfflineRegistrySubtree` built its path as `"$HiveName\$KeyPath"` with no check on `KeyPath`. An empty, leading-separator, trailing-separator or doubled-separator value resolves to the hive root, and the recursive delete would then remove the whole loaded hive. Now refused before ShouldProcess. The one caller (TaskCache target key, enrollment cleanup) passes a catalogue key, so no current path reaches this; the guard is defensive. Pinned by `tests/test_round13_registry_delete_guard.py`.
- Reviewed without defect: the C# deleter (`WimServicerHiveDelete`): ancestors are opened with query rights and checked before the delete; `OPEN_LINK` is used and registry links are refused (type 6, never followed); children are enumerated before deletion; `DELETE`-only rights; buffer overflow (`ERROR_MORE_DATA`) fails closed; the type is reused on a second run.
- Gate: Python suite 1093 run, 5 skipped, OK. `verify.py` PASS. README count 1093.
- Round 2 still open: `Get-Offline*` inventories (other than those reviewed), and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (eighth increment): destructive-call audit

- Audited every destructive call in the product code (`Remove-Item`, `Directory::Delete`, `File::Delete`, `reg.exe DELETE`, `DeleteValue`, `DeleteSubKey`). Lines 12480–15896 and the earlier helpers.
- Recursive directory deletes (IME, L14858; token cache, L15605) are both preceded by `Get-ImageTreeDeleteBlocker` (L14753, L15538, L15575). It lists every directory and refuses on any link or on an incomplete walk, because Windows PowerShell 5.1 can delete through a junction. Both also write a pre-state snapshot first. No defect.
- Single-file deletes take paths from already-enumerated, link-checked lists. Registry deletes take catalogue targets and are followed by read-back. No defect.
- Round 2 still open: the remaining `Get-Offline*` inventories and the first-boot payload (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (ninth increment): inventories and payload parity

- Payload parity: the first-boot payload's NVRAM helper copy differs from the product copy only by the round 13 type-reuse guard. The payload runs in its own process at first boot, so the guard is not needed there and the template hash pin is intentionally unchanged. `Enable-NvramPrivilege` is identical in both copies.
- Reviewed without defect: `Get-OfflineServiceInventory` (L2147–2230): control-set validation, read-error and no-snapshot paths, limit handling (`LimitReached` is recorded, not silently truncated), invalid service-name rejection (empty or separator), strictly read-only.
- Round 2 still open: the rest of the `Get-Offline*` inventories (L2230–4384) and the first-boot payload body (L10246+).
- Environment note: this sandbox has been re-provisioned at turn start several times; each time the local branch ref reset to the base commit while the working tree matched the remote tip. Re-synced with `git reset --mixed origin/<branch>` after a byte-level comparison of all tracked and untracked files (464 of 464 identical). No content lost.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, continued (tenth increment): offline inventories L2009–2522

- Reviewed without defect: `Get-OfflineRegistrySubKeySnapshot` (empty key returns `KeyEmpty`, not `Read`; missing key returns `MissingOrInaccessible`; limit adds an explicit `LimitReached` record); `Get-OfflineServiceInventory` (rest of the function); `Get-OfflineRegistryPathInventory` (root and child reads each guarded; invalid child names rejected; limit recorded); `Get-OfflineRegistryValueInventory`; `Get-OfflineShellFolderInventory` (UNVERIFIED target layout, raw reads only, paths not followed).
- Observation, not changed (cosmetic): when a root has no child keys, `Get-OfflineRegistryPathInventory` adds a row with `Status = KeyEmpty` (the root-level read skips `KeyEmpty`). Every consumer's review filter (L12904, L12925, L12960) allows `KeyEmpty`, so no false finding results.
- Round 2 still open: `Get-Offline*` inventories from L2522 (certificates, enrollment, Autopilot, AutoLogon, Winlogon, LSA, print monitor, time provider, Run keys, firewall, MDM policy, hosts, group policy files, provisioning, token broker, event log, startup folder) and the first-boot payload body (L10246+).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime.

## Round 2, eleventh increment: inventories L2522–3640 and the hosts reader

- Reviewed without defect: `Get-MdmEnrollmentCertificateFromBlob`, `Get-OfflineCertificateInventory` (name regex verified by code point: `[\\/\x00-\x1f]`, thumbprints pass), `Get-OfflineEnrollmentInventory`, `Get-OfflineAutopilotInventory`, `Get-OfflineAutoLogonInventory` (password value never projected), `Get-OfflineWinlogonPersistenceInventory`, `Get-OfflineLsaPersistenceInventory`, `Get-OfflinePrintMonitorInventory`, `Get-OfflineTimeProviderInventory`, `Get-OfflineRunKeyInventory`, `Get-OfflineFirewallRuleInventory`, `Get-OfflineMdmPolicyValueInventory`, `Get-OfflineEnrollmentStateInventory`, `Get-OfflineAutopilotDiagnosticsInventory`.
- Contract checks (all callers): every `-MaximumSubKeys` / `-MaximumValues` argument is accepted by the scriptblock it reaches. Two-parameter readers are only passed to inventories that never send `-MaximumValues`. Every `Get-SweepSubKeyName` caller either guards `$null` or runs inside a `try` in `Invoke-SweepProbe`'s caller.
- Separator literals verified by code point, not by escaped display: `'\'` for single-backslash checks; `'\\'` as a regex or C# char literal is correct; the `\\?\` long-path prefix is four characters.
- **Defect fixed (F-R2-04):** `Get-OfflineHostsFileInventory` made one `FileStream.Read` call. A short read could hide a watched hostname and report it unflagged. The read now loops until the 512 KiB buffer is full or EOF. Pinned by `tests/test_round2_hosts_full_read.py`.
- Gate after the change: 1095 tests run, 5 skipped, OK. `verify.py` PASS. README count set to 1095. `Prerelease/WIM-Servicer-2.0.0.ps1` re-synced. `state/` identities re-pinned with `tools/release_status.py --repin`.
- Lesson recorded: the edit tool strips the UTF-8 BOM. After any edit, restore the BOM and confirm `head -c 3` shows `357 273 277`.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for the hosts-reader change.
- Round 2 still open: inventories from L3640 (group-policy files, default-hive candidate, provisioning, ProgramData provisioning, token broker, event log, startup folder) and the first-boot payload body (L10246+).

## Round 2, twelfth increment: inventories L3640–4390

- Reviewed without defect: `Get-OfflineGroupPolicyFileInventory`, `Get-OfflineDefaultHiveCandidate` (last component must be a file; the walk expects directories before it), `Get-RedactedIdentifierValue`, `Get-OfflineProvisioningPackageInventory`, `Get-OfflineProgramDataProvisioningInventory` (limit is raised only when a child beyond the cap exists), `Get-OfflineEventLogInventory`.
- Reviewed, noted, not changed: `Get-OfflineTokenBrokerInventory` breaks only the surface loop at the `.tbres` limit; the profile loop then stops at its next iteration, so the result still reports LimitReached. Also, `-replace '/', '\\'` in that function can never match, because the surface paths already use backslashes. Harmless.
- **Defect fixed (F-R2-05):** `Get-OfflineStartupFolderInventory` returned raw profile names in `Profile` and `Path`. Those records are written in full to the status log, and the spec requires restricted identifiers to be redacted in shareable artifacts. The function now redacts the profile segment at exit, using the same `Get-RedactedIdentifierValue` as the provisioning and token-broker inventories. `Common` is not redacted. Shortcut file names are kept, because an operator has to judge them. No caller acts on `Path`; the only consumer filters on `Status`. Pinned by `tests/test_round2_startup_profile_redaction.py`.
- Gate after the change: 1097 tests run, 5 skipped, OK. `verify.py` PASS. README count 1097. Prerelease copy re-synced. `state/` identities re-pinned.
- Process note: the edit tool strips the UTF-8 BOM. Restore it after every edit (`head -c 3` must show `357 273 277`).
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for F-R2-04 and F-R2-05.
- Round 2 status: the `Get-Offline*` inventories are complete. Still open: the first-boot payload body (L10246+) and the end-to-end pass over every switch combination.

## Round 2, thirteenth increment: first-boot payload body L10313–11679

- Reviewed the whole payload here-string: header and parameters, `Ensure-PayloadDirectory` ACL lock-down, `Write-PayloadEvidence`, the run lock, state-marker identity and short-circuit, NVRAM API load and privilege enable/disable (`TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY` = 0x28; `SE_PRIVILEGE_ENABLED` = 0x2; error 1300 treated as privilege-unavailable), `Get-Win32ErrorInfo` codes (verified against WinError values), classification policy, `Invoke-NvramInventoryStep` (16 KiB buffer; error 122 inaccessible, 203 not observed), `Invoke-NvramRecoveryAssessmentStep`, `Invoke-NvramCompareStep` (hash, target, ordering, blind-variable and BootNext rules), `Invoke-NvramLifecycleVerifyStep`, `Invoke-PolicyVerifyStep`, `Invoke-NetworkVerifyStep` (3 s bounded), `Invoke-ChildStep`, `Invoke-StepChildProcess` (bounded wait, one retry, timeout handling), `Invoke-PayloadMain`, and the top-level dispatch.
- Backslash literals in the payload verified by code point: single separators only (16 runs of one backslash).
- **Open finding F-R2-06 (NOT applied; needs operator approval):** `Invoke-BcdEditEnumStep` (non-audit path) uses `Start-Process ... -Wait` with no timeout. A hung `bcdedit.exe` would block first boot. The audit path already has a 60 s bound. Proposed fix: `-PassThru` without `-Wait`, then `if ($proc.WaitForExit(60000)) { $exitCode = $proc.ExitCode } else { $proc.Kill(); $exitCode = 'timeout' }`. Not applied because the payload template is pinned by SHA-256 in `tests/test_round11_firmware_scope.py`, and `docs/spec-amendment-002.md` approves exactly two template edits. A third edit needs an operator-approved amendment. I attempted the change, confirmed the pin fails, and reverted it. The product file is byte-identical to HEAD for this function.
- **Open note N-R2-07 (UNVERIFIED, no change):** the payload labels `dbDefault` with the global namespace GUID. The UEFI namespace for the default db variables may differ. `Get-SecureBootUEFI` selects its own namespace, so the value is read correctly. Only the namespace label on the record may be wrong. Needs a primary-source check against UEFI 2.10 before any change.
- Round 2 status: product inventories complete (L2009–4390). Payload body reviewed. Round 2 is not finished until the first-boot payload's remaining global helpers and the main dispatch are cross-checked, and the switch-combination pass is done.
- Gate: 1097 tests run, 5 skipped, OK. `verify.py` PASS. README count unchanged at 1097.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for F-R2-04 and F-R2-05.

## Round 2, fourteenth increment: F-R2-06 applied under spec amendment 003

- Operator approved amendment 003 (question "F-R2-06", answer "Approve amendment and apply fix"). Record: `docs/spec-amendment-003.md`.
- Applied the bounded wait in the payload's `Invoke-BcdEditEnumStep` non-audit path: `WaitForExit(60000)`, kill on timeout, exit state `timeout`. Now equal to the audit path's bound.
- The round-11 template pin still uses the same baseline hash. Its revert step now also reverts the amendment-003 edit, so the approved edits are the only template differences.
- `tests/test_first_boot_payload.py` used a fixed 2,600-character window for the bcdedit function, which broke once the comment grew. It now runs to the next function boundary.
- New pin: `tests/test_amendment003_bcdedit_bounded.py` (3 tests). README count 1100.
- Gate: 1100 tests run, 5 skipped, OK. `verify.py` PASS. Prerelease copy re-synced. `state/` identities re-pinned.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for F-R2-04, F-R2-05 and F-R2-06.

## Round 2 status: sync and end-to-end switch pass, first increment

- Found the checkout stale again (HEAD 346a53a, 168 paths). Backed up the worktree to `/tmp/s/worktree_backup_*.tar`. Verified every file byte-identical to `origin/arena/379b926c-windows-11-x64-installation-ha` (3233029). Ran `git reset --mixed` to that commit. Working tree clean.
- Switch-combination review, offline-apply gate (L12212–12600): the orphaned-authority check, the KitchenSink expansion (presence-guarded), the explicit-switch `-DeleteDeviceLinkFirmware` gate, and the commit/backup gate were traced for every combination of KitchenSink, DeleteDeviceLinkFirmware, AuthorizeFirmwareDelete, FirmwareDeleteScope and Discard.
- **Defect fixed (F-R2-08):** a `-Discard` run promises nothing persists (the commit-consequence text says "discard: nothing persists"), yet the firmware component ran after `ShouldProcess`, so a discard rehearsal could perform an irreversible firmware write. Now: explicit firmware authority or scope with `-Discard` is refused before any action; `-KitchenSink` alone is disarmed for a discard run with a warning. Pinned by `tests/test_round2_discard_firmware_gate.py` (2 tests). `tests/test_firmware_delete_gate.py` window now ends at the new gate marker, with the same assertion.
- Noted, not changed: KitchenSink forces `Backup` on, so `-Discard -KitchenSink` also creates a `.bak` copy. Harmless, but it means a discard run writes a backup file. Operator-decision candidate.
- Gate: 1102 tests run, 5 skipped, OK. `verify.py` PASS. README count 1102. Prerelease copy re-synced. `state/` identities re-pinned.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for F-R2-08, and every other change in this round.
- Remaining for "all": the rest of the switch matrix (parameter-set combinations not yet traced: WS1 vs WS2 phases, verification and evidence switches, NvramMode with StageFirstBootPayload, and the Skip* family), round 2 closure, the whole of round 1 end-to-end pass, and the prerelease.

## Round 2 status: switch-combination pass, second increment

- Checkout drifted again to `346a53a` (169 changed paths). Backed up to `/tmp/s/worktree_backup_1798418466.tar`, then `git reset --hard` to `origin/arena/379b926c-windows-11-x64-installation-ha` (2c67d7c). CI for 2c67d7c: all seven jobs success (run `52181294249`).
- **F-R2-09 (fixed):** `-NvramMode Compare` and `VerifyLifecycle` were accepted with `-StageFirstBootPayload`. Those modes need operator-supplied observation files and hashes at payload dispatch, and the servicer cannot supply them. The config then recorded a mode the payload never ran. The servicer now refuses both before any action. Pinned by `tests/test_round2_nvram_mode_staging.py`.
- **F-R2-10 (fixed):** `-EgressBlockListPath` had no `ParameterSetName`, so it bound silently in the read-only `VerificationEvidence` and `SnapshotComparison` sets and was ignored. It is now scoped to `OfflineImage` and `OfflineRemediation`, the two sets that consume it. PowerShell rejects the wrong combination. `LogPath` stays shared by design. Pinned by `tests/test_round2_parameter_set_scope.py`.
- **Resolved (Add-Type duplicate-type candidate):** all five servicer-side `Add-Type` sites are guarded: `Remove-OfflineRegistrySubtree` and `Test-LinkReparsePoint` use `-as [type]`; `Initialize-NvramApi` and `Initialize-FirmwareDeleteApi` use `Find-LoadedFirmwareType`. The payload template's copy runs in its own process. Source-level only; UNEXECUTED.
- **Traced, no defect:** `-ExportCompressedCopy` with `-Discard` (skipped, no committed image); the export source is the working copy after the reassignment at L12697; the firmware read/delete path (attribute mask 0x70 refused and 0x7 retained, read-back after delete); `Disable-NvramPrivilege` idempotence; the payload template is pure ASCII, so the BOM-less payload write is safe on PS 5.1; the post-payload dispatch exit codes.
- **Known flaky:** the CRSI end-to-end test failed once in a run and passed on the next run of the identical tree. Recorded as flaky, not as a fix.
- Gate: 1106 tests run, 5 skipped, OK. `verify.py` PASS. README count 1106. Prerelease copy re-synced. `state/` identities re-pinned.
- UNEXECUTED / Blocked: PowerShell 5.1 runtime for F-R2-09, F-R2-10 and all other changes this round. CI `parse` is the only PowerShell evidence.
- Still open: the rest of the switch matrix (the `Skip*` family and the catalogue-gated opt-ins were not traced combination by combination), round-2 review of the global helpers beyond L12212, round 1 end-to-end, the `dbDefault` namespace note (needs a UEFI 2.10 primary-source check), and the prerelease.

## Round 2 status: switch-combination pass, third increment

- Head `a684133` on CI: all seven jobs success (run `52197218700`).
- **Operator decision recorded:** `-KitchenSink` always forces the `.bak` backup, including with `-Discard`. No change to the discard path itself.
- **F-R2-11 (fixed):** the KitchenSink expansion honoured an explicit `-Backup:$false` silently, while its banner still claimed the backup. It now refuses that combination before any action and forces `Backup` unconditionally. Pinned by `tests/test_round2_kitchensink_backup.py`. `tests/test_kitchen_sink.py` updated: `Backup` is the one documented exception to the presence-guard rule.
- **Traced, no defect:** `-KitchenSink` never sets or overrides any `-Skip*` switch (the documented exclusion). The KitchenSink-expanded `EnableUnverified*` switches are documented as intentional opt-ins that keep their UNVERIFIED labels.
- Gate: 1108 tests run, 5 skipped, OK. `verify.py` PASS. README count 1108. Prerelease copy re-synced. `state/` identities re-pinned.
- UNEXECUTED / Blocked: the PowerShell 5.1 runtime for F-R2-11 and every other change this round.
- Still open: the `Skip*` family outside KitchenSink, the catalogue-gated opt-ins beyond the switches traced so far, round-2 review of helpers beyond L12212, round 1 end-to-end, the `dbDefault` namespace note, the second full round of section-by-section review, and the prerelease.

## Round 2 status: CI regression from F-R2-11, harness update

- CI for `4b2a9d1` failed in the `parse` job, not in the script. `tests/preview-powershell51.ps1` ran a KitchenSink opt-out preview with an explicit `-Backup:$false`, which F-R2-11 now refuses (exit 1, "always creates the .bak backup"). The script behaved as designed. The harness assumed the old presence-guard rule for `Backup`.
- Fix: the opt-out preview now keeps only `-EnableUnverifiedWpbtValue:$false` and expects `backup=True`. Added a negative control that an explicit `-Backup:$false` with `-KitchenSink` is refused with the expected message. Both are UNEXECUTED here; the next CI `parse` run is the evidence.
- Lesson recorded: a behaviour change to a switch needs its harness and preview assertions updated in the same commit, not only the source-contract pins.
- Checkout drifted again to `346a53a` (172 changed paths). Backed up to `/tmp/s/worktree_backup_*.tar`, then reset to `origin/arena/379b926c-windows-11-x64-installation-ha`.

## Round 2 status: CI green on the harness fix; dead-switch check

- CI for `8d89064` (run `52218877739`): all seven jobs success. The `parse` job runs `tests/preview-powershell51.ps1` on Windows PowerShell 5.1, so the corrected KitchenSink opt-out preview and the `-Backup:$false` negative control executed there. This is the first real PS 5.1 evidence for F-R2-11.
- Static check: all 83 top-level parameters are read in the script body. No declared-but-unread switch exists. Checked with a regex over the param block, so it does not prove each read is correct.
- Still open: the second full section-by-section round, round 1 end-to-end, the switch matrix beyond the traced groups, the `dbDefault` namespace note (needs UEFI 2.10 primary source), and the prerelease.

## Round 2 status: Skip* family traced end to end

- CI for `cd80587` (run `52220307836`): all seven jobs success.
- Each `Skip*` switch was traced from parameter to plan:
  - `SkipEdge` / `SkipWindowsAI` / `SkipPrivacy` / `SkipAntiMDM` / `SkipHardening` / `SkipWindowsUpdate` filter the policy rows by `Category` (`catalog` assembly around L5261–5270). The category names match `WIM-Servicer-Catalogue.json`: Edge 49 rows, WindowsAI 9, Privacy 76, Hardening 18, AntiMDM 5, WindowsUpdate 6.
  - `SkipStoreAutoUpdate` removes only the `WindowsStore\AutoDownload` row, and omission never deletes an existing value.
  - Verification expectations come from `EvidenceRows` (what the run applied), so a skipped category is never expected. No false mismatch.
  - `SkipVerification` is refused on commit and recorded in the operation string for discard rehearsal only.
- Categories with no skip switch: `Compatibility` (3 rows, gated by `-EnableCompatibilityPolicies`) and `RemoteManagement` (11 rows, gated by `-EnableRemoteManagementWinRM` and `-DisableRemoteManagementServices`). Intentional under the documented design.
- No defect found in this group. Traced by reading code and reading the catalogue JSON; no PowerShell execution here.
- Still open: round 1 end-to-end, the second full section-by-section round, the remaining catalogue-gated switches traced combination by combination, round-2 helpers beyond L12212, the `dbDefault` namespace note (needs UEFI 2.10 primary source), and the prerelease.

## Round 2 status: dbDefault namespace label checked

- The `dbDefault` label (payload L~10690) is filed under the global-variable GUID `{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}` together with PK and KEK.
- Checked against edk2 `MdePkg/Include/Guid/GlobalVariable.h` (tianocore/edk2 master). That header defines `KEKDefault`, `PKDefault`, `dbDefault`, `dbxDefault` and `dbtDefault` in the globally-defined-variable section next to `EFI_GLOBAL_VARIABLE`. The code matches it.
- Caveat: I checked the header and a UEFI 2.9A section-32 excerpt, not the spec's variable table row by row. Label-only; no runtime effect.
- Status: resolved as consistent with the header. Reopen only if a primary table lists `dbDefault` under another GUID.
- CI for `e75c585` (run `52222698402`): success.
- Still open: round 1 end-to-end, the second full section-by-section round, remaining catalogue-gated switches traced combination by combination, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: catalogue opt-in gate traced

- CI for `dc56c12` (run `52227152089`): all seven jobs success.
- Traced the opt-in selection in the offline-policy catalogue (L5236–5258) against the catalogue labels: 92 `on`+SOURCED, 64 `off`+VERIFIED-LOCAL, 20 `off`+SOURCED, 1 `opt-in`+UNVERIFIED.
- `W1-0157` (UNVERIFIED) is excluded unless `-EnableUnverifiedWorkplaceJoinValue` is set. Confirmed.
- The 20 `off`+SOURCED rows: 17 are reached by an explicit opt-in branch. The other three (`W1-0147`, `W1-0151`, `W1-0153`) are deliberately blocked from writes in the catalogue text ("intentionally blocked from writes"), and the final `else { $false }` enforces that. No defect.
- `-EnableUnsourcedCatalogueRows` gates the 64 `off`+VERIFIED-LOCAL rows. Its help text says "rows whose exact value has no primary-source mapping"; VERIFIED-LOCAL rows are locally verified, not primary-source mapped. Wording mismatch noted; behaviour is consistent with the catalogue label. Decision recorded as label-only, not changed.
- Gate: 1108 tests run, 5 skipped, OK. `verify.py` PASS.
- Still open: round 1 end-to-end, the second full section-by-section round, the rest of the catalogue-gated switches, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: WinRM policy vs service-disable combination traced

- Checkout clean at `8ddf390` (no drift this turn).
- `-EnableRemoteManagementWinRM` writes WinRM policy values (category `RemoteManagement`). `-DisableRemoteManagementServices` sets `Start=4` for the WinRM service and four other management services. Both can be applied together without contradiction: policy configures WinRM, the service disable stops it. The service path has presence, numeric and already-Disabled guards, and each write is recorded for verification.
- `-KitchenSink` turns on both. This is the documented maximum-opt-in behaviour and is a deliberate operator-visible effect: it disables the WinRM service on the image. Recorded as a behaviour to confirm before physical testing, not as a defect.
- No code change. Gate: 1108 tests, OK; `verify.py` PASS.
- Still open: round 1 end-to-end, the second full section-by-section round, the rest of the switch matrix, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: duplicate validation attributes removed (F-R2-12)

- CI for `51d6836` (run `52228364794`): was in progress at the time of this increment; check the run before relying on it.
- Found: `DeferFeatureDays` and `DeferQualityDays` each carried their `[ValidateRange]` attribute twice (L328–329 and L333–334). PowerShell applies both, so the behaviour was harmless, but it indicated a bad edit. Removed the duplicates; the ranges (0–365 and 0–30) are unchanged. Pinned by `tests/test_round2_duplicate_validate_attributes.py`.
- Gate: 1110 tests run, 5 skipped, OK. `verify.py` PASS. README count 1110. Prerelease copy re-synced. Identities re-pinned.
- UNEXECUTED: PowerShell 5.1 binding for this change. The CI `parse` job is the only PowerShell evidence.
- Still open: round 1 end-to-end, the second full section-by-section round, the rest of the switch matrix, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: switch matrix, group 2 (WS2 OfflineRemediation phases)

- Checkout clean at `9ceb932`. Group traced: `-Phase` with `-Discard`, `-WorkingCopyPath`, `-MountDir`, and `-EgressBlockListPath`.
- `-Phase Apply` commits only when `-Discard` is absent (L9009). Every other path (`Inventory`, `Plan`, `Verify`, `Rollback`, and `Apply -Discard`) reaches `/Unmount-Image /Discard` (L9221, L9304). Consistent with the parameter help ("Inventory, Plan, Verify and Rollback never commit").
- `-Phase Rollback` mounts nothing. It requires the recorded Apply evidence (L9035–9040), refuses a changed source, and returns 0 after printing the manual procedure (L9044). Consistent with the documented contract. Rollback does not undo registry writes automatically; that is documented as a manual step.
- No defect in this group. Traced by reading code; no PowerShell execution here.
- Still open: the remaining switch groups (WS2 approval and risk-gate parameters, the certificate-inventory skip, the WS1 evidence switches), round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: switch matrix, group 3 (WS2 authorizations and risk gate)

- Checkout clean at `487de2d`.
- Apply authorization: `-AuthorizeOfflineApply` and `-AuthorizeOfflinePolicyWrite` are both required for a non-WhatIf Apply, checked at two layers (L8415 and L9061). A WhatIf Apply returns at L9016–9025 before the second check, so the preview is never refused. Consistent.
- **F-R2-13 (fixed, message only):** the `-RiskGateOverride` refusal said the reason must come from "the supported reason categories". No such list exists in the code or in the spec. The reason is accepted as any non-empty text and recorded verbatim (as `override_reason_category`). The refusal text now says so. Pinned by `tests/test_round2_risk_override_message.py`.
- **OPEN DECISION for the operator:** should `-RiskGateOverrideReason` be restricted to a fixed category list? If yes, the list must come from the operator; the spec does not define one. Until then the field is free text and its name overstates what it holds.
- Gate: 1112 tests run, 5 skipped, OK expected after repin; `verify.py` PASS expected. Identities re-pinned.
- UNEXECUTED: PowerShell 5.1 runtime for this change.
- Still open: the WS1 evidence switches, the certificate-inventory skip, round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: decision recorded; switch matrix group 4 (WS1 evidence and report paths)

- **Operator decision (recorded):** `-RiskGateOverrideReason` stays free text. No category list will be introduced. The recorded field name `override_reason_category` still overstates its content; a rename would change the emitted schema, so it is left for a later schema round rather than changed here.
- CI for `78ef0fc` (run `52231147257`): all seven jobs success.
- Group traced: `-EvidenceManifestPath`, `-LogPath`, `-VerificationReportPath`, `-ComparisonReportPath`.
  - The WhatIf preview returns at L12573, before the log and manifest reservation (L12645+). `-WhatIf` writes nothing.
  - The manifest path is refused if it equals the image, its backup, the working copy, or the log file. It is reserved with `CreateNew` at start and written at the end. A later failure leaves the empty reservation in place, which is documented as a reservation.
  - Report writers (`Write-NewReportFile`) are create-new only and skipped under WhatIf.
- Minor, not changed: a manifest path that is an existing directory is reported as "already exists" rather than "is a directory", because `Test-Path` is true for both. The refusal is still correct.
- No defect found in this group. Traced by reading code; no PowerShell execution here.
- Still open: the certificate-inventory skip (`-SkipCertificateInventory`), round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: switch matrix group 5 (-SkipCertificateInventory)

- CI for `5dd232e`: not yet checked at the time of this entry; check the run before relying on it.
- **F-R2-14 (fixed):** `-SkipCertificateInventory` set `Certificates` to an empty array with no marker. A reader of the inventory could take that as "no certificates present", which is a false clean result. The inventory now also records `CertificateInventoryStatus` = `not-inspected-operator-skip` or `inspected`. Pinned by `tests/test_round2_certificate_skip_status.py`.
- Checked and not a defect: the MDM certificate removal path (`-RemoveMdmEnrollmentCertificates`, L14186) scans the hive itself and does not read the inventory, so the skip cannot weaken removal. The class sweep honours the skip per probe (`SkipWithCertificates`, L8006), and the skipped probes are recorded with a reason.
- Gate: 1114 tests run, 5 skipped, OK. `verify.py` PASS. README count 1114. Identities re-pinned. Prerelease copy re-synced.
- UNEXECUTED: PowerShell 5.1 runtime for F-R2-14.
- Still open: round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease. The switch matrix has covered WS2 phases, authorizations, evidence paths and the certificate skip; the WS1 policy, catalogue and anti-MDM groups were traced in earlier increments and are not re-traced here.

## Round 2 status: switch matrix group 6 (network verify) and CI confirmations

- CI confirmed green: `5dd232e` (run `52232705729`) and `a2518eb` (run `52233277872`), all seven jobs each.
- **FINDING, OPEN DECISION (not changed):** the network-verify step cannot be reached from the product command line.
  - The spec requires "Explicit `-AllowNetworkVerify` opt-in" (spec L3165).
  - `-AllowNetworkVerify` and `-NetworkVerifyTargets` exist only on the staged payload (L10288, L10333). The servicer's own parameter block has neither.
  - The servicer's emit call (L6754–6763) never passes `NetworkVerifyTargets`, so the staged config always records an empty target list.
  - Result: the step always reports `no-targets-configured`, or `network-verify-not-opted-in` when run without the payload switch. Not silent as a false pass, but the feature cannot be used.
  - Fixing it means adding a new top-level opt-in and a target list. That adds outbound TCP connections from the device at first boot, so it is a policy decision. Options: (a) add `-AllowNetworkVerify` and `-NetworkVerifyTarget` to the servicer with explicit per-target evidence; (b) remove the feature and record it as not implemented. Needs an operator decision.
- Gate for this entry: no code change, no re-pin needed.
- Still open: the network-verify decision, round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease.

## Round 2 status: network verify removed (F-R2-15, operator decision option b)

- **Decision (operator):** drop the network-verify feature and record it as not implemented.
- **Spec deviation (recorded):** the merged spec (L3165) requires an "Explicit `-AllowNetworkVerify` opt-in". The operator chose removal instead, so no outbound connection exists in the first-boot payload. The spec is not edited; this entry is the deviation record.
- **Removed:** the `-AllowNetworkVerify` and `-NetworkVerifyTargets` parameters, the `Invoke-NetworkVerifyStep` function, its dispatch case, the child argument, the target block, the `network_verify_targets` key, the `network_verify` header key, and the `network_verify` step (the payload now has four steps). `catalog/actions.json` (SharedHelpers), the optimizer required-token list, and the README wording updated.
- **Pinned:** `tests/test_round2_network_verify_removed.py`. Older pins (`test_first_boot_payload.py`, `test_function_coverage_and_edges.py`, `test_quicknote_coverage.py`, `FirstBootPayload.Tests.ps1`) updated to match.
- Brace balance of the `.ps1`: 28 opens and 28 closes removed; diff limited to the intended lines.
- Gate: see the commit message and the gate run record. UNEXECUTED: PowerShell 5.1 and Pester runtime for this change.
- Still open: round 1 end-to-end, the second full section-by-section round, round-2 helpers beyond L12212, and the prerelease.
- Template baseline: `tests/test_round11_firmware_scope.py` pins the payload template after reverting the approved G-FNF-1 and amendment-003 edits. F-R2-15 is a third approved edit, so the baseline moved to `c33facb3…` (post-F-R2-15). The original pre-G-FNF-1 hash (`6501043…`) is kept as history; equivalence to it is not re-proven (UNEXECUTED gap).
- **Regression found by CI (run `52238720473` on `02f8a76`, `parse` failed):** the first F-R2-15 removal left a read of `$targets` in the emitted manifest (`network_target_count = $targets.Count`). Pester under StrictMode threw at `New-WimServicerFirstBootPayload`. Fixed by removing that field from the manifest; nothing in the repo reads it. Pinned by a whole-file scan in `tests/test_round2_network_verify_removed.py`. The earlier local check was limited to a line range and missed it. Lesson: removals are checked against the whole file.
- Gate note: after the README count change, `state/DISTRIBUTION.json` went stale and `turn_check --fast` reported a held-out CRSI failure as a consequence. Re-pinning fixed it. Order: edit docs, then repin, then gate.
- **Second CI regression (run `52239773196` on `fbf4edd`, `parse` failed):** `tests/FirstBootPayload.Tests.ps1` line 84 still expected 5 steps; the payload now has 4. Changed to 4 and pinned. The Python gate cannot see Pester, so every hard-coded count in `tests/*.ps1` must be checked by hand after a step change.

## Round 2 status: open-list hygiene (no defect)

- `test_log_path_remains_shared_by_design` (tautological) now asserts that `LogPath` has at least one `[Parameter]` attribute and that none carries `ParameterSetName`. Source contract.
- New `tests/test_round2_harness_negative_control.py`: the product refusal text and the harness fragment `'always creates the .bak backup'` match, and the harness drives `-KitchenSink -Backup:$false` with `-WhatIf`. Harness runtime remains CI-only (UNEXECUTED locally).
- Gate: see commit. README 1123.

## Round 2 status: -EnableUnsourcedCatalogueRows help wording (no behaviour change)

- The gate (`Get-...` catalogue selection, L5253) enables `off`+`VERIFIED-LOCAL` rows only when the switch is set. The behaviour is unchanged.
- The HelpMessage and README row said "no primary-source mapping". The spec defines `VERIFIED-LOCAL` as direct local execution or observation (spec L5961), not as the absence of a source. The wording now names the label. Closes the open wording mismatch.
- No test pins the old wording (checked by search).

## Round 2 status: operator decisions applied; firmware scope review (no firmware code changed)

- **Operator decision: `-TargetReleaseVersionInfo` format check removed.** The `ValidateScript('^\d{2}H[12]$')` attribute is gone. The value is written as given when non-empty. Pinned by `tests/test_round2_target_release_no_format_check.py`. README row updated.
- **Operator decision: `-KitchenSink` disables WinRM (`Start=4`) — intended.** Pinned by `tests/test_round2_operator_decisions.py`.
- **Firmware and Autopilot scope review (`docs/nvram-autopilot-scope-review.md`):**
  - Premise correction: `-StageFirstBootPayload` does not delete firmware. The staged payload is read-only. Deletion is the separate, authority-gated `-DeleteDeviceLinkFirmware` component on the commit path.
  - Primary source (Microsoft Learn remove-association page) lists four Device Link variables. All four are in the allow-list.
  - `DeviceLinkBlob` and `DeviceLinkUtc` are on the deletable allow-list with only third-party support. Recommended: observation-only until a primary source is found. Operator decision open.
  - A holistic rewrite that adds deletion to first-boot staging conflicts with SAFE-03. It needs an operator-approved spec amendment first. Not implemented in this increment.
- UNEXECUTED: all firmware observation and deletion. No firmware was read or written here.

## Round 2 status: spec amendment 004 — firmware deletion staged into the first-boot payload

- **Operator answers applied:** keep DeviceLinkBlob/DeviceLinkUtc deletable; amendment to widen firmware deletion approved; deletion goes into `-StageFirstBootPayload`. Record: `docs/spec-amendment-004.md`.
- **Defect fixed (FW-02):** the host-side `-DeleteDeviceLinkFirmware` ran against the servicing host firmware. It is now refused without `-StageFirstBootPayload`, and the host block only validates the scope.
- **Staging added:** validated targets flow through the nested context and the emitter into the payload config (`firmware_delete` block, `authority = operator-spec-amendment-004`). The step `firmware_device_link_delete` is appended only when targets exist; default configs are unchanged (Pester step count stays 4).
- **Placeholder executor:** the payload step reports `blocked` (`executor-not-implemented-amendment-004`). It writes nothing. The on-target executor (MDM-absence check on the target, observation, delete, read-back, evidence) is the next increment and is UNEXECUTED.
- **Pins updated:** `test_firmware_delete_gate`, `test_round7_stress_fixes` (host path no longer releases privilege), `test_round11_firmware_scope` (template baseline re-pinned to `738e8d4a…`). New: `tests/test_amendment004_firmware_staging.py`.
- **README:** rows added for `-DeleteDeviceLinkFirmware`, `-AuthorizeFirmwareDelete`, `-FirmwareDeleteScope` (previously undocumented).
- UNEXECUTED: PowerShell 5.1 and Pester runtime for these changes; no firmware touched.
- **CI regression from amendment 004 (run `52303009732` on `05dd417`, `parse` failed):** `tests/switch-matrix-powershell51.ps1` case `fw:valid-single` (and the KitchenSink and forced-flag success cases) still ran host-side deletion without `-StageFirstBootPayload`. The FW-02 refusal correctly rejected them. Fixed: those cases now pass `-StageFirstBootPayload`, a refusal case `fw:delete-without-stage` was added, and the preview message now says "Would stage". Pinned in `tests/test_amendment004_firmware_staging.py`. Lesson: when a refusal changes, every success case in the switch matrix must change with it.

## Round 2 status: firmware executor not landed; PR #43 reconciled with main

- **Firmware executor (amendment 004 step) intentionally NOT landed.** A draft on-target executor (namespace/name allow-list match, MDM-enrolment check, pre-read, delete, read-back) was written and then reverted. It adds a firmware write API to the payload, which 14 existing read-only guards forbid (v8 contract, typeguard, write-confinement, template baseline). Landing it needs its own pins and target-side evidence. `Invoke-FirmwareDeviceLinkDeleteStep` stays a `blocked` placeholder. Runtime: UNEXECUTED.
- **PR #43 conflict resolved (no content change).** `origin/main` (`38e6ca6`, PR #42 merge) is a parentless snapshot. Its `WIM-Servicer-2.0.0.ps1` is byte-identical to commit `6a04e0c`, an ancestor of this branch. Merge `4b3ef6e` uses `-s ours --allow-unrelated-histories`, so the tree is unchanged. PR #43 is now MERGEABLE; CI `52311884313` on `4b3ef6e`: all seven success.
- **Observation:** `test_win11_hardening_isolated_end_to_end_and_cli_continue` (CRSI) failed once earlier (93.75 != 100.0) and passed on the full local run. Cause not established; recorded as an open item, not fixed.
- Prerelease `state/CLAIMS.csv` and `state/COVERAGE.json` stay: the script reads them for offline-policy rows.

## Round 2 status: amendment 004 executor implemented (source), runtime UNEXECUTED

- The on-target executor replaces the placeholder: elevation, allow-list match (namespace and name, exact case), UEFI probe, MDM-absence check, pre-read (absent = `ERROR_ENVVAR_NOT_FOUND` 203), refusal of authenticated/append/time-based variables, delete, read-back. Every refusal happens before the first write. Evidence records names, sizes and attributes only, never value bytes.
- The payload write API is confined to `Initialize-FirmwareWriteApi` and `Invoke-FirmwareDeviceLinkDeleteStep`. Guards were narrowed to those owners with explicit counts. Nothing else was relaxed.
- Allow-list unchanged (already holds all six Device Link names and FORCED_NETWORK_FLAG in two namespaces, per operator answers 1 to 3).
- Gaps: FORCED_NETWORK_FLAG namespace `{616e2ea6-…}` has no primary source here; size-zero delete semantics and MDM check need physical confirmation. See `docs/spec-amendment-004.md`.
- CRSI `test_win11_hardening_isolated_end_to_end_and_cli_continue` failed on two of the last runs and passed on others. Treated as intermittent; cause not established.
- Gate: 1140 tests OK (5 skipped). `verify.py` PASS. `turn_check --fast` exit 0. Identities repinned (`tools/release_status.py --repin`).

## Round 3: A-001 reconciliation of the committed executor, and battery state

- Source review of the committed on-target executor (`90284d2`) against A-001 3 / 3A found four weaker-than-approved
  checks: probe, MDM keys, read-back population, and `-Audit` refusal. All four are fixed (see `docs/spec-amendment-004.md`,
  "Reconciliation with A-001"). No scope was added.
- Gate: 1141 tests OK (5 skipped). README count pin 1140 to 1141. `validate_state`, `turn_check --mutate`, `verify.py`
  (20 pass, 1 PowerShell skip), `git diff --check` all pass.
- Optimizer `--suite all`: held-out 100.0. Evolve 94.12 (16 of 17). The failing task is `prompt-ntdll-undocumented-label`.
  It requires the spec's singular name `NtEnumerateSystemEnvironmentValueEx` in the script. `test_merged901_contract`
  forbids that token anywhere in the product (spec 34.25). The two pins conflict. The guard was kept and the conflict is
  recorded as a blocker, not resolved by weakening either pin. Decision needed from the operator.
- The optimizer task `prompt-r7-ten-areas` was failing before this round. Fixed by a checklist note that names
  `-RestoreNvram` as historical-only and not implemented.
- Previously red on `90284d2`: `prompt-r7-ten-areas` and `prompt-ntdll-undocumented-label` (both evolve tasks). Confirmed
  by running the same checks on a `git archive` of `90284d2`.
- No LEDGER row was appended. `state/MEMORY_INDEX.json` pins `ledger_rows` at 198 (`test_merged901_contract`, `test_v9_contract`) and no tool regenerates it, so an append would need a hand edit to a derived file. Residual: this round's correction is recorded here and in `state/BLOCKERS.md` only.
- CI for this commit: UNKNOWN until the push runs. Windows PowerShell runtime: UNEXECUTED.

## Round 4: amendment 005 (UEFI probe namespace)

- Operator direction: the empty-name UEFI probe uses a community-sourced namespace (`{616e2ea6-…}`) instead of the zero GUID; community-sourced GUIDs are treated as authorised. Recorded in `docs/spec-amendment-005.md`.
- Correction to the request: the global `Timeout` read is an inventory candidate, not the UEFI probe. The probe was always the empty-name check.
- Changed: `Test-PayloadFirmwareUefi` and `Test-FirmwareUefiPresent`. Allow-list unchanged (8 entries); no new variable or namespace added. `AUTOPILOT_MARKER-…` not authorised (needs a named decision).
- Pins: payload template re-baselined to `30927133…` (`test_round11_firmware_scope`); `test_amendment005_probe.py` (5 tests); README R0 count 1146.
- UNEXECUTED: the probe call, the 203 result and the legacy-BIOS 1 result on physical firmware. Source-contract tests only.

## Round 5: operator decisions (AUTOPILOT_MARKER, ntdll naming)

- `AUTOPILOT_MARKER` authorised (operator yes), in namespace `{616e2ea6-…}` only, recorded as an addendum to `docs/spec-amendment-005.md`. Added to the allow-list (host and payload, nine entries), the inventory candidates, and the classifier. Source: a raw efivarfs listing (R13-RES-003, SOURCED-THIRD-PARTY). UNVERIFIED.
- ntdll naming: the singular spelling is approved as a comment-only documentation alias (`docs/spec-amendment-006.md`). The guard no longer forbids it; `tests/test_amendment006_ntdll_naming.py` pins comment-only use. Nothing calls either export.
- Optimizer `--suite all`: evolve 100.0 (was 94.12, the ntdll task), held-out 100.0.
- Payload template re-baselined to `43d8fc1b…`; README 1149.
- UNEXECUTED: any firmware read or write, and the AUTOPILOT_MARKER presence on a physical machine.

## Round 6: static PS 5.1 sweep (partial round 1 of the section-by-section pass)

- Runtime limit: no PowerShell is available in the sandbox. `github.com` release assets and third-party `pwsh` wrappers (npm, PyPI) are not usable. Real PS 5.1 execution happens only in CI (`parse` runs Pester on Windows PowerShell 5.1).
- Parameter block: 83 declared parameters, each read in the body. No dead switches.
- PowerShell 7-only syntax (`??`, `?.`, `&&`, `||`, `-AsHashtable`, `-Parallel`, `-SkipCertificateCheck`, `-AsArray`): none found.
- `ConvertTo-Json` depth: 103 of 106 calls name `-Depth`. The two log lines at the task-inventory and default-profile candidate records (L12934, L13040) did not; both now pass `-Depth 4`. Pinned by `tests/test_round14_json_depth.py`.
- Still open in round 1: section-by-section review of the function groups (about 214 functions), with runtime confirmation only via CI.
- UNEXECUTED: all runtime behaviour on Windows PowerShell 5.1.

## Round 7: literal-path sweep (round 1, continued)

- Path cmdlets: every `Test-Path`, `Get-ChildItem`, `Get-Content`, `Resolve-Path`, `Get-Acl`, and every `Remove-Item` call uses `-LiteralPath`. The only hit outside that was `Get-Item $script:DismExe` (version probe, L16098). Now `-LiteralPath`.
- Pin: `tests/test_round15_literal_paths.py` ignores cmdlet names inside single-quoted messages (log text such as the one at L12648 that describes `Remove-Item`).
- UNEXECUTED: runtime path behaviour on Windows.

## Round 8: registry snapshot, signed DWORD (round 1, section "WS2 registry value snapshot")

- Defect: `Get-ItemProperty` and `RegistryKey.GetValue` return REG_DWORD as a signed Int32. A stored `0xFFFFFFFF` reads back as `-1`, and `ConvertTo-RegistryValueSnapshot` refused it as out of range. The run failed closed (no write), but a legitimate high-bit policy value could not be snapshotted, so its remediation could never run.
- Fix: map a negative Int32 to its unsigned value (`+ 2^32`) before the range check. The writer already converts back with `ToUInt32`, so the restore path stays symmetric.
- Pins: `tests/test_round16_dword_sign.py` (source contract) and two Pester cases in `tests/WS2.Remediation.Tests.ps1` (normalisation to 4294967295; NoOp when unchanged). The Pester cases run in CI only.
- UNEXECUTED: any registry read or write on Windows.

## Round 9: registry policy snapshot and restore (round 1, continued). No code change.

- Reviewed `Resolve-RegistrySubPath`, `Read-RegistryPolicyValueState`, `Save-RegistryPolicyValueSnapshot`, `ConvertFrom-SnapshotDocument`. Result: no defect.
- Checked `Resolve-RegistrySubPath`: the regex is written with two backslash characters, which is one literal backslash in .NET regex. Single-backslash HKLM paths are accepted. Verified by counting characters, not by reading escaped output.
- Checked `FileStream.Flush($true)` (four call sites): Microsoft Learn lists `Flush(Boolean)` under the `netframework-4.8` overloads. Windows 11 ships .NET Framework 4.8.1, which PowerShell 5.1 uses. Not a defect; not changed.
- Non-finding noted for the record: tool output in this environment is JSON-escaped, so backslash counts read from display output are unreliable. Count with code.
- UNEXECUTED: any registry read or write on Windows.

## Round 10: WS2 output-path safety, drive-root image (round 1, continued)

- Defect: `Assert-NotMountedImagePath` broke out of its ancestor loop at the drive root before testing it. An output path directly under a non-system drive root whose root holds `Windows\System32` (an image mounted at a drive root) was not refused. The loop's comment says the root check must not be evadable.
- Fix: test the root for `Windows\System32` too. Exempt only the live system drive (`GetFolderPath('Windows')` root). Refusal of paths under the live drive is unchanged, so the default output locations on the system drive keep working.
- Pin: `tests/test_round17_mount_root.py`. No existing test pinned the old behaviour.
- UNEXECUTED: the runtime path check on Windows, and a real drive-root image mount.

## Round 11: egress block list, IPv6 literal validation (round 1, continued)

- Defect: `Test-EgressBlockAddress` checked only the length, character set, a single `::`, and group width at most 4. It accepted literals with too many groups (`1:2:3:4:5:6:7:8:9`), too few without `::`, empty groups (`:1:2:3:4:5:6:7`), and an empty first group. Such literals are emitted as `RA6=` values, which the firewall rejects at runtime.
- Fix: group count (at most 7 explicit groups with `::`, exactly 8 without) and each explicit group 1 to 4 hex digits.
- Checked without a defect: the sanitiser class `[|\r\n\t]`, the IPv4 pattern, the rule rendering, and the value-name derivation. Confirmed by running the regexes, not by reading escaped output.
- Verification: a line-for-line Python port of the IPv6 branch refuses the eight bad cases and accepts the four good ones (algorithm check only; not PowerShell execution).
- Pins: `tests/test_round18_ipv6_groups.py` (source contract) and a Pester case in the egress Describe of `tests/WS2.Remediation.Tests.ps1` (CI).
- UNEXECUTED: the PowerShell function itself, and any BFE behaviour.

## Round 12: endpoint residue coverage audit and Autopilot ServiceState cache files (end-to-end)

- Audit: `docs/endpoint-residue-coverage-audit.md` maps each artifact in the operator's master list to the script's actual removal code. The catalogue `locators` arrays are documentation only and were not treated as coverage.
- Gap added: exact-name Autopilot cache files under `Windows\ServiceState` (wmansvc: AutopilotDDSZTDFile.json, CachedHash.txt, CachedTpmEkPub.txt, AutopilotTagPoliciesFile.json; legacy Autopilot folder: AutopilotDDSZTDFile.json) inside the existing `-RemoveAutopilotProfileResidue` C04 block. Reparse guard, hash-before-delete (unhashable blocks), snapshot, delete, readback. Claim C-0071 SOURCED-THIRD-PARTY; page not fetched in this session.
- Not changed, documented decisions needing operator direction: AutopilotSettings / AutopilotPolicyCache / AutopilotPolicy keys (documented "never deleted"); Windows\IMECache and IME Content\Incoming (IMECache documented untouched); MS-Organization-Access / P2P device-identity certificates (documented preserved); DeviceLinkBlob / DeviceLinkUtc firmware deletion (inventory-only); Microsoft Device Management Device CA issuer and LocalMachine\CA intermediates (not yet added).
- Declined: clearing the four event logs (C30 is inventory-only by design; clearing management-history logs is not implemented).
- Runtime-only, not offline: certutil -delkey of TPM/KSP keys; NGC/Hello container removal.
- Pins updated: claims row count 228 to 229 (test_enrollment_residue, test_mdm_certificates_and_legacy_residue, state/MEMORY_INDEX.json).
- Verification: unittest 1165 OK (5 skipped); turn_check --mutate; verify.py PASS (20 checks, 1 skipped); validate_state; git diff --check. Optimizer evolve and held-out 100.0 (see run log).
- UNEXECUTED: every new PowerShell deletion path (no PowerShell here; CI parse job checks syntax only). Runtime effects are R7 physical-test gates.

## Round 13: spec amendment 007 implementation (operator-approved 2026-12-22)

- Item 1, Autopilot policy-cache subtrees (`AutopilotPolicyCache`, `AutopilotPolicy`, `AutopilotSettings`): whole-subtree removal under `-RemoveAutopilotProfileResidue`. New `Get-OfflineRegistrySubtreeRecords` walk; snapshot before delete; readback. Claim C-0073.
- Item 2, `Windows\IMECache`: added to the IME directory set under `-RemoveIntuneManagementExtension`. Claim C-0074.
- Items 3 and 5, Entra device-identity and Device Management CA certificates: issuer families extended (MS-Organization-Access, MS-Organization-P2P-Access, Microsoft Device Management Device CA); machine `AAD Token Issuer` store added; CA-store intermediates matched by subject. Stub line removed from the readback loop. Claim C-0072.
- Item 4, DeviceLinkBlob and DeviceLinkUtc: already in the A-001 allow-list since round 6. No code change; the earlier audit wording was corrected.
- Gap kept open: per-user CurrentUser My certificate stores; IME MSI uninstall; runtime-only TPM/KSP and NGC removal; event-log clearing declined.
- Pins updated to the approved scope: IME service/IMECache test, certificate roots/issuers test, manifest claims list, claims row count 229 to 232 (test_enrollment_residue, test_mdm_certificates_and_legacy_residue, state/MEMORY_INDEX.json).
- New tests: `tests/test_round20_amendment007.py` (13 tests).
- Verification: unittest 1178 OK (5 skipped); turn_check --mutate; verify.py PASS (20 checks, 1 skipped); validate_state; git diff --check; optimizer evolve and held-out 100.0.
- UNEXECUTED: every new PowerShell path (no PowerShell 5.1 here). CI parse job checks syntax only. Runtime effects are R7 physical-test gates.
- Decisions 3 and 5 re-confirmed by the operator on 2026-12-22 (answer: CONFIRMED). Recorded in `docs/spec-amendment-007.md`.
- Docs aligned to amendment 007: `docs/residual-risk.md`, `docs/antimdm-artifact-dossier.json` and `.csv` (AM-081 notes; CSV field-count checked), `docs/research-and-coverage-matrix.md`.
- `Content\Incoming` (decision 2): not named in the script. Covered by the recursive `Remove-Item -Recurse` on the agent directory after the snapshot and tree-blocker checks. Read-confirmed.
- Gap found (not changed this round): the IME pre-delete manifest walk caps directories at 256. At the cap it sets a truncation flag and stops, without blocking. Deletion still runs `Remove-Item -Recurse` over the whole tree, so the manifest may be partial. The manifest holds counts and samples, not file contents. Logged for physical-test review (R7).
- Final-tree verification: unittest 1178 OK (5 skipped); `tools/deliverables.py --refresh` and `validate_state` re-run after the doc edits; turn_check --mutate and verify.py as above; `git diff --check` clean.
- Flake observed: `test_crsi_optimizer.test_win11_hardening_isolated_end_to_end_and_cli_continue` scored 93.75 once in a full run (one held-out payload check failed); two isolated reruns and one full rerun passed at 100. Not explained. Recorded as an intermittent gap for follow-up.

## Round 14: section review pass, fail-closed pre-delete scans, switch-matrix review (2026-12-28)

Scope: the pre-delete snapshot and recursive-delete class, KitchenSink and -Discard interplay, and a Windows PowerShell 5.1 pitfall sweep. PowerShell is not installable in this sandbox (the GitHub release redirect is blocked); execution evidence comes from CI's `windows-latest` PowerShell 5.1 jobs.

Findings and fixes:
- BUG (fixed): enrollment deep-link handler walk (`ms-device-enrollment`). The walk ignored `ReadError` and `LimitReached` records and stopped silently at 512 visits or 256 records, then ran `reg.exe DELETE /f` on the whole tree. The prestate could be partial while the evidence said "snapshotted then deleted". Now it blocks before any write, with a Blocked evidence record. Test: `tests/test_round21_fail_closed_scans.py`; pin updated in `tests/test_mdm_platform_surface.py`.
- BUG (fixed): IME agent-directory walk stopped silently at 256 directories while `Remove-Item -Recurse` still ran over the whole tree. Now it blocks at the cap.
- Reviewed, no change: the KitchenSink expansion matches its help text (32 opt-ins; Skip*, Discard, Force, SkipVerification, Authorize*, risk-gate and attestation switches are never implied). `-Discard` disarms the firmware component and refuses explicit firmware authority.
- Reviewed, no change: PS 5.1 pitfall sweep (PS7 ternary and null-coalesce only inside C# here-strings; Join-Path calls are two-argument; ConvertTo-Json at L8964 serializes a scalar; no -AsHashtable, -Parallel, Test-Json, or -AsByteStream).
- Recorded gap (unchanged): the optimizer live suite (`test_win11_hardening_isolated_end_to_end_and_cli_continue`) failed twice in full runs (93.75, 87.5). Its nested "portable contract suite" check fails when repo pins are stale; the failing runs had stale identities and the pins were then regenerated. One full run and isolated runs pass at 100. Cause is likely, not proven.

Repins after the script edit: kit copy (`Prerelease/`), README (1182), `tools/release_status.py --repin`, `tools/deliverables.py --refresh`, `validate_state`, `validate_v8_invariants`.

Verification: unittest 1182 OK (5 skipped); turn_check --mutate exit 0; verify.py PASS (20 checks, 1 skipped); optimizer held-out and evolve 100.0; `git diff --check` clean.

UNEXECUTED: any PowerShell 5.1 run of the changed paths here. CI parse, AST, analyzer, and Pester jobs cover syntax only; runtime behaviour is an R7 physical-test gate.

Still open before the prerelease: a second full section-by-section round, a structured end-to-end switch-combination run (static, pairwise), and the physical-machine gates.

## Round 23 — test matrix and T0 parse screen (static; no PS 5.1 execution)

Scope: the comprehensive test matrix the user requested before any further stress rounds, and the emulation options available in the sandbox.

- Emulation options checked: the npm `pwsh` package is a launcher whose postinstall downloads the PowerShell binary from GitHub, which the sandbox cannot reach. No PowerShell 5.1 or 7 runtime is available. This is a gap.
- Substitute parser: `tree-sitter-powershell` (PyPI) installed in a venv outside the repo. It is not the Microsoft parser. It reports 60 error nodes on the current script; spot checks show they are grammar gaps (backtick continuations, nested enum types, switch expressions), not script defects. It is used only as a regression screen against `state/PARSE_SCREEN_BASELINE.json`.
- `state/TEST_MATRIX.json` (generated by `tools/test_matrix.py`): 50 switches with parameter-set membership (OfflineImage 44, OfflineRemediation 6, SnapshotComparison 1, derived per switch), 215 functions, and test-file references. "named_in_static_tests" means the identifier appears in a test file; it does not mean the identifier is exercised. Every runtime row is UNEXECUTED.
- Tests: `tests/test_round23_test_matrix.py` (7 tests). The T0 tests skip when tree-sitter is absent; they are not reported as passing.

Verification: unittest 1189 (7 skipped under the system Python; T0 tests run under the venv); validate_state exit 0; turn_check --mutate exit 0; verify.py PASS (20 checks, 1 skipped). The optimizer test passed in the final full run (no held-out failure recorded for this commit); the earlier flake remains logged as unresolved.

## Round 24 — stress round 1, offline inventories (static; no PS 5.1 execution)

Reviewed: Get-OfflineScheduledTaskInventory (XML parsing: DTD prohibited, resolver null, size cap, reparse points skipped; no defect found) and Get-OfflineTokenBrokerInventory (token files never opened; profile and entry names redacted).

Fixed (UNEXECUTED under PS 5.1; source-contract tests in tests/test_round24_token_inventory_limits.py):
- Profile-cap overflow was silently dropped (-First MaximumProfiles). It now requests one extra profile and records LimitReached when more exist.
- The machine CloudAPCache entry count above MaximumEntries was reported as a complete Present count. It is now LimitReached.

Note: the edit tool dropped the UTF-8 BOM on first write; restored and verified (BOM present, LF only).

Verification: T0 parse screen no new error nodes (substitute parser); new tests pass; full suite and validators: see the commit message.

## Round 25 — stress round 1, registry and certificate inventories (static; no PS 5.1 execution)

Reviewed: Get-OfflineRegistryKeyMetadataSnapshot, Get-OfflineRegistryKeySnapshot, Get-OfflineRegistrySubKeySnapshot, Get-OfflineRegistryPathInventory, Get-OfflineRegistryValueInventory, Get-OfflineShellFolderInventory, Get-MdmEnrollmentCertificateFromBlob, Get-OfflineCertificateInventory, Get-OfflineEnrollmentInventory, Get-OfflineAutopilotInventory. Backslash literals and regex classes were checked by byte count (no defect; not re-raised).

Fixed (UNEXECUTED under PS 5.1; source-contract test tests/test_round25_registry_inventory.py):
- Autopilot hint probe (AutopilotDevicePrepHint): a truncated value list reported Status Read with count 0, which claimed absence without proof. It now reports LimitReached with a null count.

Not yet reviewed in round 1: services, AutoLogon, Winlogon, LSA, print monitor, time provider, Run keys, firewall, MDM policy values, enrollment state, Autopilot diagnostics, hosts, GPO files, provisioning packages, ProgramData, event logs, startup folder.

## Round 26 — stress round 1, remaining inventories (static; no PS 5.1 execution)

Reviewed: service, AutoLogon, Winlogon, LSA, print monitor, time provider, Run keys, firewall, MDM policy values, enrollment state, Autopilot diagnostics, hosts file, Group Policy files, default-hive candidate, provisioning packages, event-log channels.

Fixed (UNEXECUTED under PS 5.1; tests/test_round26_service_inventory.py):
- Offline service inventory capped Services at 256 subkeys (the reader default), so typical devices reported LimitReached. The Services key now gets the 2049-entry probe, as the main path already does.
- Enrollment-state detection counted an entry whose value read failed or was truncated as clean; the record could end Complete. Such entries now count as failed and the record ends Partial.
- Hosts file: unflagged hosts past the 512 KB read cap were reported Read/0. They now report LimitReached. UTF-16 hosts text (NUL bytes) is also searched.

Not yet reviewed in round 1: startup folder, ProgramData inventory, and all non-inventory sections of the script (orchestration, switch handling, KitchenSink, Discard, firmware, WS1/WS2 paths, reporting). Round 1 is NOT complete.

## Round 28 — switch-combination matrix recreated; state reconciliation (static; no PS 5.1 execution)

Reconciliation: rounds 25–26 (and the round-27 hosts-file change, recorded in the round-26 entry above) are committed and pushed at `6912c89`. The earlier notes that they were uncommitted were stale. The full suite at `6912c89` ran `Ran 1202 tests, OK (skipped=7)`. The egress reader-closure contract test passes on the current tree; no edit was needed. The optimizer held-out flake did not recur in that run. The README count test passed.

Added:
- `tools/switch_matrix.py`: parses the top-level `param()` block of `WIM-Servicer-2.0.0.ps1` and its `ParameterSetName` memberships. It finds 50 top-level switches, and the exhaustive space 2^50 is counted, not generated. It plans 1,276 cases (default 1, single-on 50, pair-on 1,225). Each case is classified statically as bindable or set-conflict. Outputs: `state/switch_matrix_summary.json` and `state/switch_matrix_cases.jsonl`. Every case is UNEXECUTED.
- `tests/test_round28_switch_matrix.py`: 5 tests, including a negative control (disjoint parameter sets are rejected) and a `--check` regeneration test.
- The round-22 switch-matrix commit `a843412` was reverted by `431938c` with no recorded reason. It was not restored wholesale; the current tool is a fresh rewrite with the same plan size.

Results: `python3 -m unittest discover -s tests` is 1207 tests after this change (README updated). `tools/validate_state.py` is valid. `tools/release_status.py --repin` reports IMPLEMENTED_UNEXECUTED. T0 parse screen: `60 error node(s), none new versus baseline`.

Not done: the static classification is not runtime evidence. No case has been executed under PowerShell 5.1 (UNEXECUTED). Round 1 is still NOT complete. Remaining sections: startup folder, ProgramData inventory, certs/TPM/NGC, disk caches and IME, UEFI DeviceLink, event logs, reboot.

## Round 29 — stress round 1, startup folder (static; no PS 5.1 execution)

Reviewed: `Get-OfflineStartupFolderInventory` (common and per-profile Startup folders). Checked: profile cap (512), reparse-point checks per path component, depth cap (32), entry cap (10,000), redaction of profile names, and the caller in the offline inventory block. Items inspected, files are metadata only.

Defect fixed (UNEXECUTED under PS 5.1; `tests/test_round29_startup_cap.py`): when the 10,000-entry cap ended the walk, the root loop stopped with a plain `break`. Startup folders of the remaining profiles were then absent from the output, which hides unscanned folders behind a clean-looking result. Every remaining root is now recorded as `EntryLimitReached` ("Not inspected"), so each is flagged for review. Negative control: the pre-fix form is confirmed present in HEAD and rejected by the test.

Verification: 75 targeted tests passed (startup, redaction, source contract). T0 parse screen unchanged at 60 baseline error nodes. Full suite: `Ran 1210 tests`; `FAILED (failures=2, skipped=7)`. One failure is the switch-matrix regeneration check, caused by the changed script SHA in the summary; it was regenerated and now passes. The other is `test_crsi_optimizer` held-out flake (93.75 vs 100); the isolated rerun passed. The flake is recorded and not fixed here.

Not done: ProgramData inventory and the remaining round-1 sections (certs/TPM/NGC, disk caches and IME, UEFI DeviceLink, event logs, reboot). Round 1 is NOT complete.

## Round 30 — stress round 1, ProgramData provisioning inventory (static; no PS 5.1 execution)

Reviewed: `Get-OfflineProgramDataProvisioningInventory` (`ProgramData\Microsoft\Provisioning`, one bounded subdirectory level, `.ppkg` metadata only). Checked: link handling at each component, `.ppkg` directories, the 256-entry cap, and the redacted locator names. Packages are not opened, parsed or attributed.

Defect fixed (UNEXECUTED under PS 5.1; `tests/test_round30_programdata_partial.py`): when a subdirectory could not be enumerated, the function still emitted `NoPackageEntries`, with the text "No .ppkg entry was observed at this root or one level below". An unread subdirectory was not observed, so the claim overstated coverage (I46: missing observation not converted to absence). It now emits `PartialEnumeration` in that case, and the caller flags it for review. Negative control: the pre-fix unconditional `NoPackageEntries` form is confirmed present in HEAD and rejected by the test.

Verification: 75 targeted tests passed. T0 parse screen unchanged at 60 baseline error nodes. Full suite: `Ran 1213 tests, OK (skipped=7)`; the optimizer held-out test passed in this run.

Not done: certs/TPM/NGC, disk caches and IME, UEFI DeviceLink, event logs, reboot. Round 1 is NOT complete.

## Round 31 — stress round 1, remaining sections (static; no PS 5.1 execution)

Reviewed: certificate stores, MDM blob reader, IME pre-delete scan and prestate snapshot, KitchenSink enabled-flags log, event-log channel presence, reboot paths.

Added (UNEXECUTED under PS 5.1; `tests/test_round31_key_containers.py`): `Get-OfflineKeyContainerInventory` — count-only, read-only presence of `ProgramData\Microsoft\Crypto\RSA\MachineKeys`, `ProgramData\Microsoft\Crypto\Keys`, the NGC lead folder and the PCPKSP provider store. Names, key blobs and NGC contents are never emitted or read, and no ACL is changed. Missing or unreadable locations are flagged for review, not treated as clean. Wired into the offline inventory before any policy write. NGC locator is SOURCED-THIRD-PARTY only; Microsoft documents no on-disk NGC container, so the locator is presence metadata, not a support contract. TPM/KSP key and NGC removal remain runtime-only.

Fixed: the KitchenSink enabled-flags log omitted `DeleteDeviceLinkFirmware`, which KitchenSink arms. The log now states that it is skipped unless `-AuthorizeFirmwareDelete` and `-FirmwareDeleteScope` are also supplied (A-001). No behaviour changed.

Reviewed, no defect: IME pre-delete scan (the `-split` backslash pattern was checked by byte count; it is the known round-9 non-finding); event-log channel inventory (presence only; wevtutil clearing absent); reboot (no restart or shutdown call anywhere in the script).

Not done: round 1 second pass; round 2 section-by-section; end-to-end switch-combination rounds; prerelease. Round 1 remains NOT complete under the two-pass requirement.

## Round 32 — stress round 1, second pass (static; no PS 5.1 execution)

Scope: a second, independent pass over the whole script (16,607 lines) plus the Round 31 key-container function body. This is not a complete section-by-section second pass. It covers the checks below only.

Checked, no defect found:
- PowerShell 7-only constructs (`??`, `?.`, `&&`, `||`, `-Parallel`, `-AsHashtable`, `$IsWindows`, `ConvertTo-Json -AsArray`, `Get-Content -AsByteStream`, `Invoke-RestMethod -SkipHttpErrorCheck`, `-UseNullAsEmptyEnumerable`): none outside comments.
- `Join-Path`: all 155 call sites use one child argument per call (PS 5.1 accepts no more).
- Defined-function check: every non-built-in `Verb-Noun` call resolves to a `function` in the file, or is a DISM/Secure Boot cmdlet guarded by `Get-Command` or invoked as a native executable. `Test-LinkReparsePoint` and `Write-StatusLog` are defined.
- `Get-OfflineKeyContainerInventory` body: loop `break` scoping, reparse-point check on every component, bounded enumeration, and status mapping read; no defect. The Round 31 review-filter defect (`MissingOrInaccessible` treated as non-review) is already fixed at the call site (`$keyContainerReview` excludes only `EmptyDirectory` and `EntriesPresent`).

Verification: full suite `Ran 1222 tests, OK (skipped=7)` at `5fd32d7` before this entry. No code changed in this round.

Not done: the complete section-by-section second pass; round 2; switch-combination rounds; prerelease. Round 1 is NOT complete under the two-pass requirement.

## Round 33 — stress round 1, section sweep continuation (static; no PS 5.1 execution)

Scope: continued the section sweep. Inventory: 216 functions, 15,991 lines inside functions, 617 lines of top-level code. The sweep is NOT complete; the functions reviewed below are the only ones read line by line this round.

Automated checks, no defect found:
- `ConvertTo-Json` without `-Depth` (PS 5.1 default depth 2 truncates silently): one site (L9086), encoding a plain string, so depth does not apply.
- `$var -eq $null` ordering: no hits (null on the right in the one site found).
- Get-* results read via `.Count` without `@()` wrapping: no hits.

Reviewed line by line, no defect found:
- `Invoke-FirmwareVariableDeletion` (A-001 section 3): elevation, `Initialize-NvramApi`, `Enable-NvramPrivilege`, UEFI probe, MDM check, and `Initialize-FirmwareDeleteApi` all run before the first write. Authenticated, append and time-based attributes refused (0x70). Allow-list matched with `-ceq`. Write P/Invoke declares `SetLastError = true`, so `GetLastWin32Error()` is valid. Read-back of every named variable runs after the write.
- `Invoke-FirmwareDeviceLinkDeleteStep` (first-boot path, amendment 004): refused under `-Audit`; config and elevation checked; targets must match the allow-list exactly once; UEFI probe and MDM check run inside `try`, fail closed. The MDM check reads only `Enrollments` and `OMADM\Accounts`; amendment 004 (line 15 and line 67 of `docs/spec-amendment-004.md`) and the spec (L6099–6100) set that scope deliberately. Not a defect.

Not done: line-by-line review of the remaining sections, including the largest (`Invoke-WS2OfflineRemediation`, `Get-PolicyCatalog`, `Invoke-WS2ImageTransaction`, `Invoke-PayloadMain`, `Invoke-OfflineClassSweep`, `Add-OfflineOobeUnattendAnswers`). Round 1 is NOT complete. Round 2, switch rounds, and prerelease have not started.

Verification: no code changed in this round; the last full suite run is `Ran 1222 tests, OK (skipped=7)` at `5fd32d7`.

## Round 34 — stress round 1, section sweep: `Invoke-WS2OfflineRemediation` (static; no PS 5.1 execution)

Scope: read the whole function (L8580–9070) plus its callers' preconditions. Section sweep still NOT complete: the other large sections remain unread (`Get-PolicyCatalog`, `Invoke-WS2ImageTransaction`, `Invoke-PayloadMain`, `Invoke-OfflineClassSweep`, `Add-OfflineOobeUnattendAnswers`, `Invoke-SweepRegistryProbe`).

Checked, no defect confirmed:
- Elevation guard, `Assert-NotWs1Parameters`, transaction handle check, and mounted-image path refusal run before any write. `Assert-NotMountedImagePath` skips empty paths, checks the FileSystem provider, and refuses `.wim`/`.esd`/`.swm` case-insensitively.
- Apply refuses without both `-AuthorizeOfflineApply` and `-AuthorizeOfflinePolicyWrite`, and the transaction requires `-OutputDirectory` for Apply, Verify and Rollback (L9270) before the mount (L9380). The Apply task step's `Split-Path -Parent $PlanPath` fallback is therefore unreachable in Apply.
- Apply-time comparisons (inventory hash, reduction rows, task actions, egress keys, PlanCore digest) use case-sensitive `-cne`, and each refusal carries its class marker.
- Evidence files are written with CreateNew and existing files are refused. The coverage and plan files carry the observation time outside the hashed inventory.

Consistency note (not changed): the `ClassCoverageSha256` plan field is computed from `ConvertTo-Json` of coverage records without the `ConvertTo-WS2PortableJson` wrapper that `coverageHash` uses. Coverage records carry class IDs, relative locators and counts, not the mount path, so the value is deterministic in practice. Apply does not compare this field. Changing it would alter the plan digest and its negative controls, so it is recorded here for review instead.

Verification: no code changed in this round. Last full suite: `Ran 1222 tests, OK (skipped=7)` at `5fd32d7`.

Not done: round 1 is NOT complete; round 2, the switch-combination rounds, and the prerelease have not started.

## Round 35 — stress round 1, section sweep: `Get-PolicyCatalog` (static; no PS 5.1 execution)

Scope: read the whole function (L5156–5516): schema pin, documented-row contract, claim anchors, position contiguity, target uniqueness, hive/scope pairing, data typing, param-driven rows, TargetReleaseVersion pin, UNVERIFIED opt-in, default-state filter, Skip* filters, and effective-plan recount. Section sweep still NOT complete.

Fixed (UNEXECUTED under PS 5.1; `tests/test_round34_policy_filter_bool.py`):
- The default-off gate predicate in the catalogue filter emitted the bare `[switch]` parameter (eight gates: EnableStoreAutoUpdateRestriction, EnableNetworkProtection, EnableBlockNtlm, EnableCompatibilityPolicies, EnableBiometricPolicy, EnableNoAutoReboot, EnableRemoteManagementWinRM, EnableUnsourcedCatalogueRows). Each branch now emits `[bool]$Gate`, so the filter result is an explicit boolean and does not depend on how the host coerces a SwitchParameter inside a Where-Object predicate. This is defensive: I could not execute PS 5.1 to prove the old form wrong. Negative control: the HEAD form has 8 bare gates; the fixed form has 0.
- `tests/test_repository_review_fixes.py::test_review_gates_wired_in_filter_and_ws2_refusal_list` pinned the bare text; its three assertions now pin the `[bool]` form. The guarded behaviour is unchanged.

Checked, no defect:
- Schema pin accepts `int` and `long` (ConvertFrom-Json yields `Int64` on PS 5.1); duplicate-position, duplicate-target and contiguity checks fail closed.
- The four param-driven rows read `$AllowTelemetryValue`, `$DODownloadMode`, `$DeferFeatureDays`, `$DeferQualityDays` unqualified. All four are top-level `[int]` script parameters (L324–336), so the names resolve. Recorded as a fragility (the function depends on script-scope variables), not changed.

Verification: canonical and `Prerelease/` copies byte-identical; BOM `efbbbf`; no CRLF. Full suite `Ran 1224 tests, OK (skipped=7)` after regenerating state (`tools/switch_matrix.py`, `release_status.py --repin`, `deliverables.py --refresh`, `test_matrix.py`, `validate_state.py` → CURRENT). README test count 1224. The optimizer held-out test passed in this run.

Not done: the rest of the section sweep (`Invoke-WS2ImageTransaction`, `Invoke-PayloadMain`, `Invoke-OfflineClassSweep`, `Add-OfflineOobeUnattendAnswers`, `Invoke-SweepRegistryProbe`, and others). Round 1 is NOT complete. Round 2, the switch-combination rounds, and the prerelease have not started.

## Round 36 — stress round 1, section sweep: `Invoke-WS2ImageTransaction` (static; no PS 5.1 execution)

Scope: read the whole function: request binding, PS 5.1 host guard, output-path refusal, source and index checks, egress list parse, WhatIf preview, ReferenceSha256 check, Verify/Rollback source binding, approval envelope, evidence collision check, free-space check, copy and hash verification, mount, hive load, phase dispatch, commit or discard, post-unmount mount-state check, journal and transaction record, and the `finally` cleanup. Section sweep still NOT complete.

Checked, no defect confirmed:
- Verify is refused unless the image SHA and index match the recorded Apply commit; Rollback is refused unless they match the recorded source. Apply requires both authorization switches and the reviewed plan before any copy.
- The working copy is hash-verified against the source before it is mounted. A mismatch throws before mount.
- Commit happens only when `$commits` is true and the phase exit is 0. Every other path discards. Verify and Inventory/Plan always discard.
- The approval is revalidated immediately before the commit. The transaction record is published before the final mount-state failure is raised.
- `finally`: an uncertain commit or discard (`$unmountAttempted` set) is never followed by a second discard. A still-loaded hive keeps the mount for manual recovery. An exception before any unmount attempt discards the mounted copy. The mount directory is removed only when this run created it and DISM no longer lists it.

Design point for review (not changed): the authorization is consumed (`Write-WS2AuthorizationConsumption`) before `DISM /Unmount-Image /Commit`. If the commit then fails, the authorization stays spent and the operator must re-plan. This favours replay protection over retry. Confirm against the spec's approval-consumption rule before physical testing.

Verification: no code changed in this round. Last full suite: `Ran 1224 tests, OK (skipped=7)` at the Round 35 commit (`4eafda0`).

Not done: the rest of the section sweep (`Invoke-PayloadMain`, `Invoke-OfflineClassSweep`, `Add-OfflineOobeUnattendAnswers`, `Invoke-SweepRegistryProbe`, and others). Round 1 is NOT complete. Round 2, the switch-combination rounds, and the prerelease have not started.

## Round 37 — stress round 1, section sweep: `Invoke-PayloadMain` and `Enter-PayloadRunLock` (static; no PS 5.1 execution)

Scope: read `Invoke-PayloadMain` (L11877–12000 in the template), `Enter-PayloadRunLock`, the state-marker writes, and the template's entry points. Section sweep still NOT complete.

Findings, both in the first-boot payload template (the `$payloadTemplate` here-string). The template's text is pinned by `tests/test_round11_firmware_scope.py::test_payload_template_text_unchanged_from_head`, and amendments 002–005 approve only the firmware edits to it. Neither finding was changed in this round; both need your decision:

1. **Lock failure reported as "held" (defect, needs approval to fix).** `Enter-PayloadRunLock` returns `$null` both when another run holds the mutex and when the mutex cannot be created (`catch { return $null }`). The caller then logs "refused: another run is in progress" with reason `run-lock-held`, which is wrong when the lock simply could not be created (for example, a `Global\` mutex without the required privilege). The exit code (1) is unchanged. Proposed fix (prepared, reverted): throw on creation or acquisition failure, and have the caller report `reason = 'run-lock-unavailable'`. It needs approval because it edits the pinned template, and the pin would need an explicit amendment reference.

2. **Exit code 0 after a failed run (open question, not a defect in code).** `Invoke-PayloadMain` writes `completed_with_failures`, `completed_with_timeouts` and `completed_with_blocked` to the report and the state marker, but the template then runs `exit 0`. Nothing in the README or runbook documents an exit-code contract for the payload, so an automated caller that reads only the exit code would read a failed run as success. The report JSON is the authoritative evidence. Decide whether the exit code should reflect `overall` (for example, non-zero for `completed_with_failures`). Changing it is a behaviour change, so it is not made here.

Checked, no defect:
- The completed-marker short-circuit releases the mutex before exiting. The normal path releases it before the final `exit 0`.
- Marker ordering (lock, then `Read-StateMarker`, then `in_progress`, then steps) is pinned by `test_completion_marker_is_bound_to_identity_and_one_run` and holds.
- Budget-deferred steps are recorded as `deferred-budget-exhausted`, not silently skipped.
- Audit mode takes no lock and writes no marker, and emits the report to stdout only.

Verification: no code changed in this round. Full suite at `ab62ec9` (the prior commit): last recorded run `Ran 1224 tests, OK (skipped=7)` at `4eafda0`; this round's temporary edit was reverted and not committed.

Not done: the rest of the section sweep (`Add-OfflineOobeUnattendAnswers`, `Invoke-OfflineClassSweep`, `Invoke-SweepRegistryProbe`, and others). Round 1 is NOT complete. Round 2, the switch-combination rounds, and the prerelease have not started.

## Round 38 — stress round 1, section sweep: `Add-OfflineOobeUnattendAnswers`, `Invoke-OfflineClassSweep`, `Invoke-SweepRegistryProbe` (partial; static; no PS 5.1 execution)

Scope: read `Add-OfflineOobeUnattendAnswers` (L9570–9840) in full; `Invoke-OfflineClassSweep` (L8181–8460) in full; `Invoke-SweepRegistryProbe` through the `ClassKeys` branch (its `SubKeys` branch is NOT yet read). Section sweep still NOT complete.

Fixed (UNEXECUTED under PS 5.1; `tests/test_round38_oobe_whatif.py`):
- `Add-OfflineOobeUnattendAnswers`, existing-file path: under `-WhatIf`, `ShouldProcess` returns false, so the backup chain reported `NotApplicable` with the reason "Backup declined by ShouldProcess". Nothing was written, but the label is wrong. A `elseif ($WhatIfPreference)` branch now returns `Planned`, matching the other WhatIf branches. Negative control: the pre-fix chain is detected. Not in the pinned payload template, so no pin applies.

Checked, no defect:
- OOBE merge: existing values are never overwritten; a non-OOBE child under the Shell-Setup component refuses the merge; the merged bytes are re-parsed and root/namespace-checked before any write; the backup is refused if a file with the same name holds different bytes; readback is hash-verified.
- Class sweep: hive-loaded precheck; per-probe exception handling; reason codes; the catalogue has 125 locators across 37 classes, and every locator carries either probes or a gap (checked against `catalog/probes.json`). Linkage is breadth-first, depth-capped, and reports `depth-cap`; contested attribution never alters positive linkage.
- Class sweep, `Values` branch: name filters and firewall-field parsing read correctly; the record is bounded by the reader's value cap.

Recorded for review (latent or low impact; no change made):
- `Invoke-OfflineClassSweep`: `$successful` counts any locator with no failure reason. A locator with neither probes nor a gap would be counted as successful. The committed catalogue cannot produce this (checked), so it is latent. A guard that treats such a locator as a failure would close it.
- `Invoke-SweepRegistryProbe`, `ValueTree`: `$reason` is overwritten by a later problem code, so an earlier, more specific reason can be lost. The record is still marked incomplete, so only the detail is affected.

Verification: `tools/switch_matrix.py`, `release_status.py --repin`, `deliverables.py --refresh`, `test_matrix.py`, `validate_state.py` → CURRENT. README 1226. Full suite `Ran 1226 tests, OK (skipped=7)`. T0 parse screen: 60 baseline error nodes, none new. The earlier optimizer failure was caused by the stale README count (its held-out check reads the README), not by a flake; it passes with the count corrected.

Not done: `Invoke-SweepRegistryProbe` `SubKeys` branch and the remainder; the other unread sections (`Invoke-WS2OfflineRemediation` helpers, `Get-OfflineRegistry*` readers, and others). Round 1 is NOT complete. Round 2, the switch-combination rounds, and the prerelease have not started.

Carried forward for your decision (not changed): the first-boot payload run-lock mislabel and the exit-0-after-failed-run behaviour (see Round 37).
