# Consolidated human-validation checklist (propagation skeleton)

> **STAGE 9 IN PROGRESS — 42 of 84 markers filled (Areas 1-6), 42 open.** This document is
> the fixed-area completion contract for repository-wide propagation (spec section 23).
> Each remaining `<!-- propagate:CHK-NN:slot -->` marker is filled by exactly one
> `change_id` from `state/DELTA.jsonl` during stage 9, or resolved `not-applicable` with
> predicate evidence; a filled slot is written as its content line ending in
> `(change: <change_id>)`. No readiness is claimed while any marker is open. The detailed
> R7 execution record remains `docs/human-validation-checklist.md`; this skeleton is the
> normative area list and is registered in `catalog/surfaces.psd1` (surface `S10`).

**Purpose.** Executable by someone who cannot ask questions. Every step states one command or action,
one expected observation, explicit pass and fail criteria, a timeout, an abort condition,
the evidence to retain, and a recovery procedure.

**Prerequisites.** A disposable UEFI Gen2 VM, an authorized lab tenant, a verified working copy, the
delivered artifacts, and the evidence directory.

**How to use.** Run areas in order. Stop at the first failed step, apply that step's recovery, and
record the failure. Retain all evidence before any recovery that overwrites state.

### Area 1 — Servicer verification on Windows PowerShell 5.1
- **command:** From an interactive Windows PowerShell 5.1 prompt at the repository root, with the pinned tools installed (`Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Force -SkipPublisherCheck`; `Install-Module Pester -RequiredVersion 5.6.1 -Force -SkipPublisherCheck`), run in order: `.\tests\parse-powershell51.ps1`; `.\tests\parse-ws2-powershell51.ps1`; `.\tests\ps-analyzer-check.ps1`; `Invoke-Pester -Path @('tests/WS2.Remediation.Tests.ps1', 'tests/WIM-Servicer.DotSource.Tests.ps1', 'tests/FirstBootPayload.Tests.ps1') -Output Detailed -PassThru`. (change: CHG-0006)
- **observation:** Each parse script prints its pass header and returns to the prompt without an error record; the analyzer script completes with zero findings; Pester prints a summary line `Pester: <N> passed, 0 failed, ... result=Passed` with `FailedCount`, `FailedContainersCount` and `FailedBlocksCount` all 0. (change: CHG-0006)
- **passfail:** PASS = all four commands complete without an error record, the analyzer reports zero findings, and the Pester result object has `FailedCount = 0`, `FailedContainersCount = 0`, `FailedBlocksCount = 0`, `Result = Passed`. FAIL = any error record from a parse script, any analyzer finding, or any Pester failed/container/block count above 0. (change: CHG-0006)
- **timeout:** 30 minutes for the whole area (the CI job budget for these gates); each individual command is expected to finish within 10 minutes. (change: CHG-0006)
- **abort:** Stop at the first failing command; do not start Area 2; keep the failing console output verbatim for the record. (change: CHG-0006)
- **evidence:** Retain each command's full console transcript and the Pester summary line (plus the CI check-run links when the same commands ran on `windows-latest`) in the operator evidence directory, file names prefixed with the UTC date-time. (change: CHG-0006)
- **recovery:** 1) Read the first failing diagnostic verbatim. 2) If a pinned module install failed, repair that install and rerun the failed command. 3) If a parse, analyzer or Pester assertion failed, fix the source following `AGENTS.md`/`CONTRIBUTING.md` and rerun the whole four-command sequence from the top. 4) Continue to Area 2 only when all four commands are green; otherwise record the failure and stop. (change: CHG-0006)

### Area 2 — Servicing a working copy on a disposable VM
- **command:** On an authorized Windows test host (never a suspect endpoint), from the repository root, run in order: `dism.exe /Get-WimInfo /WimFile:<source.wim>` and `Get-FileHash -Algorithm SHA256 <source.wim>` (record index, edition, architecture, languages, build/UBR from the offline SOFTWARE hive, and the source hash); then `& .\WIM-Servicer-1.0.0.ps1 -ImageFile <source.wim> -Index <n> -WorkingCopyPath <new-working-copy.wim> -WhatIf`; then, against a disposable copy only, `& .\WIM-Servicer-1.0.0.ps1 -ImageFile <source.wim> -Index <n> -WorkingCopyPath <new-working-copy.wim> -Backup -EvidenceManifestPath <new-manifest.jsonl> -LogPath <new-log.txt> -Confirm`; then `dism.exe /Get-MountedWimInfo`. Ordered detail: `docs/human-validation-checklist.md` section B, steps B1-B5. (change: CHG-0003)
- **observation:** B1 records actual image metadata and source SHA-256 with no authenticity claim absent a vendor reference hash; the B2 preview prints `Preview: no native DISM command is invoked` and creates no work copy, backup, log, mount, directory or native DISM log entry; B3 shows operator confirmation of the exact target, an unchanged source hash, a work-copy hash equal to the source before servicing, and commit only after all required checks; B5 shows a clean `dism.exe /Get-MountedWimInfo` list, run-owned temporary hives unloaded, and output/manifest/hash agreement. (change: CHG-0003)
- **passfail:** PASS = every B1-B5 criterion holds: source hash unchanged pre/post, preview side-effect free, backup and hashes verified, commit only after all required verification, clean mount list, zero unexplained mismatches. FAIL = any source mutation, any preview side effect, an unexpected target or path, a failed backup or hash, a hive-unload failure, mount residue, a verification error, or any unplanned write. (change: CHG-0003)
- **timeout:** 10 minutes for the B1 inspection, 5 minutes for the B2 preview, 60 minutes for the B3 servicing run, and 15 minutes for the B5 cleanup verification - a 90-minute area budget. (change: CHG-0003)
- **abort:** Stop on ESD, split-WIM or unknown format, wrong index, insufficient disk space, any preview side effect, any source mutation, an unexpected target or path, a failed backup or hash, a hive-unload failure, mount residue, or a verification error; never retry the same command blindly. (change: CHG-0003)
- **evidence:** Retain in the operator evidence directory, prefixed with the UTC date-time: the DISM output, source path and SHA-256, free-space result, captured preview stdout with before/after directory listings, the full run log, the evidence manifest (catalogue and script hashes, per-setting before/after values, per-phase outcomes), source and work-copy pre/post hashes, and the clean `dism.exe /Get-MountedWimInfo` output; redact paths if the record will be shared. (change: CHG-0003)
- **recovery:** 1) Stop and preserve the source image unchanged. 2) If a mount is live, discard it explicitly or restore a known-good copy/backup and verify its hash; use documented DISM recovery for that specific mount, never global cleanup blindly. 3) Read the exact failure from the log and manifest before any rerun. 4) Resume only from a verified working copy with all B1-B5 evidence retained; otherwise record the failure as a blocker. (change: CHG-0003)

### Area 3 — Payload audit before deployment
- **command:** Before any real deployment: (1) on the staged mount verify emission byte-stability per `docs/human-validation-checklist.md` B9 - emit `WimServicer-FirstBoot.ps1` twice with the same servicer hash and compare bytes and `PayloadSha256`, confirm a pre-existing `SetupComplete.cmd` survives as `SetupComplete.cmd.oem.<sha256-12>` chained first with `exit /b 0` last, and confirm `-WhatIf` creates nothing; (2) on a booted disposable VM, copy the emitted payload and config (`C:\Windows\Setup\Scripts\WimServicer\WimServicer-FirstBoot.ps1`, `WimServicer-Config.json`) and run elevated: `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File WimServicer-FirstBoot.ps1 -Audit -Config C:\Windows\Setup\Scripts\WimServicer\WimServicer-Config.json`. Ordered detail: README "Payload audit" and R7 steps B9-B10. (change: CHG-0003)
- **observation:** The `-Audit` run is read-only: `Windows\Logs\WimServicer\report-<runid>.json` (mirrored under `ProgramData\WimServicer\`) shows overall `audit`, per-step statuses, and the NVRAM enumeration method with its classification plan, with `events.jsonl` alongside; `ProgramData\WimServicer\state.json` is absent after the audit; before/after listings of `ProgramData\WimServicer` show only the audit's own evidence files; the two fixed-hash emissions produced byte-identical payloads with equal `PayloadSha256`. (change: CHG-0003)
- **passfail:** PASS = audit report present with overall `audit` and per-step outcomes backed by readback evidence, `state.json` absent, no NVRAM/registry/service mutation observable, emissions byte-identical for a fixed servicer hash, preserved original chained first, chain ending in `exit /b 0`. FAIL = any marker file created by the audit, any NVRAM/registry/service write, a missing or malformed report, a step claiming success without readback evidence, any byte difference across fixed-hash emissions, a missing preserved `SetupComplete.cmd` original, or a chain not ending in `exit /b 0`. (change: CHG-0003)
- **timeout:** 20 minutes for the emission and staging checks (B9) plus 20 minutes for the elevated `-Audit` run (B10) - a 40-minute area budget. (change: CHG-0003)
- **abort:** Stop on any audit-created `state.json`, any observed NVRAM/registry/service mutation, a missing or malformed report, a step claiming success without readback evidence, a byte difference across fixed-hash emissions, a missing preserved original, or a chain not ending in `exit /b 0`; do not proceed to a real deployment. (change: CHG-0003)
- **evidence:** Retain in the operator evidence directory, prefixed with the UTC date-time: the audit `report-<runid>.json`, `events.jsonl`, before/after listings of `ProgramData\WimServicer`, the two compared payload bytes with their `PayloadSha256`, the preserved `SetupComplete.cmd.oem.<sha256-12>` copy and the emitted chain, and the captured stdout. (change: CHG-0003)
- **recovery:** 1) Revert the disposable VM to its snapshot. 2) If the staging was on the inspected copy, delete the staged `WimServicer\` directory and restore the preserved `SetupComplete.cmd` from `.oem.<hash12>`. 3) Do not proceed to a real deployment. 4) Fix the defect, then re-run the audit only against a fresh snapshot; record the failure and the rerun result. (change: CHG-0003)

### Area 4 — Boot the serviced image and confirm runtime state
- **command:** Attach the serviced working-copy image to a disposable VM using the platform's supported test procedure, boot it, and complete OOBE, sign-in and basic operation (B6); then, from an elevated prompt on that VM, perform the B7 runtime readback: compare every setting emitted in the evidence manifest and catalogue against its expected path, type and data (for example `reg query` on each written path), use `gpresult`/`rsop.msc` only where applicable, and in Event Viewer enumerate the channels present on this exact build before inspecting only those that are present. Ordered detail: `docs/human-validation-checklist.md` section B steps B6-B7. (change: CHG-0003)
- **observation:** Boot, OOBE and sign-in complete to basic operation with the observations recorded (explicitly not establishing general compatibility or enrollment prevention); each applicable setting records as match, mismatch, or not applicable against the manifest; relevant available event channels are listed with query window and result; no unsupported enrollment values are expected; local registry policy presence is recorded as value state only, never as proof of effective enforcement. (change: CHG-0003)
- **passfail:** PASS = boot/OOBE/sign-in observations recorded, every applicable emitted setting recorded as match (or explicitly mismatched and investigated), channel enumeration present with its results, and no absent event or local policy interpreted as proof of safety. FAIL = boot failure, an unexpected account or join, loss of the recovery route, unexplained policy behavior, any setting mismatch, a missing required validation, or absent events/policies read as proof of safety. (change: CHG-0003)
- **timeout:** 60 minutes for the B6 boot and OOBE observation plus 20 minutes for the B7 runtime readback - an 80-minute area budget. (change: CHG-0003)
- **abort:** Stop on boot failure, an unexpected account or join, loss of the recovery route, unexplained policy behavior, any manifest or catalogue mismatch, a missing required validation, or any reading of absent events or local policy as proof of safety; do not roll out. (change: CHG-0003)
- **evidence:** Retain in the operator evidence directory, prefixed with the UTC date-time: the VM configuration, the exact serviced image hash, screenshots and logs without identifiers, redacted readback command output, the event-channel enumeration with query window and results, and the manifest and catalogue hashes; keep any identifiers only in protected operator evidence. (change: CHG-0003)
- **recovery:** 1) Stop rollout. 2) Revert the VM to its snapshot or reimage from the known-good original. 3) Investigate the mismatch or failure against the manifest and run log before any rerun. 4) Resume only from a verified image with all B6-B7 evidence retained; otherwise record the failure as a blocker. (change: CHG-0003)

### Area 5 — Read-only UEFI/NVRAM firmware evidence, recovery assessment, compare, and lifecycle verification
- **command:** On the disposable UEFI Gen2 VM from Area 4 (with no automated firmware write, delete, flash, or boot-repair APIs — v8.0.0 `SAFE-03`), run from an elevated Windows PowerShell 5.1 prompt: (1) invoke the emitted payload in read-only inventory mode `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File WimServicer-FirstBoot.ps1 -NvramMode Inventory -Audit -Config C:\Windows\Setup\Scripts\WimServicer\WimServicer-Config.json` and inspect the emitted `firmware-observation/1.0` JSON record; (2) run `-NvramMode RecoveryAssessment` and inspect the `EvidenceSnapshotOnly` report confirming `automated_restoration_supported = false`; (3) capture two observations (`InitialObservation` and `PostRestart`) and run `-NvramMode Compare -BaselineObservation <a.json> -BaselineObservationHash <sha256-a> -CurrentObservation <b.json> -CurrentObservationHash <sha256-b>`; (4) only after an authorized Tier C organization/MDM administrative release on a lab-owned device, run `-NvramMode VerifyLifecycle -AdminLifecycleEvidence <ev.json>`. Historical V5 dump/delete/restore procedures are retired in [`docs/firmware-v5-migration-and-lifecycle.md`](firmware-v5-migration-and-lifecycle.md). (change: CHG-0013)
- **observation:** The inventory record reports `CandidateListOnly` scope (never claiming store-wide absence), decodes all 8 UEFI 2.10 attribute bits (flagging unknown high bits safely), classifies `db`/`dbx`/`dbt`/`dbr` under `EFI_IMAGE_SECURITY_DATABASE_GUID` `{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}` (noting `Get-SecureBootUEFI` omits `dbr`), excludes `DeviceLinkJwtCompressed` and `DfciIdentityCurrent` as `NotQueriedDoNotCollect` with zero raw bytes collected, and records verbatim Win32 error codes (`1`, `5`, `50`, `87`, `122`, `203`, `1300`, `1314`, `1450`, `1460`, `1470`); `RecoveryAssessment` emits `EvidenceSnapshotOnly`; `Compare` verifies target identity, revision, and SHA-256 digests; `VerifyLifecycle` reports only `RemovalVerifiedWithinScope`, `RemovalOutcomeInconclusive`, `ResidualStateObserved`, or `StateReappeared`. (change: CHG-0013)
- **passfail:** PASS = zero firmware write/delete/flash/boot-repair calls occur, all `DoNotCollect` variables show `NotQueriedDoNotCollect` with no raw value bytes, `db`/`dbx`/`dbt`/`dbr` resolve to `{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}`, access/privilege/resource errors are never reported as absence, `Compare` rejects hash mismatches and target mismatches, `RecoveryAssessment` reports `automated_restoration_supported = false`, and `VerifyLifecycle` never infers removal success from initial absence or inaccessible state. FAIL = any firmware write/delete/flash call, any raw bytes captured for `AuthenticationMaterial`/`SensitivePayload`, any misfiled `db`/`dbx`/`dbt`/`dbr` namespace, any missing or bypassed hash/target gate, or any restoration or cloud-removal claim from local evidence alone. (change: CHG-0013)
- **timeout:** 30 minutes for the full read-only Area 5 observation, comparison, and evidence-retention sequence; any unbootable-VM or unexpected-firmware-change abort applies immediately without waiting out the budget. (change: CHG-0013)
- **abort:** Stop immediately if any firmware variable is unexpectedly altered, if any `DoNotCollect` value payload appears in logs or JSON output, if `Compare` accepts a mismatched SHA-256 or cross-platform target, or if any script path attempts `SetFirmwareEnvironmentVariableEx`, `Set-SecureBootUEFI`, or `bcdboot.exe`; preserve state and do not retry blindly. (change: CHG-0013)
- **evidence:** Retain in protected operator evidence storage, prefixed with UTC date-time: the `firmware-observation/1.0` JSON files, SHA-256 hashes, `EvidenceSnapshotOnly` recovery assessment report, `firmware-comparison/1.0` diff output, `VerifyLifecycle` output (if authorized Tier C release occurred), `events.jsonl`, transcript, and `catalog/firmware.json` SHA-256 binding; redact hardware/device identifiers before sharing. (change: CHG-0013)
- **recovery:** 1) Because Area 5 is strictly read-only (`SAFE-03`), no automated firmware rollback is performed; if any unexpected VM state change occurred, revert the disposable VM to its pre-run snapshot immediately. 2) Record any inaccessible variable or Win32 error verbatim without elevating scope or improvising firmware writes. 3) Re-run read-only comparison only after verifying snapshot hashes match operator records. (change: CHG-0013)

### Area 6 — Enrollment-path testing against a lab tenant
- **command:** In an isolated, tester-owned lab (never an attacker or unowned tenant), on the disposable VM from Area 4, first record the three documented Policies rows as value state only: `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM" /v AutoEnrollMDM`, `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM" /v DisableRegistration`, `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin" /v BlockAADWorkplaceJoin`; then run each `docs/human-validation-checklist.md` section C path observation in order, per `docs/live-lab-validation-plan.md` test 10: (1) MDM automatic enrollment through GPO - attempt the lab's policy-triggered enrollment and record the outcome; (2) Settings "Access work or school" - observe page visibility (default leaves it visible; `-EnableWorkplacePageHide` hides it via `hide:ms-settings:workplace` only when no `SettingsPageVisibility` value already exists); (3) Company Portal and app sign-in prompts - observe only, with `-RemoveCompanyPortalAppx` scope (provisioned package for NEW profiles only) in mind, no connection to any unowned tenant; (4) Workplace Join / Entra registration - observe locally and capture `dsregcmd /status` output with identifiers redacted; (5) classic Autopilot and device preparation - attempt only with dedicated lab hardware/tenant and authorized registration, else record `not tested`; (6) provisioning packages, domain GPO, and leftover keys/certificates - inventory only, no deletion. Record every path as `blocked`, `not blocked`, `not applicable`, or `not tested`. (change: CHG-0003)
- **observation:** Each of the six path rows carries exactly one recorded outcome from observation, never inferred from policy-value presence; the three Policies rows read back as `AutoEnrollMDM=0`, `DisableRegistration=1`, `BlockAADWorkplaceJoin=1` (or a recorded mismatch) and their presence is described as value state only; Settings-page, Company Portal, and sign-in behavior is observed and recorded either way (a hidden page or a removed provisioned package is not a prevention claim; existing-profile registrations and app sign-in flows are untouched by `-RemoveCompanyPortalAppx`); Autopilot/device-preparation rows show `not tested` where lab prerequisites were absent; the inventory-only row shows presence/absence recorded without any deletion. (change: CHG-0003)
- **passfail:** PASS = every path row carries exactly one of `blocked` / `not blocked` / `not applicable` / `not tested` with retained evidence, the three value readbacks are recorded as data observations only, no outcome is attributed to this project solely because a policy value is present, and no unowned or attacker tenant was touched. FAIL = any path left unrecorded or recorded without evidence, any prevention or enrollment-blocking claim derived from value presence or page hiding, any server-side state inferred from local observation, any deletion performed under the inventory-only row, or any interaction with a tenant the tester does not control. (change: CHG-0003)
- **timeout:** 60 minutes per authorized path - the documented `docs/live-lab-validation-plan.md` test 10 budget; record `not tested` rather than exceeding the operator's authorization window, and treat the six rows as separate authorized paths, not one session. (change: CHG-0003)
- **abort:** Stop immediately if a real tenant, device, or account appears; if enrollment begins outside the test plan; if scope or consent is unclear; or if an attacker or unowned tenant is encountered - disconnect networking only if the approved lab procedure permits it, otherwise power off and preserve state, and notify the authorized environment owner through their approved incident process before any further action. (change: CHG-0003)
- **evidence:** Retain in operator-controlled evidence storage (never in this repository, and never with sensitive identifiers): the three `reg query` readbacks, redacted local records and lab notes per path, screenshots without UPN/tenant IDs, redacted `dsregcmd /status` output, the recorded four-outcome table with date/operator/deviations, and pre/post snapshots for anything the opt-in switches changed; hash and label each artifact with the run context. (change: CHG-0003)
- **recovery:** 1) Stop additional runs and preserve logs, hashes, and lab VM state; do not overwrite or clean the fixture before evidence is captured. 2) Revert the disposable VM to its snapshot; restore the prestate snapshot or working copy for anything an opt-in switch changed. 3) Leave or revert any enrollment only through the supported lab procedure; reverse tenant-side setup only through the authorized owner process. 4) If a real tenant identity or production device was encountered, stop and notify the authorized environment owner through their approved incident process; record the failure and deviations before continuing. (change: CHG-0003)

### Area 7 — WPBT limits and authorized-hardware test
<!-- propagate:CHK-07:command -->
<!-- propagate:CHK-07:observation -->
<!-- propagate:CHK-07:passfail -->
<!-- propagate:CHK-07:timeout -->
<!-- propagate:CHK-07:abort -->
<!-- propagate:CHK-07:evidence -->
<!-- propagate:CHK-07:recovery -->

### Area 8 — Package and hook regression
<!-- propagate:CHK-08:command -->
<!-- propagate:CHK-08:observation -->
<!-- propagate:CHK-08:passfail -->
<!-- propagate:CHK-08:timeout -->
<!-- propagate:CHK-08:abort -->
<!-- propagate:CHK-08:evidence -->
<!-- propagate:CHK-08:recovery -->

### Area 9 — Functionality regression
<!-- propagate:CHK-09:command -->
<!-- propagate:CHK-09:observation -->
<!-- propagate:CHK-09:passfail -->
<!-- propagate:CHK-09:timeout -->
<!-- propagate:CHK-09:abort -->
<!-- propagate:CHK-09:evidence -->
<!-- propagate:CHK-09:recovery -->

### Area 10 — Captured-image full-cycle run
<!-- propagate:CHK-10:command -->
<!-- propagate:CHK-10:observation -->
<!-- propagate:CHK-10:passfail -->
<!-- propagate:CHK-10:timeout -->
<!-- propagate:CHK-10:abort -->
<!-- propagate:CHK-10:evidence -->
<!-- propagate:CHK-10:recovery -->

### Area 11 — Recovery validation
<!-- propagate:CHK-11:command -->
<!-- propagate:CHK-11:observation -->
<!-- propagate:CHK-11:passfail -->
<!-- propagate:CHK-11:timeout -->
<!-- propagate:CHK-11:abort -->
<!-- propagate:CHK-11:evidence -->
<!-- propagate:CHK-11:recovery -->

### Area 12 — Delivered-tree consistency
<!-- propagate:CHK-12:command -->
<!-- propagate:CHK-12:observation -->
<!-- propagate:CHK-12:passfail -->
<!-- propagate:CHK-12:timeout -->
<!-- propagate:CHK-12:abort -->
<!-- propagate:CHK-12:evidence -->
<!-- propagate:CHK-12:recovery -->

**Abort of last resort.** Stop the area, snapshot the VM, retain evidence, and do not continue until
the failing step's recovery completes.

**Sign-off.** Areas completed, areas resolved `not-applicable` with predicates, failures and their
recoveries, evidence location, operator, UTC date.
