# Live-lab validation plan

## Contents

- [Purpose and limits](#purpose-and-limits)
  - [What a passing check proves](#what-a-passing-check-proves)
  - [DFCI and firmware boundaries](#dfci-and-firmware-boundaries)
  - [Enrollment-path boundaries](#enrollment-path-boundaries)
- [Preconditions](#preconditions)
  - [Lab and hardware](#lab-and-hardware)
  - [Media, hashes, and recovery](#media-hashes-and-recovery)
  - [People, authorization, and data handling](#people-authorization-and-data-handling)
  - [Review before apply](#review-before-apply)
- [Test matrix](#test-matrix)
  - [Phase A: host-side offline checks (tests 1-7)](#phase-a-host-side-offline-checks-tests-1-7)
  - [Phase B: first boot (test 8)](#phase-b-first-boot-test-8)
  - [Phase C: human gates (tests 9-10)](#phase-c-human-gates-tests-9-10)
- [Evidence to retain](#evidence-to-retain)
- [Recovery and abort procedure](#recovery-and-abort-procedure)
- [Single preflight checklist](#single-preflight-checklist)

## Purpose and limits

This plan is for an isolated operator-controlled validation of the offline WIM servicing proof of concept. It is not authorization to service a production device, alter firmware, contact a tenant, or remove management. The plan separates what can be checked in a disposable lab from what remains a human hardware or tenant-side acceptance question.

### What a passing check proves

A passing registry readback proves only that the expected bytes were observed. It does not prove that Windows honors a value, that WPBT firmware behavior changed, that a device cannot enroll, or that persistence was eliminated. The `DisableWpbtExecution` registry contract remains undocumented/unverified in this project.

### DFCI and firmware boundaries

Microsoft separately documents a [DFCI profile setting](https://learn.microsoft.com/en-us/intune/device-configuration/templates/ref-dfci-settings-windows) whose `Disabled` option prevents WPBT UEFI-layer executable programs from running; this is a tenant-managed firmware pathway, not evidence for the offline registry value or a WIM write. DFCI availability is device-specific: Microsoft's [Surface DFCI guide](https://learn.microsoft.com/en-us/surface/surface-manage-dfci-guide) explicitly lists WPBT among settings that do not currently apply to Surface devices. [DFCI prerequisites](https://learn.microsoft.com/en-us/intune/device-configuration/templates/configure-dfci-windows) include supported UEFI/manufacturer support and OEM or CSP Autopilot registration; manually imported Autopilot devices are ineligible. Microsoft warns that assigning DFCI profiles can lock devices beyond repair. Do not test or configure DFCI under this offline plan without separate authorization, eligible lab hardware, and a validated recovery path.

### Enrollment-path boundaries

The direct non-Policies `AutoEnrollMDM` path and exact numeric policy mapping remain unverified; do not add that write based on this plan. See [MDM scope and evidence](antimdm-scope.md).

## Preconditions

### Lab and hardware

- Dedicated, disposable x64 lab hardware or a disposable VM explicitly suitable for the test; never use a production device or a device with a live organizational enrollment.

### Media, hashes, and recovery

- A verified Windows 11 IoT Enterprise LTSC 2024 x64 installation source matching the declared build and edition. Record source provenance and image index before use.
- A full, independently stored source-WIM backup and a separately retained copy of the original media. Confirm sufficient free disk for source, backup, and scratch/mount directories.
- Operator has local administrative authority over the lab and a documented method to recover or replace the test storage. A second known-good bootable recovery path must be available before any boot test.

### People, authorization, and data handling

- No tenant or production credentials in the test. Tenant/enrollment-path tests require a separately authorized, isolated test tenant and synthetic account/device objects; those are outside the offline servicing test.
- Record current script hash, input WIM hash, target index, options, Windows build, hardware/firmware version, Secure Boot state, and test operator/time. Do not put credentials, device identifiers, or tenant identifiers into shared logs.
- A lab observer can terminate the test and restore the original disk or backup. Have vendor recovery instructions available for the specific hardware before any firmware-related observation.

### Review before apply

- Review all catalogue entries and their evidence labels before apply. Do not interpret an unverified registry entry as a validated mitigation.

## Test matrix

Run the matrix in order. Phase A rows are host-side offline checks, phase B is the single first-boot observation, and phase C rows are human gates that need their own authorization. Every row carries its own expected observation, pass/fail criteria, timeout, and abort condition.

### Phase A: host-side offline checks (tests 1-7)

| Order | Test | Expected observation | Pass/fail criteria | Timeout | Abort condition |
|---|---|---|---|---|---|
| 1 | Preflight and source identity | Input is the intended installation `.wim`, selected index and edition/build are recorded; original and independent backup hashes match the recorded values. | Pass only when source identity, hashes, free space, and recovery path are documented. | 15 min | Any source/hash mismatch, unsupported format/index, insufficient space, or unavailable recovery route. |
| 2 | Preview (`-WhatIf`) | Script reports the planned image/index and operation; no script-created log, backup, mount directory, hive load, or source-WIM change. | Pass only if before/after file inventories and source hash are unchanged. This is a fixture observation, not proof of all possible side effects. | 10 min | Any unexpected file, mount, hive, image, or registry change. Preserve evidence; do not retry on the same source. |
| 3 | Invalid-input rejection | Unsupported extension, absent file, invalid index/value, and rejected `-Force` are rejected before servicing. | Pass if each invalid case fails without mutation and records a clear error. | 10 min per case | Any invalid input reaches DISM mount or writes. |
| 4 | Disposable copy apply with backup | A separate copy is serviced; independent backup is created without overwrite; source and backup hashes are recorded. | Pass if only the disposable copy is modified, backup exists and hash matches pre-apply copy, and logs identify the operation. | 60 min | Backup mismatch, unexpected overwrite, unexpected source modification, unbounded DISM operation, or ambiguous state. |
| 5 | Offline registry readback and detection surfaces | On the disposable WIM after servicing, inspect selected SYSTEM control set and SOFTWARE policy values against the script's declared catalogue, then confirm the five read-only detection surfaces in the inventory output (MDM four-value-name flags, `EnrollmentState`/`ProviderID` aggregates, Autopilot `IsAutopilotDisabled` + exact-name profile file, hosts watchlist flags, `Registry.pol` presence) are metadata-only with no emitted identifiers or file content. | Pass only for exact byte/type/path agreement with the reviewed script, and for detection records that carry flags/counts/status only. This is not proof of OS enforcement or policy applicability. | 30 min | Hive cannot be loaded/unloaded cleanly, unexpected values differ from the plan, or evidence suggests a partial commit. Keep image unbooted; restore backup. |
| 6 | Discard path | Service another disposable copy with `-Discard`, then compare its hash with its pre-test hash and confirm mount cleanup. | Pass if the original WIM hash is restored, DISM reports successful discard, and no owned mount/scratch artifacts remain. | 60 min | Discard fails, image remains mounted, or hash differs. Do not reuse the image; use DISM recovery procedures and restore the backup. |
| 7 | Failure/cleanup path | In a disposable fixture, simulate a documented safe failure point or use a controlled test double; observe hive unload, mount discard, and owned artifact cleanup. | Pass only if cleanup occurs and the original input remains recoverable. Do not inject arbitrary failure into a real source image. | 30 min | A hive/mount remains owned or cleanup outcome is ambiguous. Stop and preserve the whole fixture for diagnosis. |

### Phase B: first boot (test 8)

| Order | Test | Expected observation | Pass/fail criteria | Timeout | Abort condition |
|---|---|---|---|---|---|
| 8 | First boot of serviced disposable image | Boot only the restored/recoverable lab hardware or disposable VM from the serviced copy; record boot success, build, and observable OS state. | Pass means only that this specific test instance booted and reached the recorded state. It does not validate WPBT behavior or general hardware compatibility. | 20 min to boot; 30 min to reach sign-in/OOBE | Boot loop, recovery screen, unexpected enrollment/account prompts, security alert, or any sign the test environment is not isolated. Revert to known-good media. |

### Phase C: human gates (tests 9-10)

| Order | Test | Expected observation | Pass/fail criteria | Timeout | Abort condition |
|---|---|---|---|---|---|
| 9 | WPBT/firmware observation (human gate) | If approved test hardware and a safe known WPBT test fixture exist, compare expected OS-visible behavior before/after using a vendor-approved, non-persistent test. Do not deploy unknown firmware modules or malware. | Record observation as test-specific only. A registry readback or absence of an observed payload is not proof that all firmware WPBT paths are blocked. | 30 min after boot | Any unknown firmware interaction, persistent change, security event, or no documented recovery path. Stop; do not flash firmware as part of this plan. |
| 10 | Enrollment-path observations (separate authorization) | Only in an isolated tenant and with synthetic test objects, observe relevant OOBE, user sign-in, Settings, Company Portal, bulk/GPO, Autopilot, and device-preparation flows. | Record which paths were actually exercised and observed. Offline writes alone cannot establish tenant-side unenrollment or future enrollment exclusion. | 60 min per authorized path | Real tenant/device/account appears, enrollment begins outside the test plan, or scope/consent is unclear. Disconnect networking only if the approved lab procedure permits it; otherwise power off and preserve state. |

## Evidence to retain

- Test-plan revision, operator/date, lab asset class (avoid serial/device identifiers in shared artifacts), Windows edition/build, firmware version, Secure Boot state, and network/tenant isolation declaration.
- Script and test-file hashes; source, backup, and disposable-copy hashes before and after each relevant step; target WIM index; exact safe option set used.
- Timestamped command transcript and DISM output, with secrets and identifiers excluded. Retain before/after file inventories for preview and discard tests.
- Registry value path/name/type/data readbacks from the disposable image, explicitly labeled as data observations only.
- Boot outcome, recovery events, and only the authorized tenant observations. Preserve failure outputs without altering the source evidence.
- Pass/fail decision for each row, skipped rows and reason, deviations, and the operator's recovery actions. Do not report skipped tests as passed.

## Recovery and abort procedure

1. Any abort: stop additional runs and preserve logs, hashes, and the disposable image/mount state. Do not overwrite or clean a failed fixture before evidence is captured.
2. If the source WIM hash changed unexpectedly, do not boot or distribute it. Quarantine that copy and restore a separate verified backup to a new working path; verify the restored hash before any further use.
3. If DISM reports a mounted image or hive unload fails, follow the Windows/DISM recovery procedure for the isolated lab host. Do not forcibly delete a mount directory or unload a hive owned by another process.
4. Boot failure? Power off using the lab recovery procedure, restore the known-good disk/image, and verify its expected hash. Do not attempt firmware flashing, secure-boot key changes, or production tenant unenrollment as ad hoc recovery.
5. If any real tenant identity or production device is encountered, stop and notify the authorized environment owner through their approved incident process; do not continue enrollment tests or preserve sensitive identifiers in this repository.
6. Resume testing only after the root cause is understood, the recovery path is re-established, and the exact failed step has a revised safe procedure.

## Single preflight checklist

- [ ] Disposable lab and authorized operator confirmed; no production device or identity is in scope.
- [ ] Installation WIM, edition/build, index, and provenance confirmed.
- [ ] Independent source backup created and both baseline hashes verified.
- [ ] Script/test hashes, options, timeouts, and evidence destination recorded.
- [ ] Disk headroom, mount/scratch locations, administrator permissions, and DISM availability checked.
- [ ] Known-good boot/recovery path tested and available.
- [ ] Catalogue evidence limits reviewed; no unverified direct MDM path added.
- [ ] Test matrix order and abort conditions understood by operator/observer.
- [ ] Credential/identifier exclusion and tenant isolation confirmed.
- [ ] Recovery and vendor escalation instructions are accessible.
