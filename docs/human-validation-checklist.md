# Consolidated human-validation checklist (R7)

This checklist is an execution record template, not authorization. Complete it only on an isolated, disposable Windows lab system that the tester owns and is authorized to modify. Never use a production endpoint or an attacker-controlled tenant. Do not contact, authenticate to, probe, or modify tenant infrastructure outside a tester-owned lab. Do not put tenant/device/user identifiers, recovery secrets, or private keys in shareable evidence.

**Current implementation boundary:** WS1 image servicing exists but has not been validated on Windows in this workspace. `-EnableUnverifiedWpbtValue` is opt-in; value readback proves bytes only. Current WS1's default catalogue **does** write the three documented-*Policies* rows
(`AutoEnrollMDM=0`, `DisableRegistration=1`, `BlockAADWorkplaceJoin=1`); B5/B7 must therefore
expect and read back those values, and must not infer any enrollment-prevention effect from them. The WS2 live entry point and helper/adapter files remain separate from the required single-file architecture, and its full Apply/Verify/Rollback integration is not complete. Therefore the WS2 procedures below are **gated**: do not run purported live destructive phases until implementation, mocked tests, source review, and action-specific authorization are complete. An absent control is recorded `not implemented/not tested`, never passed.

Complete each row with date, operator, command, result (`pass`, `fail`, `not applicable`, `not tested`, or `blocked`), evidence path/hash, and deviations. Keep detailed evidence in operator-controlled storage.

## A. Preflight and platform checks

| # | Action / command | Expected result and pass criterion | Timeout | Abort condition | Evidence to retain | Recovery |
|---|---|---|---|---|---|---|
| A1 | Confirm isolated disposable VM, authorized owner, snapshot/reimage route, and no production/attacker-tenant target. | All conditions documented before tools run. | 10 min | Any target/authorization ambiguity. | Lab asset tag (redacted in shareable copy), authorization reference. | Stop; make no changes. |
| A2 | On Windows, open elevated **Windows PowerShell 5.1 Desktop x64** using the operator-approved execution/signing method; run `$PSVersionTable`, `[Environment]::Is64BitProcess`, `Get-Command dism.exe,reg.exe`, `Get-Module -ListAvailable Pester,PSScriptAnalyzer`. | PS 5.1, 64-bit, DISM/reg.exe present; record actual Pester/Analyzer versions. Do not bypass execution policy. | 5 min | Wrong shell/architecture, missing tools, or unapproved script trust. | Version output and script hashes. | Stop; provision supported disposable host. |
| A3 | Repository root: `python3 -m unittest discover -s tests -v`; `python3 tools/turn_check.py --fast`; `python3 tools/validate_state.py`; `git diff --check`. | All commands exit 0. This is portable verification, not Windows runtime validation. | 10 min | Any failure. | Full output, branch and commit. | Do not proceed to image servicing; diagnose and rerun after a documented fix. |
| A4 | Windows PowerShell 5.1, repository root: `& .\tests\parse-powershell51.ps1; if ($LASTEXITCODE -ne 0) { throw 'WS1 parser harness failed' }; & .\tests\parse-ws2-powershell51.ps1; if ($LASTEXITCODE -ne 0) { throw 'WS2 parser harness failed' }`. | Both parser/source-contract harnesses complete with exit 0. | 10 min | Parse error or harness failure. | Console output and PS version. | Stop; no image operation. |
| A5 | `& .\tests\ps-analyzer-check.ps1; if ($LASTEXITCODE -ne 0) { throw 'Analyzer gate failed' }`. | Pinned settings, negative controls, and product/test scan pass with zero actionable findings. Review and retain findings/output; analyzer syntax limitations are not a substitute for parser tests. | 15 min | Any finding or missing analyzer dependency. | Analyzer version, settings hash, output. | Stop; fix source or document a justified supported suppression; rerun. |
| A6 | `Invoke-Pester -Path .\tests\WS2.Remediation.Tests.ps1 -CI -Output Detailed`. | Pester completes green; record exact version. This validates only authored mocked tests, not live behavior. | 20 min | Any failed/skipped test, missing Pester, or unexpected real side effect. | Full Pester output and version. | Stop; investigate. Never weaken assertions to pass. |
| A7 | Catalogue contract: `python3 -m unittest tests.test_ws1_catalogue_contract -v`; also retain A3 suite result. | Schema, claim links, golden equivalence, and negative controls pass. | 5 min | Failure or catalogue/source mismatch. | Test output and catalogue/claims hashes. | No WIM run; resolve mismatch. |

## B. WS1: disposable offline image and first boot

Use an authorized Windows test host and a disposable VM. Never modify source ISO/WIM. Use an independently copied source and an explicit new working-copy destination. Before invoking any write operation, record target path, selected index, intended changes, scope, reversibility, evidence, backup path/hash, and rollback procedure. Do not service an image on a suspect endpoint.

| # | Ordered action | Expected result / pass criterion | Timeout | Abort condition | Evidence to retain | Recovery |
|---|---|---|---|---|---|---|
| B1 | Inspect the candidate image read-only with DISM (`dism.exe /Get-WimInfo /WimFile:<source.wim>`); record edition/index metadata and source SHA-256 (`Get-FileHash -Algorithm SHA256`). Verify the target is a legitimate install WIM and the selected index is the intended one. | Actual image metadata and hash recorded; no authenticity claim without a vendor reference hash. | 10 min | ESD/split-WIM/unknown format, wrong index, or insufficient disk space. | DISM output, source path/hash, free-space result. | Stop; preserve source unchanged. |
| B2 | Run preview on intended working-copy path and chosen index: `& .\WIM-Servicer-0.1.0.ps1 -ImageFile <source.wim> -Index <n> -WorkingCopyPath <new-working-copy.wim> -WhatIf`. Omit `-EnableUnverifiedWpbtValue` for default-off test. | Preview states WPBT value unchanged/not selected. Confirm no work-copy, backup, log, mount, directory, or registry output was created. | 5 min | Any preview side effect, unexpected WPBT plan, or existing destination collision. | Captured stdout, before/after directory listing, source hash. | Stop; preserve files and report safety regression. |
| B3 | On disposable test copy only, invoke servicing with an explicit unused working-copy destination, selected index, `-Backup`, unique evidence/log paths, and `-Confirm`; omit WPBT opt-in for default run. Example: `& .\WIM-Servicer-0.1.0.ps1 -ImageFile <source.wim> -Index <n> -WorkingCopyPath <new-working-copy.wim> -Backup -EvidenceManifestPath <new-manifest.jsonl> -LogPath <new-log.txt> -Confirm`. | Operator confirms exact target and plan; source hash unchanged; work copy hash initially matches source before servicing; successful cleanup and verified commit only after all required checks. | 60 min | Any source mutation, unexpected target/path, failed backup/hash, hive unload failure, mount residue, verification error, or unplanned write. | Full log, manifest, source/work-copy pre/post hashes, catalogue/script hashes, DISM output. Redact paths if shareable. | Do not retry blindly. Discard if mounted and safe; otherwise inspect exact DISM mount state. Restore a known-good copy/backup and verify hash. |
| B4 | Repeat on a fresh disposable copy with `-EnableUnverifiedWpbtValue` only if specifically authorized for this test. | Manifest reports requested DWORD and readback result as value-presence-only. No claim that WPBT execution was prevented. | 60 min | Any behavior claim from registry presence, unexpected value/type, or target uncertainty. | Command line, before/after value evidence, manifest/log, hashes. | Discard or restore verified copy; never infer firmware behavior. |
| B5 | Confirm mount list is clean (`dism.exe /Get-MountedWimInfo`); confirm run-owned temporary hives are unloaded; compare source/work-copy/output hashes and manifest. Read back each setting actually emitted by current catalogue; do not expect MDM/Workplace Join values that current code does not write. | Clean mount/hive state; source unchanged; output and evidence agree; mismatches are zero or explicitly investigated. | 15 min | Any residual mount/hive, hash mismatch, unexpected catalogue write. | Command outputs, readback transcript, manifest and hashes. | Block rollout. Use documented DISM recovery for that mount; restore verified source copy. Do not use global cleanup blindly. |
| B6 | Attach the serviced working-copy image to a disposable VM using the platform's supported test procedure; boot and observe OOBE, then sign-in and basic operation. | Boot/OOBE observations recorded; this does not establish general compatibility or enrollment prevention. | 60 min | Boot failure, unexpected account/join, loss of recovery route, or unexplained policy behavior. | VM config, exact image hash, screenshots/logs without identifiers. | Revert VM snapshot/reimage from known-good original. |
| B7 | Runtime readback: compare only settings emitted in manifest/catalogue against expected path/type/data. Use `gpresult`/`rsop.msc` only where applicable, and note local registry policy is not proof of effective enforcement. | Each applicable setting is recorded as match/mismatch/not applicable; no unsupported enrollment values expected. | 20 min | Mismatch, unexpected write, or interpreting absence as proof of safety. | Redacted command output, manifest/catalogue hashes. | Stop rollout; restore/reimage and investigate. |
| B8 | If a device has a known WPBT payload and authorized hardware is available, document platform/firmware facts and use an approved vendor/lab method to observe behavior. Do not infer from Secure Boot or registry presence. | Record `tested` only with direct evidence; otherwise `not testable`. Any outcome remains specific to hardware/build/payload. | Per approved lab protocol | No known payload, no authorization, risk to firmware/device. | Hardware/build/firmware metadata and approved test report. | Do not attempt firmware changes; restore vendor-supported state. |

## C. Enrollment pathway observations (tester-owned lab only)

These are observations, not guarantees. Current code does not apply the listed enrollment policies; unimplemented enrollment policies remain explicitly untested/not implemented, so do not record a path as blocked because of this project. `AutoEnrollMDM=0`, `DisableRegistration=1` and `BlockAADWorkplaceJoin=1` **are** written to the
documented *Policies* keys by the default WS1 catalogue; WS2 has no setter for them. Presence is
not evidence that an enrollment path is blocked. Never use an attacker tenant or a tenant the tester does not control.

| Path | Safe test and expected record | Pass/fail interpretation | Evidence / recovery |
|---|---|---|---|
| MDM automatic enrollment through GPO | In a disposable lab configured by its owner, record policy configuration and observed enrollment outcome. | Current project control: `not implemented`; test outcome is a lab observation, not project success. | Redacted local records; restore lab GPO/snapshot. |
| Settings “Access work or school” | Observe only in a disposable lab with test account. | UI flow is not blocked by current project code; record `not tested` unless independently observed. | Screenshot without UPN/tenant IDs; revert snapshot. |
| Company Portal and app sign-in prompts | Do not install/connect to an unowned tenant. Observe only in a tester-owned lab. | Current code has no app-flow prevention; no prevention claim. | Lab notes; uninstall/revert snapshot under lab procedure. |
| Workplace Join / Entra registration | Test only in owned lab; record exact local observation, not server-side state inference. | `BlockAADWorkplaceJoin` is not applied by current code. | Redacted dsregcmd/status output stored locally; leave/revert using supported lab procedure. |
| Classic Autopilot and device preparation | Test only with dedicated lab hardware/tenant and authorized registration. | Offline code cannot change tenant registration, assignments, association, or identifiers; mark `not tested` if prerequisites absent. | Lab owner records; reverse tenant-side setup only through authorized owner process. |
| Provisioning packages, domain GPO, leftovers/certificates | Inventory only; do not delete based on this checklist. | Presence/absence is local observation, not proof of no future enrollment. | Preserve local evidence; restore only from documented backup and authorized process. |

## D. Functionality regression

Run on the disposable VM after B6. For each area record `pass`, `fail`, `not applicable`, or `not tested`, build, test method, and evidence. Compare against an unmodified baseline VM where feasible.

| Area | Minimum observation | Abort / recovery |
|---|---|---|
| Windows Update | Scan and install an approved test update; confirm services remain functional. | If broken, stop rollout; revert snapshot and identify responsible setting. |
| Microsoft Store / Store auto-update | Launch and verify expected operator-selected behavior. | Revert snapshot; do not broaden network access blindly. |
| Sign-in | Local account and intended organizational sign-in path; confirm break-glass access remains. | Any lockout: stop and use verified recovery account/key; revert snapshot. |
| Printing | Enumerate and test only a disposable/local test printer if available. | Restore snapshot; do not alter production print infrastructure. |
| Networking, VPN, Wi-Fi | Test isolated lab connectivity and authorized test profile. | Revert snapshot/profile; do not add broad firewall rules. |
| Shell folders, scheduled tasks, services, management/security tooling | Confirm expected baseline functions; inspect only in the disposable VM. | Unexpected loss: revert and isolate setting. Never disable Defender, firewall, Secure Boot, or Windows Update to make tests pass. |
| Each selected catalogue category and `-Skip*` choice | Compare emitted evidence with intended category scope and a fresh-copy skip run. | Any category leakage: stop; preserve logs and restore copy. |

## E. WS2 live remediation — explicitly gated, not currently executable as a complete workflow

**Do not execute live Apply/Rollback from the current repository state.** Current WS2 is a separate entry point/helper architecture and full Apply integration is unfinished. No local identifier, tenant ID, UPN, device ID, or incident indicator should be added to image inputs or shareable artifacts. A lab tenant is not permission to run incomplete mutation code.

When the implementation has been completed in the required single-file architecture, reviewed, and all mocked/parser checks pass, a separately authorized future operator may use a dedicated disposable endpoint enrolled only in a tester-owned lab tenant. Before each phase, inspect its current parameter help and tests; the phase must require the prior phase artifact, and Apply must require a matching plan hash, completed evidence export, explicit risk gate and `ShouldProcess` confirmation. If any condition is absent, record `blocked: implementation/authorization gate` and stop.

| Phase | Required future lab observation | Current status / criterion | Evidence and recovery |
|---|---|---|---|
| Inventory | Read-only, hashed local inventory; no token contents or secret export; identifiers retained only in protected local evidence. | `not validated`; no tenant contact. | Hashes and redacted report; preserve original endpoint snapshot. |
| Plan | Plan bound to inventory hash; only linked artifacts eligible; unknown/unlinked retained. | `not validated`; do not fabricate plan or select a live enrollment here. | Plan/inventory hashes; discard plan if stale/mismatched. |
| Risk gate | Break-glass local admin and BitLocker recovery material confirmed without displaying secret; management/network/EDR risks recorded. | `not validated`; credentials/recovery material never requested in chat. | Secret-free gate evidence; stop if any required prerequisite absent. |
| Apply | Only after implementation completion and explicit action-specific authorization; mock all mutation surfaces first. | **Blocked: current implementation is incomplete; do not run.** | Preserve forensic evidence first; per-action backups and rollback must exist before a future authorized apply. |
| Re-enrollment reduction | Same researched local control baseline as WS1; no invented policy writes. | **Not implemented for enrollment policies.** | No success claim; retain before/after state if future implementation is authorized. |
| Verify | Local post-check, repeat inventory/plan for idempotence; no server-side state inferred. | `not validated`. | Report removed/retained/skipped/failed/unresolved separately; restore lab snapshot if needed. |
| Rollback | Test each action's documented local rollback; server-side enrollment cannot be recreated locally. | `not validated`; do not invoke current incomplete rollback path. | Restore from verified snapshot/backups and record irreversible effects. |

## F. Recovery drills (disposable image/VM only)

Do not induce these failures on production. Exercise only under a reviewed Windows test harness with a disposable image; do not deliberately corrupt a real WIM.

| Scenario | Expected check | Pass criterion | Timeout / abort | Evidence and recovery |
|---|---|---|---|---|
| Stale DISM mount | Inspect `dism.exe /Get-MountedWimInfo`; identify exact owned mount. | Servicer refuses unsafe reuse; recovery is mount-specific and verified clean. | 15 min; abort if ownership unclear. | Capture output; use DISM-supported recovery for exact mount, then recheck list. |
| Hive unload failure | Use mocked failure injection in test harness, not a production image. | Commit is blocked and residue reported. | 10 min; abort on actual unexpected mount. | Test logs; manually unload only the run-owned hive after identifying exact name. |
| Commit/discard failure | Use existing disposable preview/failure-injection harness. | No partial commit is represented as success; cleanup state is reported. | 30 min; abort on residue. | Logs, mount list, hashes; restore verified copy. |
| Break-glass and BitLocker recovery | Validate access and recovery process without recording the key. | Authorized operator can recover lab VM. | 15 min; abort if access/key unavailable. | Record pass/fail only; keep secret in approved vault. |
| Working-copy restoration | Restore original known-good work copy and compare SHA-256. | Hash exactly matches recorded pre-test value. | 30 min | Retain before/after hashes; if mismatch, quarantine copy and re-copy from protected source. |
| Firewall rollback | No firewall policy is written by current project. Do not create test rules on a live host. | `not applicable` to current product; any future test requires isolated lab export/restore and semantic diff. | N/A | No firewall change made. |

## G. Closeout

- [ ] Every row is marked with an honest result and evidence reference; missing rungs are `not run`, not passed.
- [ ] No source image, production endpoint, firmware, unauthorized tenant, or external service was modified/contacted.
- [ ] Source image hash is unchanged; all run-owned hives are unloaded; mount list is clean; backups and output hashes are verified.
- [ ] Remaining runtime, firmware, OOBE, tenant, or live-response limitations are explicit; no registry-byte or offline-image result is represented as runtime effectiveness.
- [ ] Preserve local evidence under the operator's approved retention policy; redact identifiers/secrets before sharing.
- [ ] If any failure, unexpected write, cleanup residue, or unexplained behavior occurred: stop rollout, preserve evidence, restore from a verified copy/snapshot, and escalate through the authorized response plan.
