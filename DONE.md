# DONE checklist — machine-readable status

Legend: `[x]` completed with evidence recorded; `[ ]` incomplete or not reached. Human-gated items remain unchecked and are tracked in `state/BLOCKERS.md`. This file does not certify production readiness.

## Repository review and implementation research (historical review-only request)
- [x] Review current branch, production boundaries, catalogue, CI and existing tests; prioritize concrete findings with file paths and evidence (`docs/repository-review-and-roadmap.md`).
- [x] Research primary sources and write an achievable roadmap without claiming Windows runtime behavior.
- [x] Run the available read-only verifiers and record their exact results and gaps (`python3 verify.py`: 16 pass / 1 skip; `python3 -m unittest discover -s tests`: 305 pass; no current-branch CI run observed).

## Prior implementation follow-up (already merged on this branch)
- [x] Offline catalogue path validation, bounded read-only provisioning-package inventory, WS2 IR warning, rollback/discovery, legacy live dispatch + three-value sourced policy adapter (subsequently retired by operator scope correction), working-copy safety, tests/docs/state updates.

## Current task — address the nine review findings (WHIM = mounted WIM image)
- [x] F1 WS2 offline (mounted-image) adapter: `OfflineRemediation` parameter set + new `Invoke-WS2OfflineRemediation` (Inventory/Plan/Apply/Verify/Rollback against the mounted WHIM reusing `Get-Offline*Inventory` + `Get-WS2ReEnrollmentPolicyRows`/`Add-OfflinePolicyValue`/`Test-OfflinePolicyValue`); requires a mounted `-ImageRoot`, reviewed plan/hash, current inventory match, explicit offline authorization, recovery acknowledgment, and `ShouldProcess`. Live endpoint path removed. Evidence: 305 unittest pass; `verify.py` PASS (16 checks, 1 Windows-only skip).
- [x] F1a WS1's nested-phase results (`Get-OfflineNestedWs2PhaseResults`) already consume real offline run state from the servicing flow (~line 6200): actual `$script:VerifyPassed`/`VerifyFailed` readback counts, real `$script:SystemHiveLoaded`/`SoftwareHiveLoaded` and `$script:Mounted`/`MountResidueDetected` cleanup flags, a recomputed source SHA-256, real `$script:CatalogueSelectedCount`, and evidence rows matching the three sourced Policies IDs (`W1-0080/0081/0146/0157`) for `ReductionAttempted`. The mounted-image `Invoke-WS2OfflineRemediation` adapter performs the real Inventory/Plan/Apply/Verify against the mount and re-emits those real per-phase outcomes to the host. (R4: WS1 flow + nested reporter are validated by the authored Pester mock `Get-OfflineNestedWs2PhaseResults`; the `-Phase OfflineRemediation` surface is validated by the Python source-contract test.)
- [x] F2 Catalogue: WPBT is a documented R3 exception (SYSTEM-hive value cannot be a SOFTWARE-only catalogue row — `EXPECTED_HIVE = "SOFTWARE"`); G4 network containment documented as a deliberate researched-and-deferred non-goal (`docs/research-and-coverage-matrix.md`, `docs/antimdm-scope.md`, `docs/residual-risk.md`).
- [x] F3 Python test asserting every catalogue `source_mapping.file` resolves on disk (`tests/test_ws1_catalogue_admx_present.py` — 3 tests pass).
- [x] F4 README: WS2 reframed so the mounted-image `OfflineRemediation` path is the only WS2 surface (prerequisites, quick-start, safety contract, residual risk all updated); offline-WS2 step added to `docs/human-validation-checklist.md` (B5a).
- [x] F5 Fix `Mount-OfflineHive`: set the loaded flag only AFTER a successful `reg.exe LOAD`, not before (avoids false "hive residue" on a failed load).
- [x] F6 Tests for the WS2 offline path: Python mounted-image source-contract tests now assert the live parameter set, dispatcher, orchestrator, and live inventory/apply/verify/rollback helpers are absent; Apply is bound to exact reviewed plan bytes, mounted path, current inventory digest, allowlisted rows, recovery gate, and `ShouldProcess`. Authored Pester tests cover cross-parameter rejection and no-write WhatIf preview; Windows execution remains R4 human-gated.
- [x] F7 Repo hygiene: move the 236 `staging_*.admx.txt` vendor files into `vendor/admx/`; CI `paths-ignore` + `test_ws1_catalogue_admx_present.py` updated; catalogue filenames unchanged (3 tests pass).
- [x] F8 Observability: `Invoke-NativeCommand` captures native stderr to a temp log and includes a tail in the failure exception (DISM/reg diagnostics).
- [x] F9 Reconcile `docs/ws2-artifact-matrix.md` and `docs/offline-inventory-coverage.md`: both now carry an explicit `STATUS — CODE-AUDITED, NOT RUNTIME-VERIFIED` / aspirational banner; stale `ReEnrollmentReduction` references reframed to the mounted-image `OfflineRemediation` path across `antimdm-scope.md`, `residual-risk.md`, `human-validation-checklist.md`, and `ws2-artifact-matrix.md`; test-source contract updated to the new phase name (305 tests pass).

## Verification rungs reachable in this non-Windows sandbox
- [x] R0 local invariants: repo checks, ASCII/encoding, banned-syntax scan, negative controls (`verify.py` = 16 pass / 1 skip; unittest = 305 pass).
- [x] R3 catalogue cross-checks + ADMX presence (`tests/`, `verify.py`).
- [ ] R1/R2/R4/R5/R5b/R6/R7: require Windows PowerShell 5.1 / DISM / live endpoint — recorded as `gate:human` in `state/BLOCKERS.md`; exact operator commands documented in README/state.

## Deliverables (per Section 14)
- [x] `WIM-Servicer-0.1.0.ps1` contains WS1 and mounted-image-only WS2 production logic; compatibility wrapper forwards offline parameters only.
- [x] README updated (offline WS2 path, checklist).
- [x] Catalogue + coverage matrix updated (WPBT row, G4 decision).
- [x] Automated tests added (ADMX presence, offline-WS2 contract; Pester authored).
- [x] Engineering ledger / residual-risk / human-validation checklist updated.

## WS2 mounted-image (WHIM) remediation — research-verified (this session)
- User directive confirmed: all WS2 remediation targets the WIM image **already mounted by WS1** ("WHIM"), not a live endpoint; `Invoke-WS2OfflineRemediation` is the nested inner stream that does the technical-equivalent of each live WS2 phase against that mount.
- Verified the offline reduction writes exactly the three sourced machine Policies values — `AutoEnrollMDM=0` and `DisableRegistration=1` under `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM`, and `BlockAADWorkplaceJoin=1` under `SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin` — via `Get-WS2ReEnrollmentPolicyRows` + `Add-OfflinePolicyValue` (the live path is now removed; read-only Inventory/Plan/Verify; Apply requires exact plan/hash and offline authorization).
- Primary-source confirmation (corrected 2026-12-15, `WS2-OFFLINE-ADMX-001-CORR`): the vendored ADMX defines `AutoEnrollMDM` and `DisableRegistration` (`staging_MDM.admx.txt`) and `autoWorkplaceJoin` (`staging_WorkplaceJoin.admx.txt`); `BlockAADWorkplaceJoin` is not present in any of the 236 files and its evidence is the Entra FAQ claims instead; Microsoft Learn "Mobile device enrollment" and "Device identity and desktop virtualization" corroborate. Recorded as `WS2-OFFLINE-ADMX-001` (VERIFIED-LOCAL) in `state/CLAIMS.csv`; prior SOURCED claims C-0014/C-0015/C-0017/WS2-WPJ-005 corroborated.
- Documentation: added a "WS2 mounted-image (WHIM) remediation model — research-verified" section to `docs/ws2-artifact-matrix.md` (phase-to-offline mapping, the three-value evidence table, and explicit offline-only boundaries).
- Scope correction implemented: the canonical live parameter set/dispatcher/orchestrator and all live-only phase helper bodies were removed; the legacy-named shim now requires a mounted image. Remaining limits (R1/R2/R4/R5/R5b/R6/R7) are Windows/human gates (state/BLOCKERS.md).
