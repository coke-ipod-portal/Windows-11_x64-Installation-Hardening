# TURNLOG (recent; archive older entries)

## T69 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 576fd0e)
- Intake: clean tree @ 576fd0e. CI 48820574882 green.
- Product-script accuracy fix (small, no behavior change): clarified WPBT DisableWpbtExecution readback success/failure/summary messages to state value-present-only; WPBT suppression UNVERIFIED/community-consistent; readback!=behavior (C-0012 boundary).
- Test guard: added test_wpbt_readback_messages_state_value_only_not_behavior_verification (pins clarified wording; forbids old misleading strings as regression negative control). 75 tests total.
- Local: unittest PASS (75); turn_check --fast PASS; git diff --check clean; BOM preserved.
- CI: 48821045517 (Windows PowerShell 5.1 parse, head 52c9e3a) SUCCESS. State closeout 280f11d CI 48821311107 SUCCESS.

## T70 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 280f11d)
- Intake: clean tree @ 280f11d. CI 48821311107 green.
- G9 operator runbook: added docs/operator-runbook.md tied to actual WIM-Servicer-0.1.0.ps1 behavior (prereqs, preflight, -WhatIf preview no-write, discard rehearsal, commit apply, backup+SHA256-before-mount, unload-before-commit/doCommit gate, abort/failure conditions, evidence capture, human-gate/not-proven items, rollback).
- Explicit boundaries preserved in doc: WPBT UNVERIFIED/readback!=behavior; MDM direct-path excluded (evidence-exhausted); runtime/boot/firmware/tenant not proven.
- Verification: python3 tools/turn_check.py --fast PASS; git diff --check clean. No product-script/test logic changed.
- CI: 48824248246 (Windows PowerShell 5.1 parse, head 8b8e865) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green).

## T71 — 2026-12-11 (arena/4b9e12e8-windows-11-x64-installation-ha @ 8d5e314)
- Intake: branch is arena/4b9e12e8 @ 8d5e314; prior state files stale (arena/05c30420) -> reconciled (G-STATE-STALE). Tree clean.
- Bounded research (SOURCED): dsregcmd /status; EnterpriseMgmt auto-enrollment task + Event 75/76; BlockAADWorkplaceJoin + MS-Organization-Access caveat. Community-consistent: MDM enrollment registry tree, MDM device cert issuers.
- Implemented WS2: src/HardeningHelpers.psm1 (pure helpers) + Invoke-EnrollmentRemediation.ps1 (Inventory->Plan->Risk->Apply->Verify->Rollback) with guards (refuse WS1 params, refuse mounted-image paths, -Force rejected, -WhatIf no-write, plan-hash gate).
- Tests: parse-ws2 harness + Python contract test (BOM, banned PS-7 syntax + negative controls, guard markers) + Pester (mocked, UNEXECUTED locally). Wired WS2 parse into CI.
- Docs: research-and-coverage-matrix, ws2-artifact-matrix, human-validation-checklist (Part 15), README expansion.
- Verification: turn_check --fast PASS (96); BOM on both new .ps1; brace-balance OK; git diff --check clean.
- Lessons: G-BOM (edit_file strips BOM -> re-add after edits); stale-branch reconciliation.

## T72 — 2026-12-12 (arena/cc446218-windows-11-x64-installation-ha @ 5d863cc)
- Intake: branch is arena/cc446218 @ 4dca711; prior state files stale (arena/4b9e12e8 @ 8d5e314) -> reconciled (G-STATE-STALE). CI run 48909787423 on 4dca711 FAILED the Pester step (red gate, priority 0).
- Bounded diagnosis (6 CI iterations): 48909787423 / 48916914714 / 48917067968 / 48917343193 / 48917837001 / 48918028224 all failed at the Describe level with the same single-line annotation; 48918176515 (minimal probe) and 48918304263 (module resolution inside BeforeAll) and 48918421881 (cleanup) GREEN.
- Root cause: Pester test files cannot rely on script-scope state (module path / $PSScriptRoot) for BeforeAll imports; discovery-level failure surfaced only as '[-] Describe ... failed' (raw logs EOFe in this environment). -ErrorAction SilentlyContinue hid the underlying signal.
- Fix: resolve the shared module inside BeforeAll with a multi-context candidate chain (CWD-relative + CWD/..-relative); Pester step surfaces the failure region as ::error:: annotation; removed temporary diagnostic step/script.
- Tests unchanged; workflow annotation-capture retained. State files reconciled to this branch; CLAIMS + LEDGER + GUARDS + QUEUE updated; WS2-PESTER-CI-072 DONE.
- Verification: turn_check --fast PASS (96); git diff --check clean; CI GREEN (run 48918421881: portable-tests + parse [PS5.1 parse, WS2 parse, Pester R4, preview fixture]).
- Lesson: G-PESTER-SCOPE [649174a5c4db] - BeforeAll-local resolution; never hide install failures.
