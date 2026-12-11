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
