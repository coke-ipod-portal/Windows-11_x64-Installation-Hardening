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

## T73 — 2026-12-12 (arena/cc446218-windows-11-x64-installation-ha @ baeb9ea)
- Intake: branch arena/cc446218 @ 57d3908 (T72 closeout green, run 48918639284, tree clean); INTENT/QUEUE/HANDOFF/STATE reconciled to the R2 slice.
- Research (SOURCED via Microsoft Learn + PSScriptAnalyzer repo sources this turn): PSScriptAnalyzer 1.25.0 (current, 5.1+); repo-root PSScriptAnalyzerSettings.psd1 auto-discovery; PSUseCompatibleSyntax (severity Error, TargetVersions); PSUseCompatibleCommands (severity Warning, TargetProfiles; bundled win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework profile); net462 build does not define PSV7 (the 5.1-targeted syntax checks are net8-only #if PSV7); PS 5.1 parser cannot parse PS 7-only syntax (null-coalescing ??, ??=, null-conditional?., ternary, &&/||, null-conditional assignment) — syntax rule is a no-op at this runtime.
- Implemented: PSScriptAnalyzerSettings.psd1 (narrow rules + documented IgnoreCommands=Should suppression); tests/ps-analyzer-check.ps1 (negative controls + fail-on-any-finding gate over product + tests/ harnesses); tests/test_r2_source_contract.py (15 portable tests); CI R2 step (pinned 1.25.0, ::error:: annotation).
- CI iterations: run 48927207102 failed negative control 2 (TargetVersions @('3') rejected by Version.TryParse → fix to '3.0'); run 48927472505 failed with 9 PSUseCompatibleCommands Should findings (documented suppression); run 48927627394 GREEN (head baeb9ea, zero R2 findings).
- Verification: python3 tools/turn_check.py --fast PASS (110 tests); git diff --check clean; validate_state OK; BOM checks on products intact.
- Lessons: G-R2-SYNTAX-NOOP [net462 + PSV7] - documented in settings + check script; G-PESTER-FALSE-POSITIVE [Should ignore] - IgnoreCommands with justification.

## T74 — 2026-12-12 (arena/cc446218-windows-11-x64-installation-ha @ T73 closeout)
- Intake: branch arena/cc446218 @ 804a4dc (R2/T73 closeout, CI green run 48927827771, tree clean); INTENT/QUEUE/HANDOFF/STATE reconciled to the catalogue slice.
- Research-backed refactor: extracted the 163-row inline catalogue (159 static + 4 param-driven) from Get-PolicyCatalog into data-driven `WIM-Servicer-Catalogue.json` (schema 1, position-contiguous, claims-mapped). Provenance: each row carries `original_line` + position + a source label (VERIFIED-LOCAL/SOURCED/UNVERIFIED) + a `claims` array mapping to state/CLAIMS.csv.
- Implemented: `WIM-Servicer-Catalogue.json` (159 static rows) + golden snapshot `tests/ws1-catalogue-golden.json` (committed pre-refactor ground truth) + rewired Get-PolicyCatalog (strict loader: schema/positions/type-data/claims, throws on violation; re-merges 4 param-driven rows at their exact original positions 81/87/159/160; TargetRelease pin + all skip filters unchanged; WPBT stays in main as Core) + tests/ws1_catalogue_schema.py + tests/test_ws1_catalogue_contract.py (24 tests incl. 10 negative controls).
- CLAIMS.csv grew 55 -> 67 rows (append-only; C-0012..C-0018 + WS1-CATALOGUE-* category rows + PAINT-001 finding).
- Findings: (1) 3 WindowsAI rows inherit a non-Policies path convention (Microsoft\Windows\CurrentVersion\Policies\Paint) — preserved verbatim, claim WS1-CATALOGUE-PAINT-001, operator must confirm path before production; (2) after the rewrite via a Python tool the product .ps1 lost its UTF-8 BOM — caught by the regression test (test_ws1_product_bom_intact_regression) and fixed by re-adding the BOM (G-BOM guard).
- Verification: python3 tools/turn_check.py --fast PASS (135 tests: 24 catalogue tests, incl. golden-equivalence + schema + negative controls); --mutate PASS; validate_state OK; git diff --check clean; BOM intact; README + operator-runbook + HANDOFF + STATE + QUEUE + INTENT + TURNLOG updated.
- CI: pending confirmation on push (workflows: parse + portable-tests, no new CI changes).
- Lessons: G-BOM [t74] - verify BOM after any *.ps1 rewrite; G-CATALOGUE-EQUIV [t74] - committed golden snapshot + position-contiguity check, never silently normalize data or drop a safety contract during a data-driven refactor.

## T74 (2026-12-12) - WS1-CATALOGUE-DATADRIVEN-075
- GOAL: Extract the 163-row (159 static + 4 param-driven) WS1 offline-policy catalogue into a validated JSON data file, preserving behavior exactly; add contract tests; register C-0012..C-0018 anchors in CLAIMS.csv.
- VERIFIED: schema/golden-equivalence contract tests pass (135 full, 24 catalogue incl. 10 negative controls); --mutate PASS; BOM intact (both .ps1); git diff --check clean; state validate OK (67 claims).
- CI: first push (4ea7c3f) failed the preview step: ArrayList.Add() emitted the inserted index int as function output (163 extra ints -> "326 SOFTWARE values", WhatIf preview child exited 1). Fixed ($null =), committed e42dcfa; CI GREEN on run 48929544911 (parse + portable-tests + R2 + Pester R4 + preview fixture).
- FINDING (preserved verbatim): 3 WindowsAI rows (DisableImageCreator/DisableCocreator/DisableGenerativeFill) inherit a non-Policies path (`Microsoft\Windows\CurrentVersion\Policies\Paint`). Claim WS1-CATALOGUE-PAINT-001; operator must confirm.
- Remaining: VERIFY-R5B-HIVEPARSE-074 (R5b hive parser), WS2-RISKGATE-ENFORCE-076 (WS2 risk-gate enforcement). SEC-MDM-AUTOENROLL-DIRECTPATH-004 blocked (evidence-exhausted, preserved).


## T75 (2026-12-12) - VERIFY-R5B-HIVEPARSE-074
- GOAL: Add independent byte-level hive/artifact verification (R5b). Parse a produced/exported hive with a different-stack parser (regipy) and assert targeted values; wire it as a CI step + portable negative controls.
- DELIVERED: tools/r5b_hive_verify.py (regipy 6.5.0-based verifier; CLI rejection paths; root-aware for partial hives from reg.exe save), tests/r5b-hive-verify.ps1 (windows-latest CI: unique disposable HKLM fixture key mirroring servicer's two write types; reg.exe save; positive assertion + 5 negative controls; fixture deleted in finally), tests/test_r5b_hive_verify.py (15 portable rejection-path tests, no regipy), tests/test_workflow_structure.py (durable workflow-structure guard).
- FINDINGS (fixed en route, both with durable guards + ledger rows): (1) GitHub rejects any workflow containing name-only steps -> whole file failed to start (48931255839). Guard: test_workflow_structure.py; ledger WS1-R5B-001. (2) PS 5.1 ConvertTo-Json pipeline-unrolls single-element arrays -> bare-object manifest, 6c negative control rejected (48931479856). Guard: Write-Manifest uses ConvertTo-Json -InputObject; ledger WS1-R5B-002.
- VERIFIED: 152 portable tests pass (135 pre-existing + 15 R5b rejection + 2 workflow-structure); turn_check --fast PASS; BOM intact on all *.ps1; CI GREEN run 48932234819 (portable-tests + parse + r5b).
- Honest scope limit: positive R5b assertion runs only in CI against a reg.exe-exported fixture hive in a disposable HKLM key - NOT against a serviced image; R5b on a real serviced image remains a human/Windows gate (R7).
- Remaining: WS2-RISKGATE-ENFORCE-076. Blocked: SEC-MDM-AUTOENROLL-DIRECTPATH-004.
