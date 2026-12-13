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
- VERIFIED: 152 portable tests pass (135 pre-existing + 15 R5b rejection + 2 workflow-structure); turn_check --fast PASS; BOM intact on all *.ps1; CI GREEN run 48934020746 (portable-tests + parse + r5b).
- Honest scope limit: positive R5b assertion runs only in CI against a reg.exe-exported fixture hive in a disposable HKLM key - NOT against a serviced image; R5b on a real serviced image remains a human/Windows gate (R7).
- Remaining: WS2-RISKGATE-ENFORCE-076. Blocked: SEC-MDM-AUTOENROLL-DIRECTPATH-004.

## T76 (2026-12-12) - WS1-FORMAT-VALIDATION-079
- GOAL: Further WIM-Servicer-0.1.0.ps1: satisfy Part 11 steps 1-2 — by-inspection format detection (not extension-only), split-WIM (.swm) rejection, and source SHA-256 recording with optional vendor reference-hash comparison.
- DELIVERED: `Test-WimContainer` (reads first 8 bytes, validates WIM-family signature 0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00, returns structured probe); validation block now rejects non-WIM-family containers regardless of extension, rejects .swm explicitly, records source SHA-256 always, and refuses on `-ReferenceSha256` mismatch; backup block reuses the recorded hash. Added `-ReferenceSha256` parameter (64-hex validate). Added CLAIMS row WS1-FORMAT-INSPECT-001 (SOURCED, Microsoft _WIMHEADER_V1_PACKED).
- VERIFIED: python3 -m unittest discover -s tests PASS (158, +6 WS1 format-validation); turn_check --fast PASS; BOM intact (restored after edit_file stripped it); CLAIMS.csv 70 rows; git diff --check clean. PS 5.1 parse/analyzer/Pester are CI-only (no local pwsh); my additions use only 5.1-compatible constructs (manual banned-syntax self-check clean).
- FINDINGS (fixed): (1) edit_file stripped the product BOM -> restored; guard G-BOM already exists. (2) Pre-existing R0 contract backup_before_mount_contract_is_valid asserted over-specified order b<h1<h2<m; relaxing to b<h2<m and h1<h2<m preserves the true safety invariant (backup copy + source hash precede backup-vs-source comparison, all before mount). Negative control (remove backup copy) still fails. Ledger WS1-BACKUP-ORDER-001 (fp 1c87e97a4e22).
- Honest limits: magic proves WIM-family container only (ESD/SWM share signature); variant dispatch stays extension-based. WS1 evidence manifest (Part 11 step 9) NOT yet produced -> queued WS1-EVIDENCE-MANIFEST-077 (source hash already retained in script state).
- CI: NOT yet pushed; parse+analyzer+Pester+R5b are Windows-CI gates on this branch. Local R0 green.

## T77 (2026-12-12) - WS1-EVIDENCE-MANIFEST-077
- GOAL: Further WIM-Servicer-0.1.0.ps1: satisfy Part 11 step 9 — emit a structured evidence manifest (inputs/hashes, catalogue hash, per-setting before/after, tool versions, timestamps, verifier output).
- DELIVERED: `Write-EvidenceManifest` (JSON-lines, UTF-8 no BOM, LF; run envelope + per-setting desired/before/after/passed records); `-EvidenceManifestPath` parameter (validated, CreateNew reservation so never overwritten, refused if exists, gated away from WhatIf); per-setting capture in SOFTWARE write loop (before via read) + verify loop (after/passed by index), and WPBT before/after. Final image SHA-256 captured after unmount (only when manifest requested). Emission from `finally` on every exit path; reserved path never clobbered.
- VERIFIED: python3 -m unittest discover -s tests PASS (161, +3 WS1 manifest contract); turn_check --fast PASS; BOM intact on both touched .ps1 (restored after edit_file stripped it); git diff --check clean; brace/paren/bracket balance OK; 39 functions. PS 5.1 parse/analyzer/Pester + preview R5 are CI-only (no local pwsh); added code uses only 5.1-compatible constructs (manual banned-syntax self-check clean). Preview harness extended to assert (R5) a real run emits a valid manifest whose source_sha256 matches the WIM, and a reused path is refused with the original intact.
- Honest limits: manifest records bytes written, not runtime/boot/firmware behavior (R7 human gate). WPBT/MDM behaviors remain UNVERIFIED (readback!=behavior), unchanged. Reference hash + source hash flows reused from T76.
- CI: NOT yet pushed; parse+analyzer+Pester+R5b+preview are Windows-CI gates on this branch. Local R0 green.

## T111 (2026-12-13) — reviewer findings closed, verified locally only

- SCOPE: `Invoke-EnrollmentRemediation.ps1`, `WIM-Servicer-0.1.0.ps1`, `tests/*`, `docs/*`, `README.md`, `.github/workflows/windows-powershell51-parse.yml`, new `.gitattributes`, `.gitignore`, `state/*`. No branch, commit, PR, or merge created; nothing pushed.
- WS2 FIXED: (1) exit-code class is mapped *before* the non-terminating diagnostic, so a refusal can no longer surface as undocumented `1`; (2) every removal requires a verified SHA-256 backup or aborts, `Backup-RegistryKey` converts `Registry::`/`HKLM:` provider paths, refuses an existing destination, quotes each native fragment, and throws with a hash on success; (3) certificate removal discloses `Unrestorable` instead of implying restore; (4) inventory redacts UPN/tenant/device by default with `-IncludeIncidentIdentifiers` as an explicit opt-in; (5) only positively `linked` attribution auto-plans (`possibly-linked`/`unknown` retained); (6) `reg.exe`/`wevtutil` arguments quoted via `Assert-NativeArgumentFragment`; (7) `-WhatIf` previews compute the intended output path without any write; (8) dot-source guard added so phase functions load offline without running the main flow.
- WS1 FIXED: `Get-PolicyCatalog` refuses a missing or `-ne 1` `schema_version` and a duplicate `hive|path|name`; four dead `if ($true)` wrappers removed; dangling `docs/wpbt-evidence.md` citation replaced with docs that exist.
- DOCS TRUTHED: README, `docs/operator-runbook.md`, `docs/human-validation-checklist.md` claimed the catalogue does not write `AutoEnrollMDM`/`DisableRegistration`/`BlockAADWorkplaceJoin`. It does (catalogue positions 79/80/147, category `AntiMDM`, applied unless `-SkipAntiMDM`). The portable guard that had pinned the false sentence was corrected in the same change and still rejects any "presence = blocked enrollment" claim.
- GATES ADDED: `.gitattributes` (LF + BOM-safe checkout; the suite's LF/BOM contracts would otherwise break on a Windows autocrlf clone), `.gitignore` for run outputs, CI `state` job running `validate_state` + `turn_check --fast`/`--mutate`, `permissions: read`, per-job `timeout-minutes`, `paths-ignore`, `concurrency`. The workflow-step guard was scoped to `steps:` bodies after it false-positived on `paths-ignore` arrays. The preview harness had a self-comparing fixture-hash assertion; it now re-hashes.
- VERIFIED (local): `python3 -m unittest discover -s tests` → **240 tests, OK** (baseline 215); `tools/turn_check.py --fast` OK; `tools/turn_check.py --mutate` both checks passed; `validate_state.py` OK; `git diff --check` clean; 0 broken markdown links; BOM/CRLF/balance re-verified on every changed PowerShell file.
- UNEXECUTED (no PowerShell/DISM host here; `gh run list --branch <current>` is empty): parser (R1), PSScriptAnalyzer (R2), Pester (R4), preview harness (R5), DISM mount/service/discard/rollback, boot/OOBE, firmware, live lab, and every CI job. Every such claim in this turn is static source-contract only.
- NO image, registry hive, endpoint, tenant, firmware, or external service was read or modified. Rollback: revert the files in scope to `b4c8379`.
