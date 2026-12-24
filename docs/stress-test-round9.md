# Round 9 — native exit-code reset (R-1) and layout

Status: local gates green; Windows CI for the pushed commit is the only execution evidence for PowerShell
items. Anything marked UNEXECUTED has not been run.

## Spec read
`merged-windows-engineering-prompt.md` re-verified at 6,615 lines (same as the full read in round 8).

## Repository classification
Mature, with partial spec coverage (see round 8). Layout gaps closed in this round: `fixtures/` and
`docs/archive/` created with `.gitkeep`. `ci/` created with a README.

## Decisions
- **Workflow location (round 8, question 1 answer "a"):** the workflow stays in `.github/workflows/`.
  `ci/` holds support notes only. GitHub Actions does not run workflows from any other path.
- **Catalogue format (round 8, question 2):** JSON catalogues are kept; no `.psd1` duplicates are added.
  §11.1 permits validated JSON equivalents. Two sources for one catalogue would drift.
- **Atomic crosswalk (round 8, question 4):** deferred to a later round. Part III item stays unchecked.

## R-1: `$LASTEXITCODE` reset in `Invoke-NativeCommand`
- Problem (source review): `$code` is read from `$LASTEXITCODE` with no reset before the call. If the
  executable fails to start, a stale value from an earlier native call can pass the null guard.
- Change: `$global:LASTEXITCODE = $null` immediately before the native call (product, 3 lines, BOM kept).
- Prerelease copy resynced byte-for-byte.
- Tests: `tests/test_round9_native_exitcode.py` (source contract plus three negative controls).
- Identity pins refreshed (`tools/deliverables.py --refresh`, `tools/release_status.py --repin`).
  README test count 1047 → 1052.

## Local verification (agent sandbox)
- `python3 -m unittest discover -s tests`: 1052 run, OK, 5 skipped.
- The 5 skips are the PowerShell-runtime checks (R1 parser, R2 PSScriptAnalyzer, R4 Pester).

## UNEXECUTED / Blocked
- **PowerShell 5.1 behaviour of R-1** (that a process which fails to start now throws the
  "did not return an exit code" error): UNEXECUTED. Human/CI gate.
- Pester run locally: UNEXECUTED (CI only).
- PSScriptAnalyzer locally: UNEXECUTED (CI only).
- Windows CI on `dbecbb6` (push run `51512674203`, PR run `51512679734`): all five jobs passed
  (parse, analyzer-pwsh, portable-tests, state, r5b). This shows the edited file parses and passes the
  pinned analyzer. No test exercises the new failure-to-start path, so R-1's runtime effect is still
  UNEXECUTED.
- DISM/WIM mounting, offline hive edits, firmware observation, OOBE/first boot, reboots: UNEXECUTED,
  human gates (see `docs/CHECKLIST.md`).

## Gaps recorded
- Engineering ledger entry for R-1 not appended in this round (ledger rows need a matching
  `state/PROBLEMS.jsonl` fingerprint). Follow-up.
- Atomic crosswalk of all ten source files: deferred (round 8 Q4).
