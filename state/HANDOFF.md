# HANDOFF — double-check slice: stale-pin corrections + all-suite held-out guard

- Branch `arena/9db1fc72-windows-11-x64-installation-ha`; PR #19 intake head `caea7ab` -> correction head `7ca155a` (this RECORD lands as head; verify `gh pr view 19`), MERGEABLE/CLEAN; base `f99e4da`.
- Finding fixed in `7ca155a`: optimizer held-out `prompt-catalogue-tier-window` pinned 159 rows/README token (held_out 93.75 while the prior receipt quoted evolve-only 100.0) -> dynamic `EXPECTED_STATIC_ROWS` pin + `'N static'` README token; e2e now asserts suite=all held_out == 100.0; docs drift corrected (catalogue description, runbook, residual-risk, ws2-matrix 159->164; roadmap F5 label 153->64; inspection row -> 164 rows/161 Policies/99 SOURCED/64 VL/1 UNVERIFIED).
- Ledger `OPT-HELDOUT-PIN-DRIFT-2026-12-15` (fp `4b0820f8915f`) -> LEDGER **147 rows**.
- Receipts after fix: `run --suite all` **evolve 17/17 100.0 + held_out 16/16 100.0**, problems 0; per-suite matrix all 100.0; 482 tests OK; turn_check --mutate 4/4; validate_state OK; verify.py 20+1; BOM once/LF-only; diff-check clean.
- CI on `7ca155a`: runs **49811580869 + 49811595533 both GREEN 4/4** (prior green pairs: `caea7ab` 49806362366+49806377603, `f2544d5` 49805313237+49805332629; `f2396d0` parse fail fixed in `f2544d5`).
- Research-slice content unchanged: catalogue **164** (on 94 / off 69 / opt-in 1), CLAIMS **131**, rows W1-0160..W1-0164, opt-in `-EnableNetworkProtection`.
- GUARDS **20/20** (unchanged); QUEUE 6 blocked; README pin **482**.
- Verification rule: optimizer receipts must cite BOTH `evolve_curve` and `held_out_curve`; structural e2e does not cover prompt_compliance pins (now guarded in `test_crsi_optimizer`).
- WS2: no change this slice (five rows remain Tier A/W1). Next: any newly feasible queue item; catalogue row-count changes must move DotSource pins (164/98) + README `'N static'` + EXPECTED_STATIC_ROWS together; merge/close PR #19 operator-only.
