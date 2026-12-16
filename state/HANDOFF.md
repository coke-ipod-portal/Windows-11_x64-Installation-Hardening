# HANDOFF — spec-18 ledger rows for the session's two real CI failures

- Branch `arena/9db1fc72-windows-11-x64-installation-ha`; PR #19 intake head `1b97da5` -> code head `a21d94d` (this turn's RECORD commit lands as branch head afterwards; verify with `gh pr view 19`), MERGEABLE/CLEAN; base `f99e4da`.
- Slice commit `a21d94d`: appended LEDGER rows `R4-SPECIALIZE-CONFIG-DRIFT-2026-12-15` (fp `eb8b9b8b7220`) and `R1-DOUBLE-BOM-PARSE-2026-12-15` (fp `a09abbcf6b18`) for the two real CI failures this session had guards for but never recorded (spec section 18); LEDGER **145 rows**.
- GUARDS amended in place (still **20 non-blank**): `G-BOM` forbids read_text+prepend and requires exactly-once BOM; `G-EVIDENCE-PROVENANCE` pins emission-config byte-stability with both ledger ids.
- Stale field fixed: roadmap re-verification test count 477 -> **482**.
- CI on `a21d94d`: runs `49795437810` + `49795450122` both GREEN 4/4 (state, portable-tests **482**, parse R1/R2/R4, r5b). All prior slice heads green.
- Verification: 482 tests OK; optimizer `run --suite all` **100.0** early stop problems=0; `turn_check --mutate` 4/4; `validate_state` OK; `verify.py` 20 pass/1 skip; `git diff --check` clean; product BOM exactly once + LF-only; README pin **482**.
- Prior slices on the same PR: ADMX utilization (`928e608`, CLAIMS **127**, inventory doc + semantic cross-check + false-claim correction), review pass (`ab238fb`/`045dbbb`/`733e6a4`), residual-risk overhaul (`c0ba196`/`e2506a9`/`47e271b`).
- QUEUE: 6 items ALL blocked (B-DIRECT-PATH evidence-exhausted; 5 gate:human: WS2-runtime, real-image service, catalogue runtime, target metadata, default-user hive). Recheck gate 2027-03-13/15.
- Inherently non-fixable (unchanged): R7 no real image, policy!=enforcement, NVRAM enum undocumented, APDP UEFI Tier C, signing-vs-hash, egress runtime pickup.
- Next: any newly surfaced feasible item; README count pin moves with the test count (now 482); merge/close PR #19 operator-only.
