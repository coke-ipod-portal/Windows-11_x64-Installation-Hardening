# HANDOFF (<=25 lines) — current slice
Branch: arena/9db1fc72-windows-11-x64-installation-ha; base f99e4da (merge of PR #16 into main).
PR #17 (head 4d26205) MERGED into main — operator action observed this slice via `gh pr view 17`;
the harness branch stays active for follow-up work. Reaching main again needs a fresh PR only if
the user asks; merge/close remains operator-only.
Slice: complete README.md rework (388 -> 944 lines) — security-researcher voice, plain-language
purpose + does/does-not scope, TOC, prerequisites, execution order, exhaustive parameter reference
for both parameter sets (OfflineImage 32 params, OfflineRemediation 14, plus common LogPath/WhatIf/
Confirm/Force), 30 numbered usage examples covering every switch and combination class (skip matrix,
tunables, four opt-ins, staging matrix, all five WS2 phases + risk-gate override, payload
emit/audit/restore), new backup/recovery/rollback section. Structure adapted from high-star
security READMEs (gitleaks 31.8k, nuclei 33.8k, trivy 40.3k stars; fetched 2026-12-15).
All test-pinned README contracts preserved: verbatim IR-warning blockquote (mutation-tested),
CI strings 49537740759/ac84538/6f72270 + Future-changes sentence, R0 row RUN — 404 tests pass,
WorkingCopyPath + in-place-refusal phrases (contiguous), catalogue/159/EnableUnverifiedWpbtValue/
-Force, nested tiered mapping tokens (7 codes, W1-W3, Authenticode, pinned); forbidden phrases absent.
Battery: 404/404 unittest; validate_state OK; verify.py 19 pass / 1 PS skip (incl. mutation
controls); optimizer run --suite all 17/17 evolve + 16/16 held_out at 100.0; diff --check clean.
Housekeeping: stale untracked .crsi-runs/ (914 MB recursive copies, ENAMETOOLONG) removed; optimizer
output redirected to /tmp/crsi-out so the workspace stays clean.
Guards unchanged (20/20); queue 6 blocked (5 gate:human, 1 evidence-exhausted). R1/R2/R4/R5/R5b =
windows-latest CI only; R7 = gate:human. Product WIM-Servicer-0.1.0.ps1 untouched.
CI GREEN: run 49707913818 on head df30c97 — state, parse (R1/R2/R4/R5), portable-tests (404), r5b 4/4.
Next: operator reviews the README slice and decides on a follow-up PR to main; R7 = docs/human-validation-checklist.md.
