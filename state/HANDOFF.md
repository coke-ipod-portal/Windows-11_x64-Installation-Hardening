# HANDOFF (<=25 lines) — current slice
Branch: arena/9db1fc72-windows-11-x64-installation-ha; base f99e4da (merge of PR #16 into main).
PR #19 OPEN per explicit user request: https://github.com/coke-ipod-portal/Windows-11_x64-Installation-Hardening/pull/19
(base main a2990d7, MERGEABLE/CLEAN; PR-head CI green 4/4 on heads 3162de9, 31992c2, 34f2e2b, 4746913;
runs 49741115268, 49743950896, 49744466026, 49749254867).
PR #18 MERGED by operator (head c76e64d, merged as a2990d7); PR #17 earlier MERGED. Merge/close stays operator-only.
Slice: UEFI NVRAM discovery/removal audit per user directive — the NT path called InformationClass=1
(names-only) with mismatched field offsets, so full discovery silently degraded to the 19-name curated probe
list; fixed: ConvertFrom-NtEnumBuffer parses VARIABLE_NAME_AND_VALUE per phnt/WDK (ValueOffset@4,
ValueLength@8, Attributes@12, GUID@16, Name@32, Value@ValueOffset), Get-NvramEnumeration calls class 2 with
a bounded resize retry; cleanup records proven-absent candidates as already-absent (no firmware write) and
counts satisfied = deleted-verified + already-absent for ok/partial/blocked status.
Evidence: claims NVRAM-ENUM-VALUES-007 + NVRAM-DELETE-DOC-008 (zero-length delete upgraded UNVERIFIED ->
SOURCED via HP docs + phnt NtSet doc-comment), recheck_by 2027-03-15; CLAIMS.csv 117 data rows.
Docs: research matrix class-1 supersession + delete upgrade amendments, 2 new source rows; README count pin 440.
Tests: 440/440 unittest (test_nvram_coverage.py 26 contracts); FirstBootPayload.Tests.ps1 +4 Its (synthetic
two-record parse, bounds throws, step order, EnrollmentOnly); test_audit_fixes.py status-math updated.
CI: run 49748724536 parse failed (new Pester Describe lacked dot-source; Describes don't share BeforeAll) ->
fixed 4746913; run 49749254867 green 4/4 (state, portable-tests 440, parse, r5b). Ledger fp row
R4-NVRAM-DESCRIBE-SCOPE-2026-12-15 (GUARDS at LIMIT -> mapping in row).
Optimizer: `run --suite all` 100.0/100.0 round 0 early stop; validate_state VS_OK; turn_check --mutate OK.
Guards 20/20 = LIMIT; queue 6 blocked (5 gate:human, 1 evidence-exhausted). R7 = gate:human.
Next: operator reviews/merges PR #19; then executes docs/human-validation-checklist.md (R7). Queue items stay human-gated.
