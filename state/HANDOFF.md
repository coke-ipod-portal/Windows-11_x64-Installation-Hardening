# HANDOFF — research slice: five sourced provisions into the WS1 catalogue

- Branch `arena/9db1fc72-windows-11-x64-installation-ha`; PR #19 intake head `cf5987b` -> code heads `f2396d0` + `f2544d5` (this RECORD lands as head; verify `gh pr view 19`), MERGEABLE/CLEAN; base `f99e4da`.
- Slice `f2396d0`: five new catalogue rows (159 -> **164**; Hardening 32): W1-0160 Script Block Logging on, W1-0161 Network Protection off/opt-in (`-EnableNetworkProtection`), W1-0162 PUA block on, W1-0163 RDP NLA on, W1-0164 LLMNR off; claims +4 -> **131**; product param/filter/ws1Keys/warning; pins 159->164, non-file mappings 1->3, golden +5; semantic checker namespace-tolerant.
- CI CATCH+FIX `f2544d5`: parse job failed on `f2396d0` — DotSource Pester pins (159 rows / 94 default) are CI-only → moved to **164 / 98**, W1-0161 added to default-exclusion list, harness BOM restored; ledger `R4-CATALOGUE-PIN-DRIFT-2026-12-15` → LEDGER **146 rows**.
- Evidence: corpus mappings for SBL/NLA/LLMNR (incl. legacy-namespace PowerShellExecutionPolicy file); Learn pages + `microsoft/ActiveDirectoryTierModel` ADMX for PUA/NP — NOT vendored, corpus stays operator-pinned 236.
- Documented skips: Transcription, Module Logging, MAPS/sample-submission (rule-11), AutoPlay, LSA/SMB — rationale in TURNLOG/STATE.
- CI on `f2544d5`: runs **49805313237 + 49805332629 both GREEN 4/4**; failed pair on `f2396d0`: 49804436572 + 49804452359.
- Battery: 482 tests OK; optimizer `all` **100.0** problems=0; turn_check --mutate 4/4; validate_state OK; verify.py 20+1; product BOM exactly once + LF-only; README pin **482**.
- GUARDS **20/20** (unchanged); QUEUE 6 blocked; CLAIMS **131**; catalogue **164** (on 94 / off 69 / opt-in 1); roadmap/README counts updated.
- WS2 decision: no WS2 code change — five rows are Tier A/W1 offline values; only `Assert-NotWs1Parameters` gained `EnableNetworkProtection`; tier mapping unchanged (recorded in STATE/TURNLOG).
- Next: any newly feasible queue item; catalogue row-count changes must move DotSource pins (164/98) in the same commit; README count pin moves with the test count (482); merge/close PR #19 operator-only.
