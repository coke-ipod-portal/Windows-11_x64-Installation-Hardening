# TURNLOG (recent; archive older entries)

## T64 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 0fe2916)
- Intake: reconciled git-pointer desync (reset to origin/0fe2916; content matched). CI 48708281311 green.
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added contract validators + tests for FirewallRules and Service/driver inventories (SYSTEM hive; wired before WPBT) — 6 new tests; 54 total.
- PS harness: added marker/order + missing-wiring negative controls for FirewallRules and Service/driver.
- Local: turn_check --fast PASS; unittest PASS (54). CI: 48727634651 (4705069) SUCCESS; 48727784522 (e857b31 state) SUCCESS.

## T65 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ e857b31)
- Intake: reconciled git-pointer desync (reset to origin/e857b31; content matched). CI 48727784522 green.
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added contract validators + positive/removed-wiring-negative/harness-marker-match tests for DefaultHiveCandidate (metadata-only; no hive load/read; reparse-point guard) and StartupFolder (filesystem walk; reparse-point guard; no shortcut resolve/launch) — 6 new tests; 60 total.
- PS harness: added marker/order + missing-wiring negative controls for DefaultHiveCandidate and StartupFolder.
- Local: turn_check --fast PASS; unittest PASS (60). git diff --check clean.
- CI: 48813984460 (Windows PowerShell 5.1 parse, head 2c67fca) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
