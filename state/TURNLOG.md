# TURNLOG (recent; archive older entries)

## T65 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ e857b31)
- Intake: reconciled git-pointer desync (reset to origin/e857b31; content matched). CI 48727784522 green.
- Verification-gap closure (tests/harness only).
- Python: added contract validators + tests for DefaultHiveCandidate (metadata-only; no hive load/read) and StartupFolder (filesystem walk; reparse-point guard; no shortcut resolve/launch) — 6 new tests; 60 total.
- PS harness: added marker/order + missing-wiring negative controls for DefaultHiveCandidate and StartupFolder.
- Local: turn_check --fast PASS; unittest PASS (60). CI: 48813984460 (2c67fca) SUCCESS; 48814217951 (bee20f7 state) SUCCESS.

## T66 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ bee20f7)
- Intake: clean tree @ bee20f7 (no desync). CI 48814217951 green.
- Safety-contract closure (tests/harness only; no product-script behavior change).
- Python: added unload-before-commit contract validator (SYSTEM+SOFTWARE dismount before DISM /Commit, dismount throws on failure, cleanup AllowMissing after commit) + positive + removed-main-flow-SOFTWARE-dismount negative control + harness-marker match — 3 new tests; 63 total.
- PS harness: added unload-before-commit marker/order check + negative control (removes main-flow SOFTWARE dismount; requires ordering rejection).
- Local: turn_check --fast PASS; unittest PASS (63). git diff --check clean.
- CI: 48815279806 (Windows PowerShell 5.1 parse, head 5792102) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
