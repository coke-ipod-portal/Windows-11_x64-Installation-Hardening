# TURNLOG (recent; archive older entries)

## T66 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ bee20f7)
- Intake: clean tree @ bee20f7 (no desync). CI 48814217951 green.
- Safety-contract closure (tests/harness only).
- Python: unload-before-commit contract validator (SYSTEM+SOFTWARE dismount before DISM /Commit; dismount throws on failure; cleanup AllowMissing after commit) + positive + removed-main-flow-SOFTWARE-dismount negative control + harness-marker match — 3 new tests; 63 total.
- PS harness: unload-before-commit marker/order + negative control.
- Local: turn_check --fast PASS; unittest PASS (63). CI: 48815279806 (5792102) SUCCESS; 48815594472 (118a0e3 state) SUCCESS.

## T67 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 118a0e3)
- Intake: clean tree @ 118a0e3. CI 48815594472 green.
- Safety-contract closure (tests/harness only).
- Python: added backup-before-mount (copy+SHA256 before DISM mount) and doCommit-gate (Discard/WhatIf prevents /Commit path) contract validators + positive/negative/harness-marker tests — 6 new tests.
- PS harness: added marker/order + negative controls for both.
- CI failure: 48818093912 (0d34db5) parse FAILED (exit 1; log EOF). Root cause: double-quoted PS harness markers interpolated $ vars (model, fp b74bb9433611). Fixed (single-quoted literals + adjusted Python cross-check) + added guard test.
- Local: turn_check --fast PASS; unittest PASS (70). git diff --check clean.
- CI: 48818949864 (Windows PowerShell 5.1 parse, head e127ed2) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
