# TURNLOG (recent; archive older entries)

## T62 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 7ec5944)
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added source-contract validators + positive + removed-wiring negative + harness-marker-match tests for RunKey, ShellFolder, Certificate, and AppInit inventory surfaces (12 new tests; 42 total).
- PS harness: added marker/order + missing-wiring negative controls for RunKey, ShellFolder, Certificate, AppInit (wired-before-policy-writes).
- Local: turn_check --fast PASS; unittest PASS (42). git diff --check clean.
- CI: 48702901620 (head a978793) SUCCESS; 48703050112 (state 2520817) SUCCESS.

## T63 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 2520817)
- Intake: reconciled git-pointer desync (local HEAD 26e494b while working tree matched origin/2520817); reset to origin tip. CI 48703050112 green.
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added source-contract validators + positive + removed-wiring negative + harness-marker-match tests for AutoLogon (metadata-only; forbids KeySnapshot/data reader in wiring/body) and IFEO (inline RegistryPathInventory; SubKey+Key snapshot readers) — 6 new tests; 48 total.
- PS harness: added marker/order + missing-wiring negative controls for AutoLogon and IFEO.
- Local: turn_check --fast PASS; unittest PASS (48). git diff --check clean.
- CI: 48708136404 (Windows PowerShell 5.1 parse, head 9cf579f) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
