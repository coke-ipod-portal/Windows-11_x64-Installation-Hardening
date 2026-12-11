# TURNLOG (recent; archive older entries)

## T63 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 2520817)
- Intake: reconciled git-pointer desync (local HEAD 26e494b while working tree matched origin/2520817); reset to origin tip. CI 48703050112 green.
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added contract validators + tests for AutoLogon (metadata-only; forbids KeySnapshot/data reader in wiring/body) and IFEO (inline RegistryPathInventory) — 6 new tests; 48 total.
- PS harness: added marker/order + missing-wiring negative controls for AutoLogon and IFEO.
- Local: turn_check --fast PASS; unittest PASS (48). CI: 48708136404 (9cf579f) SUCCESS; 48708281311 (0fe2916 state) SUCCESS.

## T64 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 0fe2916)
- Intake: reconciled git-pointer desync (reset to origin/0fe2916; content matched). CI 48708281311 green.
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added contract validators + positive/removed-wiring-negative/harness-marker-match tests for FirewallRules and Service/driver inventories (SYSTEM hive; wired before WPBT) — 6 new tests; 54 total.
- PS harness: added marker/order + missing-wiring negative controls for FirewallRules and Service/driver.
- Local: turn_check --fast PASS; unittest PASS (54). git diff --check clean.
- CI: 48727634651 (Windows PowerShell 5.1 parse, head 4705069) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
