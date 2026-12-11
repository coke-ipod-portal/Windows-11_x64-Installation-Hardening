# TURNLOG (recent; archive older entries)

## T61 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ b732970)
- Product (PS1): added read-only `Get-OfflineTimeProviderInventory` (SYSTEM ControlSet\Services\W32Time\TimeProviders subkey+value enumeration; bounded; no writes/classification) wired before WPBT write. Updated docs.
- Tests/harness: PS harness time-provider marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + harness-marker match. Fixed print-monitor validator boundary.
- Local: turn_check --fast PASS; unittest PASS (30). BOM restored after edit_file strips.
- CI: 48700906140 (head 216a8d4) SUCCESS; 48701050312 (state 7ec5944) SUCCESS.

## T62 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 7ec5944)
- Verification-gap closure (tests/harness only; no product-script behavior change).
- Python: added source-contract validators + positive + removed-wiring negative + harness-marker-match tests for RunKey, ShellFolder, Certificate, and AppInit inventory surfaces (12 new tests; 42 total).
- PS harness: added marker/order + missing-wiring negative controls for RunKey, ShellFolder, Certificate, AppInit (wired-before-policy-writes).
- Local: turn_check --fast PASS; unittest PASS (42). git diff --check clean.
- CI: 48702901620 (Windows PowerShell 5.1 parse, head a978793) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
