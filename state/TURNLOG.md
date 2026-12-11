# TURNLOG (recent; archive older entries)

## T60 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ f17fb0e)
- Product (PS1): added read-only `Get-OfflinePrintMonitorInventory` (SYSTEM ControlSet\Control\Print\Monitors subkey+value enumeration; bounded; no writes/classification) wired before WPBT write. Updated docs.
- Tests/harness: PS harness print-monitor marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + harness-marker match. Fixed $controlSet case in WPBT-order marker.
- Local: turn_check --fast PASS; unittest PASS (27). CI: 48671588870 SUCCESS.

## T61 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ b732970)
- Intake: reconciled stale local checkout (reset to origin tip b732970); tree clean. CI 48671777561 green.
- Product (PS1): added read-only `Get-OfflineTimeProviderInventory` (SYSTEM ControlSet\Services\W32Time\TimeProviders subkey+value enumeration; bounded; no writes/classification) wired before WPBT write. Updated docs.
- Tests/harness: PS harness time-provider marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + harness-marker match. Fixed print-monitor validator boundary.
- Local: turn_check --fast PASS; unittest PASS (30). BOM restored after edit_file strips.
- CI: 48700906140 (Windows PowerShell 5.1 parse, head 216a8d4) SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green; checkout@v4 Node20 deprecation annotation only).
