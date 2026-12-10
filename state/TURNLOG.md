# TURNLOG (recent; archive older entries)

## T59 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 797ba0c)
- Product (PS1): added read-only `Get-OfflineLsaPersistenceInventory` (SYSTEM ControlSet\Control\Lsa named values Authentication/Notification/Security Packages; data reader; no writes/classification) wired before WPBT write. Updated docs.
- Tests/harness: PS harness LSA marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match.
- Local: turn_check --fast PASS; unittest PASS (24). CI: 48670559040 SUCCESS.

## T60 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ f17fb0e)
- Intake: T59 closed green (48670559040).
- Product (PS1): added read-only `Get-OfflinePrintMonitorInventory` (SYSTEM ControlSet\Control\Print\Monitors subkey+value enumeration; bounded; no writes/classification) wired before WPBT write. Updated docs.
- Tests/harness: PS harness print-monitor marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + harness-marker match. Fixed case bug in LSA/print WPBT-order marker ($controlSet).
- Local: turn_check --fast PASS; unittest PASS (27). BOM restored after edit_file strips.
- CI: run 48671588870 on 83a1047 SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning only.
