# TURNLOG (recent; archive older entries)

## T58 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 22d2912)
- Product (PS1): added read-only `Get-OfflineWinlogonPersistenceInventory` (SOFTWARE Winlogon Shell/Userinit/Taskman; data reader; no writes/classification) wired before policy writes. Updated `docs/offline-inventory-coverage.md`.
- Tests/harness: PS harness marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match; BOM-presence test + stripped-BOM negative control.
- Learning: edit_file stripped UTF-8 BOM from PS1 again (recurrence of T56); restored; ledger TOOL-BOM-STRIP-001 (b69a800c19e7, recurrence_count=1) + GUARDS G-BOM + BOM test guard.
- Local: `turn_check --fast` PASS; `unittest` PASS (20). CI: 48669601935 SUCCESS.

## T59 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 797ba0c)
- Intake: HANDOFF/STATE reconciled; branch+HEAD match; CI green (48669797137); fast gate PASS (20 tests).
- Product (PS1): added read-only `Get-OfflineLsaPersistenceInventory` (SYSTEM ControlSet\Control\Lsa named values Authentication/Notification/Security Packages; data reader; no writes/classification) wired before WPBT write. Updated `docs/offline-inventory-coverage.md`.
- Tests/harness: PS harness LSA marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match.
- Local: `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (24). `git diff --check` clean. BOM restored after edit_file strip.
- CI: run 48670559040 on 0202f86 SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning only.
