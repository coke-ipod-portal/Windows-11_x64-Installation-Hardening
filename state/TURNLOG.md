# TURNLOG (recent; archive older entries)

## T57 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 973cfd7)
- Intake: HANDOFF/STATE/INTENT/QUEUE reconciled; branch+HEAD match; CI green on prior commits; fast gate PASS (12 tests).
- Guard hardening (G3/G6/G7): added Python negative control proving enrollment-inventory contract rejects leaked `SubKeyName` emission; added PS parse-harness enrollment marker/order check + missing-wiring negative control; added Python test confirming harness markers/negative control.
- Local: `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (14). `git diff --check` clean.
- CI: run 48668212982 on 88956bf SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning only.

## T58 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 22d2912)
- Intake: HANDOFF/STATE reconciled; branch+HEAD match; CI green (48668413132); fast gate PASS (14 tests).
- Product (PS1): added read-only `Get-OfflineWinlogonPersistenceInventory` (SOFTWARE Winlogon Shell/Userinit/Taskman; data reader; no writes/classification) wired before policy writes. Updated `docs/offline-inventory-coverage.md`.
- Tests/harness: PS harness marker/order + missing-wiring negative control; Python contract validator + positive + removed-wiring negative + metadata-reader negative + harness-marker match; BOM-presence test + stripped-BOM negative control.
- Learning: edit_file stripped UTF-8 BOM from PS1 again (recurrence of T56); restored; ledger TOOL-BOM-STRIP-001 (b69a800c19e7, recurrence_count=1) + GUARDS G-BOM + BOM test guard.
- Local: `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (20). `git diff --check` clean.
- CI: run 48669601935 on 28cf191 SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning only.
