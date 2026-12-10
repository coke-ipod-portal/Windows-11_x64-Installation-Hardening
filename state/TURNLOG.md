# TURNLOG (recent; archive older entries)

## T56 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 26e494b base)
- Intake: stale INTENT (wrong branch/head) corrected; STATE diary replaced with digest; 31 done queue items archived; HANDOFF/GUARDS/TURNLOG created. No CI run on this branch.
- Anti-thrash resolution: SEC-MDM-AUTOENROLL-DIRECTPATH-004 marked blocked(evidence-exhausted) after 3 source classes (MS Learn primary docs; 236 official/operator-confirmed Sep-2026 ADMX templates parsed/searched; bounded searches). No unsupported direct-path write.
- Product: added read-only `Get-OfflineEnrollmentInventory` for SOFTWARE `Microsoft\Enrollments` (presence/count metadata only; no entry names/values emitted; no cleanup), wired before policy writes. Updated `docs/offline-inventory-coverage.md`.
- Tests: added source-contract positive + removed-wiring negative control. `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (12). `git diff --check` clean.
- CI: run 48667306550 on 822452f SUCCESS (portable-tests + parse + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning (non-failure). State-only 973cfd7 also green (48667531402).

## T57 — 2026-12-10 (arena/05c30420-windows-11-x64-installation-ha @ 973cfd7)
- Intake: HANDOFF/STATE/INTENT/QUEUE reconciled; branch+HEAD match; CI green on prior commits; fast gate PASS (12 tests).
- Guard hardening (G3/G6/G7): added Python negative control proving enrollment-inventory contract rejects leaked `SubKeyName` emission; added PS parse-harness enrollment marker/order check + missing-wiring negative control; added Python test confirming harness markers/negative control.
- Local: `python3 tools/turn_check.py --fast` PASS; `python3 -m unittest discover -s tests -v` PASS (14). `git diff --check` clean.
- CI: run 48668212982 on 88956bf SUCCESS (portable-tests + parse/malformed-negative-control + Windows fixture green). Annotation: checkout@v4 Node 20 deprecation warning only.
