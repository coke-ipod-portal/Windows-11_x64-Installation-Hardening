# STATE

## Current slice
- Branch: `arena/53ba76d3-windows-11-x64-installation-ha` (base `40808d7`; **PR #37 OPEN**, operator merge only).
- Active slice: `V9-AUTH-RECORD-001` (Turn 46, `state/INTENT.json`, `DELTA CHG-0018`, `LEDGER IMPL-AUTH01-001-46-2026-12-22`, `DECISIONS DEC-AUTH01-001`).
- Product: `WIM-Servicer-1.0.0.ps1` changed this slice — AUTH-01 authorization-record builder/validator + pre-write PhaseGate + `authorization_record` evidence for WS2 Apply; version stays `1.0.0` (repository-established; single active file; SHA-256 re-pinned in `state/RELEASE.json` + `state/ENVIRONMENT.json`). PromptVersion `9.0.1` (merged).
- Governing spec: **merged v9.0.1** — `state/REQUIREMENTS.json` 197 rules unchanged + 33 tracked requirements; §34 R01–R25 dispositions now 23 Implemented / 2 Verified / 0 Pending (`MERGED-R08` Implemented this slice); `MERGED-FBR01` + `MERGED-PARTIII-XWALK` remain Blocked; reductions: [].
- CI at head: `50f8f77` run `51104458101` (push, green 5/5; PR #37 checks green on the same run; closeout pair follows).
- Schemas/registries: 36 classes x 29 fields, 197 v9 rules + 33 tracked requirements, 9 goals x 11 fields, 5 capabilities x 17 fields, 30/30 state files, 68 surfaces (`S01`–`S68`).
- Battery (local, turn 46): **973 tests OK(5 skipped)**; `validate_state` OK; `turn_check --mutate` 4/4; `verify.py` 20+1; `validate_v8_invariants` OK (I01-I60); `regen_surfaces --check` OK; `resume_brief --full` PASS; `git diff --check` clean.
- AUTH-01 record behavior is portable-static + Pester-CI evidence; a real mounted-image Apply remains R7 gate:human. WS1 servicing keeps switch/backup gates without an AUTH-01 record (schema reusable later).
- Checklist: `docs/CHECKLIST.md` 84/84 filled, 0 open, §23.6 sign-off template (document completion != R7 execution).
- Blocked queue items (8) remain blocked pending Windows/WIM/UEFI/lab-tenant R7 human evidence or the crosswalk source archive; the next automatable increment is selected at intake (HANDOFF-tracked per turn-44 convention).
