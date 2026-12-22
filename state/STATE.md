# STATE

## Current slice
- Branch: `arena/53ba76d3-windows-11-x64-installation-ha` (base `40808d7`; **PR #36 OPEN**, operator merge only).
- Active slice: `MERGED901-ADOPT-001` (Turn 45, `state/INTENT.json`, `DELTA CHG-0017`, `LEDGER IMPL-MERGED901-ADOPT-001-45-2026-12-22`, `DECISIONS DEC-MERGED901-001`).
- Product: `WIM-Servicer-1.0.0.ps1` untouched this slice — version stays `1.0.0` (repository-established version; ARCH-01/I15 reject duplicate active production files). PromptVersion `9.0.1` (merged) recorded in `state/ENVIRONMENT.json`.
- Governing spec: **merged v9.0.1** (v9.0.0 sections 0-33 byte-identical except Version header — executed diff against the supplied v9.0.0 text; §34 R01-R25 + Part III added) — `state/REQUIREMENTS.json` carries the 197-rule registry unchanged plus 27 tracked MERGED-* records (R01-R25: 22 Implemented / 2 Verified / 1 Pending; MERGED-FBR01 Blocked; MERGED-PARTIII-XWALK Blocked) and the `conservation.merged_901` record (reductions: []).
- Reconciliation: Part I/FBR-01 text is absent from both supplied merged files (heading scan, VERIFIED-LOCAL) although Part III references it; per merged §34.0 the stronger constraint governs, so SAFE-03 is un-narrowed and no first-boot firmware-removal capability is registered. Part III's unchecked exhaustive-crosswalk item is preserved as Blocked (queue `MERGED901-XWALK-001`), not claimed complete.
- CI at head: `74904a9` run `51086457424` (push, green 5/5); pull_request `51086479379` green 5/5 on the same head; pins repointed to that pair.
- Schemas/registries: 36 classes x 29 fields, 197 v9 rules + 33 tracked requirements, 9 goals x 11 fields, 5 capabilities x 17 fields, 30/30 state files, 68 surfaces (`S01`–`S68`).
- Battery (local, turn 45): **959 tests OK(5 skipped)**; `validate_state` OK; `turn_check --mutate` 4/4; `verify.py` 20+1; `validate_v8_invariants` OK (I01-I60); `regen_surfaces --check` OK; `resume_brief --full` PASS; `git diff --check` clean.
- Recorded gap (not a capability): AUTH-01 `AuthorizationId/Domain/Action/...` evidence-record schema is unimplemented in the product (`MERGED-R08` Pending) — next safe increment `V9-AUTH-RECORD-001` (queued todo).
- Checklist: `docs/CHECKLIST.md` 84/84 filled, 0 open, §23.6 sign-off template (document completion != R7 execution).
- Blocked queue items (8) remain blocked pending Windows/WIM/UEFI/lab-tenant R7 human evidence or the crosswalk source archive; the AUTH-01 next increment is tracked in HANDOFF (turn-44 convention: QUEUE stays all-blocked under the readiness claim).
