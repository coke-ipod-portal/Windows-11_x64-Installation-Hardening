# STATE (digest, overwrite each turn)

## Current slice — 31st increment (2026-12-19): WS2 plan class-registry/coverage hash binding (887 tests); PR #32 OPEN

**Directive:** standing defensive-Windows-engineering spec re-read. The WS2 plan bound only the inventory hash, so a reviewed plan could not detect a changed component-class registry or coverage record, and the WS1 evidence manifest recorded `class_registry_*` but no coverage pointer/hash (spec sections 8/13/7). Close the binding gap portably; class-sweep execution stays a separate Windows-gated slice; spec-precedence and safety rules unchanged.

**Intake:** clean tree on `arena/5576eaa1-windows-11-x64-installation-ha` @ `f31a29f` (30th closeout); `resume_brief` PASS; both CI pairs on `f31a29f` green 5/5; HANDOFF matched reality.

**Implemented:**
- `Get-WS2PlanRegistryBinding` — read-only SHA-256 of adjacent `catalog/classes.json` + `state/COVERAGE.json`; refuses the Plan phase (`PlanFailed`) when either file is missing, so no unbound plan is written.
- `Assert-WS2PlanRegistryBinding` — `PhaseGate` refusals for a reviewed plan missing `ClassRegistrySha256`/`CoverageSha256` or whose current file hashes differ; called from the Apply pre-mount gate before any hive loads (spec section 8 "refuses to run against a registry whose hash differs from the plan's").
- WS2 Plan object carries `ClassRegistryPath`/`ClassRegistrySha256`/`CoveragePath`/`CoverageSha256` beside `InventoryHash` (spec section 13 Phase 2: bound to inventory AND coverage hash).
- WS1 evidence manifest gains null-safe `coverage_path`/`coverage_sha256` beside `class_registry_*` (spec section 7 step 11 / G7).
- Tests: `test_plan_snapshot_guard` binding contract (+ordering +2 negative controls), `test_class_registry` coverage-manifest contract, new Pester Describe `WS2 plan registry and coverage binding` with 7 runtime tests (bindings equal `Get-FileHash`, acceptance, missing-binding refusals, tampered-hash refusals, scratch-copy `PlanFailed` refusals for both files); required-function list += the two helpers.
- Docs: README plan step/gates/phase description/tiered mapping; ws2-artifact-matrix Plan+Apply rows; research-matrix WS2-PLAN/WS2-APPLY rows.

**Data:** DELTA `CHG-0003` (S01,S11,S12,S24,S25,S26,S29,S33,S35,S39); ledger `IMPL-CLASS-PLANBIND-31-2026-12-19` (LEDGER **176**); CLAIMS **201** unchanged; README R0 pin 885 -> **887**; QUEUE 7 blocked; no catalogue/COVERAGE/class-row changes (35 `not-enumerable`, gate:human).

**Receipts (local):** 887 tests OK(5); validate OK; turn_check --fast 0 + --mutate 0; verify 20+1; resume PASS; `git diff --check` clean. Content commit `68eb809` push run `50447279429` + pull_request `50447283918` both green 5/5 (parse/state/portable/analyzer/r5b incl. the new Pester Describe).

**Next:** closeout repoint + `CLASS-SWEEP-EXEC-002` (Windows-gated enumeration execution) per `state/INTENT.json`; operator merge of PR #32 (operator-only).
