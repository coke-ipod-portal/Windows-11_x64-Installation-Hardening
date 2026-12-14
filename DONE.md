# DONE checklist — machine-readable status

Legend: `[x]` completed with evidence recorded; `[ ]` incomplete or not reached. Human-gated items remain unchecked and are tracked in `state/BLOCKERS.md`. This file does not certify production readiness.

## Deliverables
- [ ] Complete single-file production logic for WS1+WS2 in `WIM-Servicer-0.1.0.ps1`; separate WS2 production files retired only after equivalence proof.
- [x] README with scope, safety limits, usage and verification disclosure (`README.md`; verify checklist alignment each increment).
- [x] Research-and-coverage matrix (`docs/research-and-coverage-matrix.md`; evidence limitations remain).
- [x] Settings catalogue and schema (`WIM-Servicer-Catalogue.json`, tests/schema files; row/source audits recorded).
- [x] WS2 artifact-category and phase matrix (`docs/ws2-artifact-matrix.md`; current implementation limits explicit).
- [x] Automated tests, Pester assets and analyzer configuration exist; current tree Windows runtime status remains unverified (`tests/`, `.github/workflows/`, analyzer settings).
- [x] One-command portable verifier (`verify.py`) runs the contract suite, state validation, and mutation controls; PowerShell-only rungs are reported as skipped when unavailable.
- [x] Engineering ledger (`state/LEDGER.jsonl`) records observed failures/fixes; do not imply complete independent review.
- [x] Residual risk and limitations are documented (`README.md`, `docs/residual-risk.md`, coverage docs, `state/HANDOFF.md`).
- [x] One consolidated executable human checklist exists at the end of final docs (`docs/human-validation-checklist.md`).

## WS1 pipeline
- [x] Source validation/hash and source-preservation contract in code/static tests; runtime not reached.
- [x] Format inspection and split-WIM refusal contract; Windows behavior not reached.
- [x] Dedicated working-copy flow and hash contract; Windows behavior not reached.
- [x] Mount/preflight/cleanup implementation and source contracts; Windows behavior not reached.
- [x] Offline hive load/control-set/cleanup logic and static checks; runtime not reached.
- [x] Catalogue application and nested offline adapter outcomes present; runtime not reached.
- [x] Verification/readback, hive unload and commit/discard guards present; runtime not reached.
- [x] Manifest, source/output hash and cleanup evidence are documented/tested statically; real servicing not reached.

## WS2 phases (live route remains deliberately fail-closed)
- [x] Inventory source functions and offline inventory adapter/result documented.
- [x] Plan source functions and offline catalogue planning/result documented.
- [x] Risk Gate live guard and offline source/copy/hash/cleanup/verification/disposition/recovery checks documented and statically guarded.
- [x] Apply source functions copied; offline artifact removal is explicitly Blocked; public live route does not dispatch.
- [x] Re-enrollment reduction declared as phase; live writer blocked; offline status tied to actual catalogue commit/discard.
- [x] Verify source functions copied; offline result reports verification state; no runtime behavior claim.
- [x] Rollback source functions copied; offline discard/working-copy recovery distinction documented; no runtime claim.
- [ ] Complete live/offline equivalence, unify dispatch, and retire standalone production path.

## Verification ladder
- [x] R0 current-tree portable checks run: `python -m unittest discover -s tests -v` -> 349 passed; `python tools/validate_state.py` -> passed; `python tools/turn_check.py --fast` -> 349 passed; `python tools/turn_check.py --mutate` -> both controls passed; `git diff --check` -> passed. Unit suite includes portable banned-syntax and negative-control checks. Runtime label: Linux/Python 3.11.2, not Windows PowerShell.
- [ ] R1 Windows PowerShell 5.1 parser; not available in this Linux sandbox (see `state/BLOCKERS.md`).
- [ ] R2 PSScriptAnalyzer targeting 5.1; not available locally; current branch CI was not dispatched.
- [x] R3 catalogue contract/documentation cross-checks run on current tree: `python -m unittest tests.test_ws1_catalogue_contract tests.test_ws1_catalogue_documentation -v` -> 50 passed (portable static/schema validation; not PowerShell runtime).
- [ ] R4 Pester on current tree; no PowerShell host locally; current branch CI was not dispatched.
- [ ] R5 current-tree behavior/failure-injection and mock verification; existing assets/evidence are historical or static and must not be represented as current-tree runtime proof.
- [x] R5b portable rejection paths: `python -m unittest tests.test_r5b_hive_verify -v` -> 15 passed (rejection validation only; no independent parse).
- [ ] R5b independent parser against an actual exported/fixture hive; no hive fixture or regipy/hivex parser available locally. Historical CI fixture evidence is not current-turn execution.
- [ ] R6 green CI on current branch/current commit; no current-branch run dispatched.
- [ ] R7 real Windows/image/OOBE/firmware/live lab; human gate only.

## State and closeout
- [x] Every remaining finishable portable/local item is complete or explicitly recorded; unresolved queue items are blocked on primary-source access or Windows/CI/image/lab evidence in `state/BLOCKERS.md`. The required single-file architecture is not complete, so no readiness claim is made.
- [x] `state/BLOCKERS.md` tracks each unavailable Windows/CI/hive/live environment gate.
- [x] `state/HANDOFF.md`, intent, ledger, and platform reflect latest verified state.
- [x] Queue reconciled: 8 completed records appended to `state/QUEUE-ARCHIVE.jsonl`; 5 active unresolved items remain, all blocked with reasons; strict state validation passed.
