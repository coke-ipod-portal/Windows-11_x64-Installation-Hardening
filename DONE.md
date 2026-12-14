# DONE checklist — machine-readable status

Legend: `[x]` completed with evidence recorded; `[ ]` incomplete or not reached. Human-gated items remain unchecked and are tracked in `state/BLOCKERS.md`. This file does not certify production readiness.

## Repository review and implementation research (historical review-only request)
- [x] Review current branch, production boundaries, catalogue, CI and existing tests; prioritize concrete findings with file paths and evidence (`docs/repository-review-and-roadmap.md`).
- [x] Research primary sources for safety/architecture decisions and write an achievable roadmap without claiming Windows runtime behavior (`docs/repository-review-and-roadmap.md`).
- [x] Run the available read-only verifiers and record their exact results and gaps (`python3 verify.py`: 16 pass / 1 skip; independent unittest: 353 pass; no current-branch CI run observed).
- [x] Deliver the review and roadmap as one file; production changes were deferred to the separate implementation follow-up (`docs/repository-review-and-roadmap.md`).

## Implementation follow-up (current request)
- [x] Fix shipped offline catalogue path validation and add positive/negative regressions for all shipped static paths. Python and authored PowerShell 5.1/Pester fixtures exercise the positive catalogue and unsafe targets; runtime remains unexecuted.
- [x] Add bounded, read-only offline provisioning-package metadata inventory; filenames are redacted, reparse points skipped, contents never opened, and offline deletion remains Blocked. Portable and authored Windows fixture guards exist; Windows runtime remains unexecuted.
- [x] Reproduce the exact SPEC_WS2 IR warning in README and the canonical console (including the in-place containment-stopgap sentence); retain separate tenant/attacker non-contact wording. Seven portable exact/negative guards pass; Windows console-capture Pester is authored but unexecuted.
- [x] Fix standalone rollback typo, strict preview side effects, and duplicate WS2 behavior: standalone and modules now forward to the canonical implementation, whose rollback checks target/header/hash and writes exclusive reports.
- [x] Implement guarded single-file live dispatch and a three-value sourced policy adapter; standalone/modules are compatibility forwarding shims. Runtime equivalence remains a Windows gate (not a claim of verified behavior).
- [x] Add applicability/provenance, local-only discovery, evidence-manifest and distinct image working-copy safety follow-ups; reconcile stale branch evidence and preserve historical citations separately.
- [x] Update tests/docs/state and run every available verifier; Windows-only evidence remains explicitly gated. Portable test count is 383; authored Windows mocks include rollback/discovery, offline risk-manifest, parameter context boundary, strict preview native-DISM isolation and catalogue snapshot/path/manifest tests (27 authored Pester tests; unexecuted locally).

## Deliverables
- [x] Complete portable single-file production logic for WS1+WS2 in `WIM-Servicer-0.1.0.ps1`; standalone and modules are forwarding shims only. Behavioral equivalence remains a Windows-only gate; it is not a claim that Windows runtime was tested.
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
- [x] Catalogue application and nested offline adapter outcomes present; offline-only `-CataloguePath` captures one FileSystem JSON snapshot for plan/apply/manifest path/hash/schema; runtime not reached.
- [x] Verification/readback, hive unload and commit/discard guards present; runtime not reached.
- [x] Manifest, source/output hash and cleanup evidence are documented/tested statically; real servicing not reached.

## WS2 phases (guarded live dispatch; Windows runtime unverified)
- [x] Inventory source functions and offline inventory adapter/result documented.
- [x] Plan source functions and offline catalogue planning/result documented.
- [x] Risk Gate live guard and offline source/copy/hash/cleanup/verification/disposition/recovery checks documented and statically guarded.
- [x] Apply source functions are canonical; offline artifact removal is explicitly Blocked; live Apply requires `-AuthorizeLiveApply`, risk acknowledgement and verified plan/inventory snapshots.
- [x] Re-enrollment reduction is a guarded live phase: three sourced local Policies values, prior snapshots, explicit `-AuthorizeLivePolicyWrite`; offline status tied to actual catalogue commit/discard.
- [x] Verify source functions are canonical; offline result reports readback state; no runtime behavior claim.
- [x] Rollback source functions are canonical; live rollback requires explicit authorization and recorded hash/target-verified backups; offline discard/working-copy recovery distinction documented; no runtime claim.
- [x] Unify live/offline dispatch without mixing targets; standalone/modules forward to WIM.
- [ ] Validate live/offline runtime equivalence on Windows PowerShell 5.1 with mocked and authorized lab tests (human gate).

## Verification ladder
- [x] R0 current-tree portable checks run: `python -m unittest discover -s tests -v` -> 383 passed; `python tools/validate_state.py` -> passed; `python tools/turn_check.py --fast` -> 383 passed; `python tools/turn_check.py --mutate` -> both controls passed; `git diff --check` -> passed. `python3 verify.py` -> 16 pass / 1 explicit skip (no PowerShell). Unit suite includes portable banned-syntax and negative-control checks. Runtime label: Linux/Python 3.11.2, not Windows PowerShell.
- [ ] R1 Windows PowerShell 5.1 parser; not available in this Linux sandbox (see `state/BLOCKERS.md`).
- [ ] R2 PSScriptAnalyzer targeting 5.1; not available locally; current branch CI was not dispatched.
- [x] R3 catalogue contract/documentation cross-checks run on current tree: `python -m unittest tests.test_ws1_catalogue_contract tests.test_ws1_catalogue_documentation tests.test_ws1_catalogue_snapshot -v` -> 58 passed (portable static/schema validation; not PowerShell runtime).
- [ ] R4 Pester on current tree; 27 tests authored (17 WS2 + 10 WIM); no PowerShell host locally; current branch CI was not dispatched.
- [ ] R5 current-tree behavior/failure-injection and mock verification; existing assets/evidence are historical or static and must not be represented as current-tree runtime proof.
- [x] R5b portable rejection paths: `python -m unittest tests.test_r5b_hive_verify -v` -> 15 passed (rejection validation only; no independent parse).
- [ ] R5b independent parser against an actual exported/fixture hive; no hive fixture or regipy/hivex parser available locally. Historical CI fixture evidence is not current-turn execution.
- [ ] R6 green CI on current branch/current commit; no current-branch run dispatched.
- [ ] R7 real Windows/image/OOBE/firmware/live lab; human gate only.

## State and closeout
- [x] Every remaining finishable portable/local item is complete or explicitly recorded; unresolved queue items are blocked on primary-source access or Windows/CI/image/lab evidence in `state/BLOCKERS.md`. Canonical single-file implementation is present; Windows parser/Pester and lab behavior are unverified, so no runtime-readiness claim is made.
- [x] `state/BLOCKERS.md` tracks each unavailable Windows/CI/hive/live environment gate.
- [x] `state/HANDOFF.md`, intent, ledger, and platform reflect latest verified state.
- [x] Queue reconciled: Completed records are archived in `state/QUEUE-ARCHIVE.jsonl`; 7 active unresolved items remain, all blocked with reasons; strict state validation passed.
