# STATE (digest, overwrite each turn)

## Current slice — 32nd increment (2026-12-19): section 24.7 invariants 3 + 5 enforced (898 tests); PR #32 OPEN

**Directive:** standing defensive-Windows-engineering spec re-read. Two section-24.7 invariants were neither satisfied nor tested: invariant 3 (every registry class ID in the WS2 artifact matrix and the goal matrix) - the ws2 cross-reference covered only 14/35 IDs and the goal matrix only spelled C01/C35 as a range; invariant 5 (no relative link or anchor resolves to nothing) - 28 links in `docs/repository-review-and-roadmap.md` pointed at the renamed-away `WIM-Servicer-0.1.0.ps1`. Close both with doc completion + R0 enforcement; product code untouched; spec-precedence and safety rules unchanged.

**Intake:** clean tree on `arena/5576eaa1-windows-11-x64-installation-ha` @ `8880c31` (31st closeout); `resume_brief` PASS; both CI pairs on `8880c31` green 5/5; HANDOFF matched reality; PROBLEMS.jsonl read in full (P1..P13).

**Implemented:**
- `docs/ws2-artifact-matrix.md` cross-reference: +21 rows so all 35 registry class IDs appear (mapped to target end-state rows - Autopilot, Services, Provisioned Appx/capabilities, Enrollment deep-link, Network residue, Policy tattoo, Accounts - or marked registry-normative WS1 read-only G3).
- `docs/research-and-coverage-matrix.md` G3: +35-row per-class coverage table (Class | Name | Coverage status | Residual) with status copied from `state/COVERAGE.json`.
- `docs/repository-review-and-roadmap.md`: 28 dead links rendered plain text per the document's own 2026-12-15 retired-target precedent, plus a 2026-12-19 update note; line references stay tied to reviewed HEAD `8a4009b`.
- New `tests/test_section24_invariants.py` (11 tests): inv3 presence/no-invented-IDs/COVERAGE-lockstep + inv5 repo-wide resolution (file exists; `#L<n>` <= line count; GitHub heading slugs; http/mailto out of scope) with 6 negative controls and 1 positive control; shared cores so controls exercise the exact real checks.
- README R0 row documents both invariants; count pin 887 -> **898**.

**Data:** DELTA `CHG-0004` (S01,S11,S12,S18,S39); ledger `IMPL-SECTION24-INV35-32-2026-12-19` (LEDGER **177**); CLAIMS **201** unchanged; QUEUE 7 blocked; no catalogue/COVERAGE/product changes (35 `not-enumerable`, gate:human).

**Receipts (local):** 898 tests OK(5); validate OK; turn_check --fast 0 + --mutate 0; verify 20+1; resume PASS; `git diff --check` clean. Content commit `2c9dace` push run `50452866824` + pull_request `50452868929` both green 5/5.

**Next:** closeout repoint + `CLASS-SWEEP-EXEC-002` (Windows-gated enumeration execution; `-RemovalScope` + class recursion fold in) per `state/INTENT.json`; operator merge of PR #32 (operator-only).
