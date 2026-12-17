# STATE (digest, overwrite each turn)

## Current slice — 14th increment (2026-12-15): README readability rework + navigation guards (556 tests)

**Directive:** extensive research on README refinement, then actually rework the README for clarity/readability while maintaining its professionalism and level of detail. PR #21 was operator-MERGED (merge `76a252a`) before this slice; intake verified local = ec4a443 = merged content, clean tree, resume PASS.

**Research (both SOURCED, opened in full, recorded as claims 140-141):** Diátaxis framework (diataxis.fr/start-here — four documentation kinds; reference mirrors the structure of the thing described; mixing kinds is the classic defect) and Microsoft Learn style quick start (learn.microsoft.com — most important first, chunk long content, concise everyday words, sentence-case headings). README guides from search snippets stayed LEADS only.

**Rework (content preserved, reorganized):** IR warning + full ToC now lead the page (ToC previously sat below two long blocks and missed sections); long walls chunked with ### subheads (Safety contracts x5, First-boot payload x5, Catalogue x4); two exit-code sections unified under one ## Exit codes with WS1/WS2 subsections; grammar fixes; cross-reference note explaining Part 11/Part 13 as the shared specification-section convention (source comments + tests assert those markers, so renaming would disconnect them). All 30 examples, both parameter tables, rung table, warnings, disclosure voice intact.

**New verifier:** tests/test_readme_structure.py (2 tests): every ToC anchor resolves to a real heading (GitHub slug rules); every ## section appears in ToC in document order; mutation negative controls both. Pins 554 -> 556; claims 139 -> 141 (DOC-METHOD-DIATAXIS-064, DOC-METHOD-MSSTYLE-065, recheck_by 2027-03-15).

**Receipts:** 556 tests OK(5); validate_state OK; turn_check --mutate 4/4; verify.py 20+1; optimizer 100.0/100.0 both curves, problems 0; resume PASS; diff-check clean; BOM 1 / LF-only; superseded run IDs absent. Content head `ca3beab` CI GREEN 5/5 (runs 49948918278 + 49948865090). PR #22 OPEN carries this branch; record runs follow.

**Next (15th):** queue unchanged (1 evidence-exhausted + 5 gate:human); self-directed options: extend README guards (e.g. parameter-table vs source parameter parity), docs cross-consistency sweep, or the body-anchored coverage-gate upgrade. Run INTAKE -> SELECT first.

**Human Validation (14th):** (a) review PR #22 diff for register/detail preservation (operator voice on README edits is authoritative); (b) spot-check one reworked section render (ToC anchors, exit-code subsections) on github.com; (c) merge PR #22 when satisfied.
