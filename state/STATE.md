# STATE (digest, overwrite each turn)

## Current slice — 16th increment (2026-12-15): repository-review remediation, every applicable item (592 tests)

**Directive:** fix EACH AND EVERY item/sub-item/related issue of the attached prioritized repository review (25 numbered items across P1–P6 plus method/limits and five deep-dive leads), where applicable and as long as it does not contradict the standing constraints (single-file product `WIM-Servicer-0.1.0.ps1`, spec §13 NVRAM mode gates, §4 state-file set, §1/§19.1 structure) — conflicts skipped with the reconciliation recorded in the LEDGER row.

**Intake:** platform re-clone recovery (16 apparent D files hash-verified byte-identical to origin/main → `reset --hard origin/main` @ `e671ad5` = merged PR #23); review PDF extracted to `/tmp/review.txt`; grounding batches captured every edit site (WS2 call site, dump/restore emission, filter chain, egress schema, payload here-string bounds) before any write.

**P1 (bugs 1–5):** WS2 declares `EgressBlockListPath` + `InventoryPath` (stop scope-read); WS2 dispatch wrapped try/finally with the 10/11/12/13/14/15/17/18 exit map + `Assert-Administrator` → 11; Aggressive NVRAM deletion requires its own `-ConfirmNvramAggressiveDeletion` (spec §13 gate kept); running-OS guard refuses drive roots, seeds the Windows-dir compare with direct equality (ImageRoot=`C:\Windows` regression covered), and adds SYSTEM-hive SHA-256 content identity for alias/clone roots; restore adds operator dump-hash gate, per-bin content hash, boot-critical refusal, and readback size buffer.

**P2/P3:** SetupComplete.cmd embeds expected payload+config SHA-256 with refuse-on-mismatch; ProgramData ACL grant; KitchenSink shrunk to four switches (script+test+README, never-implied set intact); optimizer keys env-only + `config.json` gitignored; README ack-wording; catalogue recategorises six rows (Compatibility ×3, RemoteManagement ×8, Biometrics stays Privacy) all default-off behind five new `-Enable*` switches, 27 row-specific impacts, schema += two categories — counts on 79 / off 84 / opt-in 1; product gains the five params, `ws1Keys`, and filter branches (KitchenSink never sets them).

**P4/P5/P6:** behavioural Pester (Get-PolicyCatalog gate table, payload classification/decision tables, restore-refusal failure paths) + table-driven string contracts; CI WS2 `-WhatIf` exit-code smoke with a workflow step; payloadTemplate extracted into the R2 analyzer set; README banner/glossary/default-run table/support matrix/param rows/exit 18/ack/17a–d + edition matrix + DISM warning; runbook IoT Enterprise LTSC 2024 warning; latent payload `Get-Sha256StringHex` defect fixed (payload-local definition + contract tests); skipped-with-reconciliation: P6-20 file split (spec §1), P6-21 rename (§19.1), P6-22 state/ move (§4+CRSI); P2-6 partial (item-3 switch only).

**Receipts:** 592 tests OK(5); validate_state OK; turn_check --mutate 4/4; verify.py 20+1; optimizer all five suites 100.0 BOTH curves, problems 0; resume PASS; diff-check clean; BOM exactly once + LF-only; LEDGER 150. CI: PR #24 OPEN carries this branch; all five jobs GREEN on `85847b1` (runs 49998507445 + 49998514518) incl. the new WS2 CLI smoke and preview harness; rung-table repointed jointly (README rows + HANDOFF + pin test) from `ba4eb0a`.

**Next (17th):** watch PR #24 CI — every new `.ps1` (smoke, analyzer edit, two Pester Describes) is CI-verified only (no local pwsh); any newly surfaced feasible item; queue unchanged (1 evidence-exhausted + 5 gate:human).

**Human Validation (16th):** (a) review PR #24 diff for the P1-4 running-OS guard and restore hash gates (highest-risk edits); (b) confirm all five CI jobs green incl. the new WS2 smoke and payload extraction; (c) merge PR #24 when satisfied.
