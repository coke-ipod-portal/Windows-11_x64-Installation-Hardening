# Research and coverage matrix (2026-12-14)
Existing detailed per-setting coverage: [docs/research-and-coverage-matrix.md](docs/research-and-coverage-matrix.md); catalogue: [WIM-Servicer-Catalogue.json](WIM-Servicer-Catalogue.json). Source labels/limitations are row-specific in `state/CLAIMS.csv`; a source citation does not establish target SKU runtime behavior.

| Goals | Implementation | Evidence / gap |
|---|---|---|
| G1, G8 WPBT | separate opt-in script path | UNVERIFIED on build 26100.x; firmware untouched |
| G2 enrollment | anti-MDM catalogue and offline inventory | local triggers only; tenant assignments/Autopilot device association unaffected |
| G3 persistence | bounded offline inventory helpers | read-only, not exhaustive |
| G4 network | live plan guarded, offline no firewall deletion | SOURCED Microsoft Learn Windows Firewall rules, accessed 2026-12-14; explicit block precedence, not permission for generic blocks |
| G5 functionality | catalogue impact/skip fields | needs Windows functional testing |
| G6 rollback | working copy + DISM discard | SOURCED Microsoft Learn DISM Image Management Command-Line Options, accessed 2026-12-14: unmount commit/discard |
| G7 evidence | evidence manifest helpers | local runtime untested |
| G9 runbook | README, docs/operator-runbook.md | requires operator review |

WS2 phases Inventory, Plan, RiskGate, Apply, ReEnrollmentReduction, Verify, Rollback: see `docs/ws2-artifact-matrix.md`; offline adapter dispositions are emitted by `Get-OfflineNestedWs2PhaseResults`. SOURCED Microsoft Learn Overview of Windows Autopilot device preparation, accessed 2026-12-14: device association takes precedence under documented conditions; does not establish LTSC target applicability. Portable tests: `python3 verify.py`; runtime tests: `tests/*.Tests.ps1` on Windows only.
