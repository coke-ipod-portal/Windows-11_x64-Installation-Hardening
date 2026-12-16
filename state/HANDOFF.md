# HANDOFF — resume toolchain landed: AGENTS.md + intake + context pack + optimizer lessons

- Branch `arena/9db1fc72-windows-11-x64-installation-ha` @ `88c49dc` -> this RECORD lands as head; **PR #19 MERGED** at `063b96a` (main `6bb4971`) — the detached-HEAD intake fix continues in a follow-up PR from this branch; find it with `gh pr list --head arena/9db1fc72-windows-11-x64-installation-ha --state open`. README carries the arena.ai + full-SIM disclosure; intake PR lookup works on branch AND detached (merge-ref) checkouts; workflow `uses:` are SHA-pinned and test-enforced.
- **New session? Start here:** `python3 tools/resume_brief.py --full` (exit 1 = fix first), then `python3 tools/export_context.py` -> `state/CONTEXT_PACK.md` (generated, gitignored — never commit), then read this file + the pack. Root `AGENTS.md` documents the full protocol for any agent/LLM.
- Optimizer: proposer+selector system prompts now carry a bounded repo-lessons block (state/GUARDS.md + newest LEDGER rows, 9 KB cap, held-out IDs scrubbed) alongside SIM — repo-scoped memory per arXiv:2611.18856v2 App. D.2 (playbook also compiled into the pack). Design/research: `docs/thread-agnostic-resume.md`.
- Isolation: LEDGER historically cites 3 held-out task IDs; both exporters scrub them (regression-tested).
- Receipts: **491 tests** OK (README/roadmap/INTENT pins moved); validate_state OK; turn_check --mutate 4/4; verify.py 20+1; BOM exactly once + LF-only; diff-check clean; optimizer all 5 suites 100.0 BOTH curves, problems 0; resume_brief PASS; LEDGER **148**; CLAIMS **131**; catalogue **164**; GUARDS **20/20** (G-STATE now cites RESUME-PROTOCOL-2026-12-15).
- CI at intake: `2c9b22f` runs `49840028363` + `49840047301` GREEN 4/4; this RECORD's runs follow (verify with `gh run list`).
- QUEUE: 6 ALL blocked (1 evidence-exhausted, 5 gate:human). No finishable non-blocked item remains.
- WS2: unchanged — five research rows Tier A/W1; product `.ps1` untouched this slice.
- Next: any newly surfaced feasible item; count pins move with test count; receipts cite both curves; merge/close PR #19 operator-only.
