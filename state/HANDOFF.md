# HANDOFF — resume toolchain landed: AGENTS.md + intake + context pack + optimizer lessons

- Branch `arena/9db1fc72-windows-11-x64-installation-ha` @ `c0cacb3` -> this RECORD lands as head; **PR #19 MERGED** at `063b96a` (main `6bb4971`); **PR #20 OPEN/MERGEABLE/CLEAN** carries this branch (detached-HEAD intake fix + rigor upgrade); find open PRs with `gh pr list --head arena/9db1fc72-windows-11-x64-installation-ha --state open`. Workflow `uses:` are SHA-pinned and test-enforced; R2 now also runs under pwsh (analyzer-pwsh job).
- **New session? Start here:** `python3 tools/resume_brief.py --full` (exit 1 = fix first), then `python3 tools/export_context.py` -> `state/CONTEXT_PACK.md` (generated, gitignored — never commit), then read this file + the pack. Root `AGENTS.md` documents the full protocol for any agent/LLM.
- Optimizer: proposer+selector system prompts now carry a bounded repo-lessons block (state/GUARDS.md + newest LEDGER rows, 9 KB cap, held-out IDs scrubbed) alongside SIM — repo-scoped memory per arXiv:2611.18856v2 App. D.2 (playbook also compiled into the pack). Design/research: `docs/thread-agnostic-resume.md`.
- Isolation: LEDGER historically cites 3 held-out task IDs; both exporters scrub them (regression-tested).
- Receipts: **500 tests** OK (README/roadmap/INTENT pins moved; regipy-r5b rung skips honestly without regipy); validate_state OK; turn_check --mutate 4/4; verify.py 20+1; BOM exactly once + LF-only; diff-check clean; optimizer all 5 suites 100.0 BOTH curves, problems 0; resume_brief PASS; LEDGER **149**; CLAIMS **131**; catalogue **164**; GUARDS **20/20** (G-PS-HARNESS now carries fp e9d8666314b6).
- CI at intake: `c0cacb3` runs `49860859633` (push) + `49860897241` (pull_request) GREEN 4/4; this RECORD's runs follow (verify with `gh run list`; expect 5 jobs incl. analyzer-pwsh).
- QUEUE: 6 ALL blocked (1 evidence-exhausted, 5 gate:human). No finishable non-blocked item remains.
- WS2: unchanged — five research rows Tier A/W1; product `.ps1` untouched this slice.
- Next: any newly surfaced feasible item; count pins move with test count; receipts cite both curves; merge/close PR #19 operator-only.
