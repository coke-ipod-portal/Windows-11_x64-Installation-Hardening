# Thread- and LLM-agnostic resume — design & research

**Goal:** every lesson, decision, and constraint from the working thread lives in
this GitHub repository, so a *brand-new* chat session — any model, any agent
tool — can link the repo and continue exactly where the previous thread stopped.

## Why the repository must be the memory

Research into Arena's Agent Mode (help.arena.ai, Nov 2026) shows the chat layer
is deliberately ephemeral:

- **Conversation compaction is built-in but lossy** — earlier context is
  compressed into a summary the model continues from; long sessions drift.
- **There is no cross-session context transfer** — the help center states
  context cannot be carried from one chat session to another; starting fresh
  means starting blind.
- **The orchestrator model is assigned per session** (and may even switch
  mid-session if a run is about to fail) — a session's "memory" is not tied to
  one model's strengths, so durable state must be model-neutral.
- **The GitHub push window ends at merge** — once a PR is merged/closed the
  session can no longer push; anything not pushed to the repo is stranded in the
  session.

Conclusion: the repo — not the chat — is the only durable, transferable medium.
Everything below exists to make the repo fully self-describing.

## External standard: AGENTS.md

`AGENTS.md` is the emerging open standard for repository-resident agent
instructions (donated to the Agentic AI Foundation under the Linux Foundation,
Dec 2025; read natively by 20+ tools including Codex, Cursor, Jules, Devin and
GitHub Copilot; Claude Code reads `CLAUDE.md`, which tooling can derive from
`AGENTS.md`). There is no required schema — plain Markdown, closest-file
wins in nested layouts. The durable content model observed across official
examples: overview, paste-able commands, Always/Ask-first/Never tiers with
*falsifiable* rules, testing, gotchas. Two properties matter here:

1. It is loaded at session start by *any* compliant agent — exactly the
   "link the repo and continue" behavior we need.
2. It is guidance, not enforcement. This repository therefore keeps hard rules
   executable (`tools/validate_state.py`, `tools/turn_check.py --mutate`,
   `tests/`, CI) and uses AGENTS.md as the map to them — matching the spec's own
   doctrine: "add guard at the lowest durable executable layer (test/schema/CI,
   AGENTS.md only if executable guard is infeasible)" (SPEC_STANDARDS §12).

## Whitepaper mapping (arXiv:2611.18856v2)

The attached whitepaper, *Self-Improvement Memory Enables Continual Recursive
Self-Improvement* (Yu et al., 2026), is the theory behind `optimizer/`. Its
CRSI setting — resume optimization from a retained harness + memory under a new
policy model or benchmark — is precisely "new thread, new LLM, same repo".
Mapping:

| Paper concept | Repository implementation |
|---|---|
| Self-Improvement Memory (SIM) records: root cause, attempts, rationale, predicted/observed outcomes, provenance | `sim.json` + `optimizer/sim.py` (`SIMStore`, `record_attempt`, `carry_into`) |
| Four transfer conditions: Cold Start / Harness-only / Problem-only / Full SIM | `MEMORY_MODES` in `optimizer/cli.py`; `--source-sim` carries SIM across runs |
| Proposer & selector receive complete SIM in system prompt (no retrieval/truncation) | `PROPOSER_SYSTEM_PREFIX`/`SELECTOR_SYSTEM_PREFIX` + `sim.render_for_prompt()` in `optimizer/loop.py` |
| Only evolve-set feedback may influence proposing/stopping; held-out stays outside the loop | disjoint splits in `optimizer/domains/win11_hardening.py`, held-out isolation tests, `HELDOUT_LEAKAGE` guard |
| Predictions recorded before evaluation, checked after | `predicted` on `CandidateProposal`, `missed`/`fixed` in selection |
| Checkpointed rounds + resumable runs | `checkpoint.json`, `--resume`, cooperative `STOP` file |
| Appendix D.2 memory playbook (8 rules for using prior entries across changes) | `MEMORY_PLAYBOOK` in `tools/export_context.py`, injected with lessons into proposer/selector prompts |
| Paired statistics (§4.4, App. C.4) | `optimizer/stats.py` |

**New in this slice:** the paper's memory is *run-scoped* (SIM). This thread's
lessons are *repository-scoped* (LEDGER + GUARDS + state docs). We now feed the
repository-scoped memory into the same prompt path: `optimizer/loop.py` builds a
bounded **lessons block** from `state/GUARDS.md` + the newest LEDGER rows and
appends it to both proposer and selector system prompts — with held-out task IDs
scrubbed, because the ledger legitimately mentions them in historical rows and
held-out IDs must never enter the loop.

## Architecture (this slice)

```
new session (any LLM)
   │
   ├─ AGENTS.md ────────────── standard entry: protocol, rules, key files
   │      │
   │      ├─ tools/resume_brief.py ── executable intake: identity, state caps,
   │      │        │                   queue, README pin, PR/CI (exit 1 on FAIL;
   │      │        │                   PR found by branch, or head SHA if detached)
   │      │        └─ tools/validate_state.py (shared hard checks)
   │      │
   │      └─ tools/export_context.py ── compiles state/CONTEXT_PACK.md
   │               │   (GENERATED + gitignored — never stale, never committed)
   │               ├─ turn protocol, acceptance, verification recipe
   │               ├─ memory playbook (paper D.2)
   │               ├─ GUARDS (full), ledger lessons, queue, blockers, handoff
   │               └─ held-out IDs scrubbed
   │
   └─ optimizer loop (unchanged outer shape)
          ├─ SIM block (paper §3.2)          ─┐
          └─ repo lessons block (NEW)        ─┴─► proposer + selector system prompts
```

### Freshness rules (anti-staleness by construction)

- `state/CONTEXT_PACK.md` is **generated on demand and gitignored**: a committed
  pack would go stale between commits — the exact defect class this repo keeps
  fixing (stale heads, stale counts). AGENTS.md tells every agent to regenerate
  at intake.
- `state/HANDOFF.md` (≤25 lines) stays committed and is rewritten every RECORD —
  it is the small, always-current bootstrap a fresh session reads *before*
  running any tool.
- Count pins move with their counters (README/roadmap/INTENT/DotSource) —
  enforced by `tests/test_review_fixes.py::test_readme_test_count_matches_discovery`.
- The resume brief fails loudly (exit 1) instead of letting an agent start from
  broken state.

### Held-out isolation in exported lessons

`state/LEDGER.jsonl` historically contains three held-out task IDs. Both
exporters scrub any domain held-out ID (`<held-out-id>`) before text reaches a
prompt or a pack, preserving the paper's invariant that held-out tasks stay
outside the loop. Regression-tested in `tests/test_resume_protocol.py`.

## How to start the next thread

1. Connect the GitHub repository to a new Arena Agent Mode session (or open the
   repo in any AGENTS.md-compliant agent).
2. Prompt: *"Resume this repository per AGENTS.md."*
3. The agent runs `tools/resume_brief.py --full`, regenerates the context pack,
   reads HANDOFF + pack, and continues the turn protocol — no chat history
   required.
4. Everything the previous thread knew is already in git: `state/` (handoff,
   intent, guards, ledger, queue, blockers, platform), `PROGRESS.md`, docs, and
   the optimizer's SIM/checkout artifacts under `.crsi-runs/` (gitignored run
   outputs; SIM is rebuilt/carryable via `--source-sim`).

## Research sources

- Whitepaper (attached): Yu et al., *Self-Improvement Memory Enables Continual
  Recursive Self-Improvement*, arXiv:2611.18856v2 — §3 method, §4.4/App. C.4
  paired statistics, App. D.2 memory playbook, App. D.3 record contents.
- Arena Help Center: "How to use Agent Mode on Arena" (agent tools, GitHub
  branch+PR flow, push window ends at merge), "Session Token Limits" (compaction,
  no cross-session transfer), Arena leaderboard methodology (randomized
  orchestrator model per session).
- AGENTS.md convention: agents.md spec site / Agentic AI Foundation (Linux
  Foundation, Dec 2025); Codex, GitHub Copilot, Kilo Code discovery behavior;
  `CLAUDE.md` derivation for Claude Code.
