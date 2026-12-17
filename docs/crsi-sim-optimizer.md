# LLM-Agnostic CRSI + SIM Recursive Optimizer

The `optimizer/` package implements a zero-dependency, LLM-agnostic **Continual
Recursive Self-Improvement (CRSI)** optimizer with a **Shared Improvement Memory
(SIM)**, grounded in *Continual Recursive Self-Improvement: Scaling Experience
Across Datasets and Models* (arXiv:2611.18856v2) and hardened with complementary
mechanisms from RRSI (arXiv:2609.24972), ModularRSI (arXiv:2609.14857), and
anti-reward-hacking evaluation practices.

It runs against isolated temporary copies of this repository without touching
the working tree (unless `--apply-to-workspace` is explicitly passed) and never
modifies `WIM-Servicer-0.2.0.ps1`, `WIM-Servicer-Catalogue.json`, or `state/*`
during verification.

## Design Mapping

| Mechanism | Source | Implementation |
| --- | --- | --- |
| CRSI outer loop `C_t = P(H_t, F_t, D_t; M_t)`, `H_{t+1} = S(H_t, F_t, C_t, F_t^C; M_t)` | arXiv:2611.18856v2 §3.1 | [optimizer/loop.py](../optimizer/loop.py) |
| Full SIM schema (`next_id`, `carried_from`, `aliases`, `problems`, `attempts`), exact-name merge, permanent failed/unresolved retention | arXiv:2611.18856v2 §3.2, App. D.2–D.3 | [optimizer/sim.py](../optimizer/sim.py) |
| 4 transfer conditions (`cold_start`, `harness_transfer`, `problem_only`, `full_sim`) | arXiv:2611.18856v2 §3.3 | `MEMORY_MODES` in [optimizer/sim.py](../optimizer/sim.py) |
| Pre-evaluation change manifests | arXiv:2611.18856v2 App. D.1 | `manifests/round-NNN.json` in [optimizer/loop.py](../optimizer/loop.py) |
| Equal-weight multi-policy synthesis (S2) | arXiv:2611.18856v2 §4.3.3 | `extra_policy_backends` in [optimizer/loop.py](../optimizer/loop.py) |
| Resilient JSON parsing & inner-quote repair | arXiv:2611.18856v2 App. F.1.2 | `parse_json_response` in [optimizer/llm.py](../optimizer/llm.py) |
| Paired statistical testing (t-test, 95% CI, exact Wilcoxon signed-rank, Cohen's `dz`) | arXiv:2611.18856v2 Table 3 | [optimizer/stats.py](../optimizer/stats.py) |
| Cosine-annealed edit budget `b_t`, noise floor `delta`, cost rule, `STOP` / resume | RRSI (arXiv:2609.24972) | [optimizer/guards.py](../optimizer/guards.py), [optimizer/loop.py](../optimizer/loop.py) |
| Protected paths, editable allowlist, test-weakening/skip/leakage/PS7/secret screening, legal `abstain` | ModularRSI & anti-reward-hacking | [optimizer/guards.py](../optimizer/guards.py) |
| Disjoint evolve/held-out domain suites (`structural`, `safety_docs`, `prompt_compliance`, `deep_correctness`, `all`) | Repository invariants | [optimizer/domains/win11_hardening.py](../optimizer/domains/win11_hardening.py) |
| Repo-scoped lessons (GUARDS + LEDGER) injected into proposer/selector prompts, held-out IDs scrubbed | Paper D.2 memory playbook, repo as memory | [optimizer/loop.py](../optimizer/loop.py) (`_repo_lessons_block`), [docs/thread-agnostic-resume.md](thread-agnostic-resume.md) |

## Zero-Dependency LLM Backends

See [optimizer/llm.py](../optimizer/llm.py) and
[optimizer/config.example.json](../optimizer/config.example.json). All providers
use only Python 3.11 standard library modules and redact secrets from error logs:

- `openai-compat`: OpenAI, OpenRouter, Together, Groq, DeepSeek, vLLM, LM Studio, LiteLLM proxy, Ollama `/v1`
- `anthropic`: Anthropic Messages API (`/v1/messages`)
- `gemini`: Google Generative Language API (`generateContent`)
- `ollama`: Local/air-gapped Ollama `/api/chat` (`allow_network=false` allowed for loopback)
- `command`: Any external CLI wrapper invoked via argv list with JSON on stdin (no shell)
- `callable`: Any Python `module.path:function_name`
- `deterministic`: Offline zero-API rule engine for reproducible sandbox runs

Policy, proposer, and selector roles are independently configurable, enabling
cross-model optimization (e.g., strong proposer + cheaper policy + independent
selector) and unified multi-policy synthesis.

## Quick Start

List built-in providers:

```bash
python3 -m optimizer list-backends
```

Run an isolated offline CRSI + SIM pass against the `structural` suite (leaving
the repository checkout completely untouched; pass `--allow-test-edits` only if
you explicitly permit edits inside `tests/`):

```bash
python3 -m optimizer run \
  --arm-name source-structural \
  --suite structural \
  --mode full_sim \
  --rounds 4 \
  --candidates 3 \
  --allow-test-edits \
  --output-dir /tmp/crsi-source
```

Inspect the evolved SIM (both prompt view and JSON stats):

```bash
python3 -m optimizer inspect-sim /tmp/crsi-source/sim.json --format prompt
```

Continue from the retained harness and SIM into the second suite
(`safety_docs`) for cross-dataset CRSI transfer:

```bash
python3 -m optimizer continue \
  --from-run /tmp/crsi-source \
  --arm-name target-safety-docs \
  --suite safety_docs \
  --mode full_sim \
  --rounds 4 \
  --output-dir /tmp/crsi-target
```

Run with external LLM backends via JSON config (copy
[optimizer/config.example.json](../optimizer/config.example.json) and export the
referenced API key environment variables). Keys prefixed `_` in the example are
inert reference shapes; to run extra policies for equal-weight multi-policy
synthesis (§4.3.3 S2), list their specs under the top-level
`extra_policy_backends` array:

```bash
python3 -m optimizer run --config /tmp/my-crsi-config.json --output-dir /tmp/crsi-llm
```

Compare paired baseline vs treatment scores (minimum 2 paired runs):

```bash
python3 -m optimizer compare /tmp/paired-scores.json
```

Stop a running optimization cleanly after the current round:

```bash
touch /tmp/crsi-target/STOP
```

Resume from the last saved checkpoint:

```bash
python3 -m optimizer run --config /tmp/my-crsi-config.json --output-dir /tmp/crsi-target --resume
```

## Safety Boundaries & Limitations

- **Prompt composition (what actually reaches the models)**: the proposer and
  selector system prompts are `role prefix + full SIM (sim.render_for_prompt) +
  repo-lessons block`. The lessons block is a bounded (9 KB) compile of the
  incumbent workspace's `state/GUARDS.md` plus the newest `state/LEDGER.jsonl`
  rows — the repository-scoped memory that complements the run-scoped SIM — so
  durable lessons travel with any model that runs the loop. Held-out task IDs
  are scrubbed from the block before it reaches a prompt (ledger history may
  cite them), and the block is empty when the workspace has no `state/` dir.
  The user payload then carries evolve feedback, recent history, and bounded
  context-file snippets. Nothing outside the workspace is read.
- **Held-out isolation**: `held_out` task IDs, traces, and errors are evaluated
  outside the proposer, selector, SIM, and stopping logic. Proposals referencing
  held-out task IDs are rejected before execution (and ledger-cited IDs are
  scrubbed from prompt lessons — regression-tested in the cross-model e2e).
- **No silent repository mutation**: Candidate evaluation happens inside a
  temporary directory; promoted states live under `<output-dir>/incumbent/`
  unless `--apply-to-workspace` is supplied. The default `--output-dir`
  resolves to `<workspace>/.crsi-runs/<arm-name>`; that directory is
  git-ignored and excluded from workspace copies (`ignore_copy_names`), so run
  artifacts can never recurse into an incumbent copy or reach Git.
- **Windows execution still required for PS 5.1 claims**: On Linux, the bundled
  `win11_hardening` adapter verifies portable structural, contract, CI, BOM/LF,
  and state invariants. Live Windows PowerShell 5.1 parsing, Pester 5 execution,
  and mounted-image DISM validation remain governed by
  [docs/human-validation-checklist.md](human-validation-checklist.md) and
  [verify.py](../verify.py).
