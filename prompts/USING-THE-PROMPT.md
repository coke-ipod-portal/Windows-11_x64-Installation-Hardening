# USING THE PROMPT — how and when to paste `OPERATING-PROMPT-v6.md`

Operating manual for the three-file system:

| File | Role |
|------|------|
| `prompts/OPERATING-PROMPT-v6.md` | The control plane you paste |
| `prompts/CHANGELOG-v5-to-v6.md` | Why it says what it says; evidence labels; follow-ups |
| `prompts/USING-THE-PROMPT.md` | This file — cadence, ritual, failure signals |

The mental model in one line: **the prompt is the constitution, the repository is the memory, the
conversation is the scratchpad.** You paste because the scratchpad is wiped and compacted; you do not
paste a second time hoping the model remembers, because it will not.

---

## 1. The file is three documents, not one

| Segment | Lines | Words | Paste? |
|---------|-------|-------|--------|
| Part A — core | 25–380 | 3,343 | **Every turn.** This is the actual prompt |
| Part B — Windows image-servicing pack | 381–531 | 1,560 | Only when the repo is that project |
| Appendices A–D | 532–621 | 867 | Never paste — they are read from disk when cited |

Word counts are `sed -n 'a,bp' | wc -w` over those line ranges — measure them again after any edit, and
note that a range selected by heading *includes the next heading line*, which inflates it slightly.

Why the split: Part A costs roughly 4,500 tokens per paste (estimate; exact tokenization varies). Part B
and the appendices carry mission-specific and reference material that a repo either needs constantly or
never. Paying for all of it every turn is what makes a prompt expensive enough to trigger the
compaction it exists to survive.

**Do not paste the changelog or this file.** They are for you, not the agent.

---

## 2. The per-turn ritual

Six steps, in this order. It takes about a minute.

1. **Start the turn** with Part A pasted, unchanged, as the first thing in the message.
2. **Append a one-line intent** below it, separated by `---`. The prompt already ranks the user's
   explicit request above itself, so this is how you steer without editing the constitution.
3. **Add constraints only if they override something** (scope, timebox, "docs only this turn").
4. **Send.** Expect tool calls before prose — the prompt forbids narrating plans.
5. **Read the receipt**, not the prose. It is at the end and has a fixed shape; §5 below explains what
   each line should contain.
6. **On the next turn, paste Part A again.** Change nothing else. The state files carry continuity.

Template:

```text
[Part A — lines 25–380, pasted verbatim]

---
THIS TURN: apply the Appendix D gates to tools/validate_state.py, with negative controls
CONSTRAINTS: do not touch WIM-Servicer-0.1.0.ps1 this turn
```

Rules of thumb:

- **Never hand-edit Part A between turns.** If you find yourself adding a sentence each turn, that
  content belongs in `state/` or in a v7. Editing the constitution per turn is how prompts rot into
  diaries.
- **Never paste twice in one turn** hoping to "reinforce" it. It costs credits and changes nothing.
- **Do not paste Part B into a repo that is not this project.** Part A is designed to classify a
  foreign repo and infer its mission on its own; Part B would fight that.

---

## 3. When Part B is in play

Paste Part B **when the repository is an offline Windows image-servicing project** — this repo, or a
fork of it. Signals: a PowerShell servicing script, WIM/DISM operations, a policy catalogue, ADMX files.

Do **not** paste it when:

- the repo is something else entirely (Part A handles it);
- you are only tweaking the prompt itself, docs, or tooling (Part A + a one-line intent is enough);
- you want a single question answered. For a quick question, skip the whole system — see §7.

Practical middle ground: if you are working on the *tooling around* the project (state validators, CI,
lint) rather than the servicing logic, Part A alone is right and Part B is context you do not need.

---

## 4. First session: expect bootstrap, not feature work

The prompt expects state files that do not exist yet in this repo:

| Expected | Status now |
|----------|-----------|
| `state/HANDOFF.md` | absent |
| `state/GUARDS.md` | absent |
| `state/QUEUE-ARCHIVE.jsonl` | absent |
| `AGENTS.md` | absent |
| `state/STATE.md` | present, but append-only (15 bullets, no digest) |
| `state/QUEUE.json` | present, 31 items, 30 of them `done` |

So the first turn should be a **state-hygiene turn**, not a feature turn. The correct first turn is
boring on purpose: it makes every later turn cheap. Ask for it explicitly, because the prompt will
otherwise pick the highest-value slice it can see and you will get the queue compaction later or never:

```text
[Part A pasted]

---
THIS TURN: bootstrap the v6 state contract before any feature work:
  1. create state/HANDOFF.md (<=25 lines) from the current INTENT/STATE truth
  2. rewrite state/STATE.md as an overwrite-only digest (<=40 lines)
  3. move the 30 done QUEUE items to state/QUEUE-ARCHIVE.jsonl, leaving <=12 open
  4. correct the stale branch/head in INTENT.json to the actual branch
  5. add a lean command-first AGENTS.md (do not restate the prompt)
  6. create state/GUARDS.md compiling the 6 existing LEDGER rows, and fix the
     status drift (CI-TEST-DIAGNOSTICS-001 is superseded but still reads active)
CONSTRAINTS: state/docs/tooling only. No changes to WIM-Servicer-0.1.0.ps1.
Acceptance: python3 tools/turn_check.py --strict still passes.
```

Two things to know about that turn:

- **`--strict` must still pass.** The claims ledger and queue schema are already enforced. If the agent
  breaks either, that is the failure to fix, not something to work around.
- **The stale branch field matters.** `state/INTENT.json` still names `arena/5f76d922-…` at `c9e140c`,
  while the live branch is `arena/a19119bd-…`. The prompt tells the agent to correct the record and
  never act on it — but leaving it there invites a wrong assumption about which branch is real.

After that turn, ordinary slices resume.

---

## 5. Reading the receipt — your main quality signal

Every turn should end with a fixed-shape block. Judge the turn by it, not by the narrative above it.

```text
TURN RECEIPT
  slice:        <id> — <what now works, or what is now known>
  changed:      <key files>
  verified:     <command → real result>; CI: <run id on this branch> | "no branch run"
  not run:      <rungs skipped and why>
  claims:       <ids added / superseded, or "none — no new fact">
  learning:     <fingerprint + enforcement added, or "none — no verifier failure">
  blocked:      <items + where recorded>
  next:         <one concrete first action>
```

What to check, in order of how often it goes wrong:

1. **`verified:` must contain a command and a result**, not an adjective. "Tests pass" is not a result;
   `turn_check --fast → 10 tests OK` is.
2. **CI must be a run id on this branch.** "Workflow exists" or "the base branch is green" is not a
   branch run. This repo currently has *no* run on the current branch — the honest receipt says so.
3. **`not run:` must not be empty every turn.** If nothing is ever skipped, rungs are being claimed
   rather than climbed.
4. **`claims:` should be `none` most turns.** Research turns produce claims; implementation turns
   usually should not. A steady stream of new claims means research is outrunning the code.
5. **`next:` must be one concrete action**, not a plan. If it is a paragraph, the turn did not close.

---

## 6. Three drift signals, and the exact line to paste

You will be able to tell within a few turns whether the prompt is working. Watch for these. Each has a
counter-instruction tied to a section, so the fix is a sentence, not a re-plan.

**Signal 1 — the same question, again.** The turn receipt's `slice:` names a variant of a question
already marked `blocked` or attempted. This is the failure that cost this repo fifteen turns.

```text
STOP. That question has now had two attempts across multiple source classes.
Per A4.1, mark SEC-MDM-AUTOENROLL-DIRECTPATH-004 blocked(evidence-exhausted),
record exactly which source classes were tried, and take the next queue item.
```

**Signal 2 — turns that change nothing.** Three receipts in a row with no product code, test, or gate
in `changed:`.

```text
Three consecutive turns have produced no product change. Per A4.1 the next turn must
change product code, tests, or a gate — not documentation about them.
```

**Signal 3 — state grows instead of digesting.** `STATE.md` past 40 lines, or the queue past 12 open
items, or the agent re-reading eight files at intake.

```text
State is drifting past its caps. Re-digest STATE.md, archive done queue items, and
refresh HANDOFF.md from observed reality — then continue.
```

Two more, less common but worth knowing:

- **A claim promoted without a quote.** "SOURCED" appearing for something only seen in a search
  snippet. Ask: *quote the sentence you opened, and the URL.* If it cannot, it was a lead.
- **A gate quietly relaxed.** A failing test edited, an assertion softened, a threshold raised. That is
  an A0 rule-5 violation; revert it and require a negative control instead.

---

## 7. When *not* to use it

This is a control plane for multi-turn, evidence-gated, off-human-hardware work. It is overhead for:

- a single factual question;
- a small, obvious edit ("fix this typo", "rename this variable");
- exploratory reading where you want a summary, not a ledger;
- a throwaway script.

Pasting 3,300 words to fix a typo wastes credits and produces ceremony you did not ask for. Use it when
the work is **long, sequential, evidence-sensitive, and resumable** — which is exactly this project.

---

## 8. Session lifecycle: when a "turn" becomes a "session"

The unit of continuity is the **session**, and a session has a fixed branch. Practical consequences:

- **One session can span many turns.** Keep pasting Part A each turn; keep the same branch.
- **A merged or closed PR ends that session's ability to push.** So the natural cycle is: session →
  slice(s) → PR → merge → **new session, new branch, paste again**. The new session resumes purely from
  `state/` — which is why §4 matters.
- **Compaction happens mid-session and is lossy.** It will drop tool output and reasoning before it
  drops the prompt. This is why facts go to disk *during* the turn, not at the end (A0 rule 8).
- **A token-limit error ends the session permanently.** No transfer exists; start fresh and paste.
  Nothing is lost that was written down.
- **Credits are a daily pool with an unpublished size**, resetting 24 hours after your first prompt.
  Failed generations count. If a turn is going to be long, batch the work rather than chaining small
  turns — that is what A4.2's batching rules are for.
- **Model identity is never disclosed, and Agent Mode does not serve a session from a single named
  model.** Do not rely on continuity of style, memory, or house rules across a long session. You do not
  need to: state is on disk and the receipt format is fixed.

Practical cadence for this project: **one PR-sized slice per session**, bootstrapped from `state/`,
with Part A re-pasted each turn and Part B only when touching servicing logic.

---

## 9. Maintaining the prompt

- **Freeze it between sessions.** If a turn needs a different rule, put that in the one-line intent for
  that turn, not in the file.
- **Cut a v7 when a rule demonstrably fails twice**, not when you think of a better sentence. The
  changelog is the evidence base: if a guard promoted to `AGENTS.md` keeps getting violated, that is
  prompt-shaped and belongs in v7.
- **Retire, do not accumulate.** v6's advantage over v5 is stopping rules and caps, not more content.
  Every v7 addition should displace something: a stale platform fact, a duplicated rule, an appendix
  nobody reads.
- **Re-date Appendix A each session you rely on it.** It is a snapshot labelled 2026-12-10; the prompt
  tells the agent to verify-or-delete rather than inherit it.
- **Keep the changelog append-only.** It is the audit trail for why the constitution says what it says,
  and the only defence against re-litigating settled decisions.
