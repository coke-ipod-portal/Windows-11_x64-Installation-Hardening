# CHANGELOG — v5 → v6

Companion to `prompts/OPERATING-PROMPT-v6.md`. This file records **why** each edit was made and **how
strong** the evidence behind it is. It is written under v6's own evidence rules, so claims are labelled.

---

## 1. The one thing v5 got wrong

v5 is strong on *what to record* and almost silent on *when to stop spending turns*.

The repository supplies the counter-example. From `state/STATE.md` and `state/QUEUE.json`
(`VERIFIED-LOCAL`): queue items `SEC-MDM-ADMX-ATTACHMENT-BATCH1-039` … `BATCH12-050`, then
`SEC-MDM-DIRECTPATH-PRIMARY-SOURCE-052`, `-OFFICIAL-ARTIFACT-053`, `-ARTIFACT-SEARCH-054`, then
`SEC-MDM-ADMX-PROVENANCE-055` — at least fifteen consecutive turns on a single evidence question, every
one of them ending in "no product change" or "no product write". The question is **still** `todo` as
`SEC-MDM-AUTOENROLL-DIRECTPATH-004`. The queue is now 31 items: 30 `done`, 1 `todo`.

Two distinct defects, both now gated:

- **No stopping rule.** Nothing in v5 could notice fifteen no-yield turns. v6 adds the two-attempt
  rule, the source-class change requirement, the "absence is not a finding unless the artifact could
  express the fact" pre-check, and the no-progress detector (A4.1).
- **No batch discipline.** The 236-file ADMX corpus was scanned ~20 files per turn by hand. One script
  covers all 236 in one turn. v6 makes "repetition means a missing script" a rule (A4.1).

---

## 2. What else changed, and why

| # | Change | Defect it fixes | Evidence |
|---|--------|-----------------|----------|
| 1 | Split into **Part A (always paste)** / **Part B (conditional domain pack)** / appendices | v5 forced every repo to pay for the Windows/IR mission. It contradicted its own "works on any repo" requirement | v5 §1.2, §4.1, App. B restate the same MDM/WPBT facts three times each (`VERIFIED-LOCAL`, by reading v5) |
| 2 | Added **A0 Iron Rules** — 12 lines at the top | Compaction is lossy and truncates the middle; the highest-value constraints must survive it | Platform invariant (`CONFIRMED`) |
| 3 | `STATE.md` becomes an **overwrite-only digest, ≤40 lines** | It is currently an append-only bullet list; resume cost grows every turn | `VERIFIED-LOCAL`: 15+ appended bullets, no digest |
| 4 | `QUEUE.json` capped at 12 open items; `done` items archived | 31 items with 30 `done` — the resume read grows forever | `VERIFIED-LOCAL` |
| 5 | Added `state/HANDOFF.md` — one screen, read first | v5 said "read eight files" with no priority order and no size bound | v5 §2 step 1 |
| 6 | Added `state/GUARDS.md` — ≤20 compiled lines, read **before** acting | v5's ledger is append-only and grows; nothing ever reads it back at the moment of action | v5 §7 step 6 says "re-read active guards" without bounding or compiling them |
| 7 | **Fingerprints** replace prose similarity for recurrence detection | "Same root cause recurs" was unmechanical — a model can always argue two failures differ | v5 §7 |
| 8 | Ledger schema tightened: `fp`, `note` status, supersede-flips-predecessor | The existing ledger already drifted: 3 of 6 rows use `status: "resolved"`, which is not in v5's own enum; `CI-TEST-DIAGNOSTICS-001` still reads `active` while `-002` supersedes it | `VERIFIED-LOCAL` (`state/LEDGER.jsonl`) |
| 9 | **CI-first rung semantics**: a missing local runtime is not a deferral reason | v5 let "no PowerShell here" excuse untouched work, though the repo's own CI runs real Windows PowerShell 5.1 | `INFERRED` from `VERIFIED-LOCAL`: the `windows-latest` job uses `shell: powershell` (which is Windows PowerShell 5.1 on a Windows runner) and that job passed — run `48656572340` on `main`, earlier branch runs in `state/PLATFORM.md` |
| 10 | New **rung 5b**: verify the artifact's bytes with an independent parser | "A registry readback proves bytes, not behaviour" was true but incomplete — a readback through the writing API proves even less | `VERIFIED-LOCAL`: `regipy`, `python-registry`, `dissect.regf` all return HTTP 200 on PyPI (checked this turn) |
| 11 | Human gate becomes **checkable** (`--gate-ready`) | v5's "all boxes must be true" checklist is prose | v5 §9 |
| 12 | Platform model split into **invariants / discovery / volatile** | v5 froze ~25 platform facts in the paste; several are wrong or unknowable, and all of them age | v5 §3, App. A |
| 13 | Explicit harness rules: **never switch branches, never merge/close a PR, never force-push, never request credentials** | v5 said "use the actual current branch from `git`", which invites exactly the wrong move; it also said "never create/switch branches … unless the harness permits", which is weaker than the actual rule | Harness invariants (`CONFIRMED`) |
| 14 | Added **provenance-of-artifact** rule | v5 treats "a source exists" as binary; a community template that encodes a value is not a vendor contract | See §3.1 |
| 15 | Added **claim decay** with a default 90-day re-check | v5 applied recency only to servicing/vuln claims, not to enrollment-product or platform behavior, which churn just as fast | v5 §4 |
| 16 | Removed the frozen connector list as a *source of truth*; replaced with the per-turn note + list-then-use protocol | A hardcoded list is wrong the month after it is written, and the harness already supplies an authoritative per-turn note | Harness invariants (`CONFIRMED`); public list is volatile (`UNVERIFIED (snippet-only)`) |
| 17 | Killed the dangling reference to `prompts/README-v5.md` | It does not exist; v5 cites it twice | `VERIFIED-LOCAL` (file absent) |
| 18 | Pointed the domain pack at files that **do** exist, with real numbers | v5 described tooling that had drifted from reality | `VERIFIED-LOCAL`: gate is `validate_state` + 10 unittest cases; no `--gate-ready`; no ledger validation |

---

## 2a. Audit pass 1 — what a second read caught

The first v6 draft was too aggressive about cutting. Re-reading v5 line by line against it turned up
nine constraints that had been dropped or softened without a decision to drop them. All are now back in,
compressed:

| Dropped from the first draft | Where it is now |
|------------------------------|-----------------|
| Destructive surfaces (source images, endpoints, firmware, production) need authorization for *that specific action* | A0 rule 4 |
| Read the repo's language/runtime skill document before editing that language | A8 |
| Human plan must be executable: matrix, expected observation, timeouts, abort conditions, evidence to retain, recovery, preflight | A9 |
| When to ask the user vs. decide reversibly and record it | A9 |
| Never invent a tool name or parameter; don't ask the user to connect an app unless the action needs it | A10 connectors |
| A concrete minimum probe, not just "probe" | A10 Tier 2 |
| Evidence/audit outputs (G7): hashes, versions, before/after per value, timestamps | B3 |
| Baseline triangulation (Security Baseline/SCT, CIS, STIG, Policy CSP, DFCI) as *leads*, pinned by version and date | B3 |
| Operator runbook deliverables (G9) | B3 |

The audit also produced three findings worth recording:

1. **One assertion was unmeasured.** The first draft claimed v5 was "~5,800 words". Corrected in §5 —
   the per-turn payload comparison is the real claim, and it is now stated in numbers that were measured.
2. **Part B needed a reading convention.** Compressing the domain pack made its statements look more
   settled than they are. Part B now opens by saying its contents are curated leads subject to A5, not
   sourced findings.
3. **Appendix D item 6 is free to adopt.** All 15 existing `SOURCED` rows in `state/CLAIMS.csv` already
   contain both a URL and an `opened` date in `evidence` (`VERIFIED-LOCAL`, scripted check). A
   provenance-required validator would pass on the current file — no retro-fixing, no history rewrite.

Nothing else changed. The specific figures quoted in §1 and §4 were re-checked this pass and hold:
31 queue items (30 `done`, 1 `todo`), 15 `STATE.md` bullets, 3 of 6 ledger rows using `status:
"resolved"`, `CI-TEST-DIAGNOSTICS-001` still `active` while `-002` supersedes it, 236 `.admx.txt` files,
no WPBT string in the corpus, `AutoEnrollMDM` in exactly one file, no CI run on this branch.

## 2b. Audit pass 2 — the manual and the counts

`prompts/USING-THE-PROMPT.md` was audited against the prompt and the repository. Three defects:

1. **Two word counts were inflated.** This changelog's table read 3,336 / 1,570 because the ranges were
   selected by heading (`awk '/^# PART A/,/^# PART B/'`), which includes the next section's heading
   line. Exact inclusive line ranges give 3,343 / 1,560 / 867 / 6,000 (revised again after the
   audit-pass-2 fixes moved every boundary down by one line). Both files now use the line-range
   figures and state the method, so the next edit cannot silently drift.
2. **One unverified mechanism was stated as fact.** The manual said "the model may be swapped
   mid-session and is never announced." Mid-session swapping is v5's claim, not something confirmable
   here. What *is* confirmable: model identity is not disclosed, and Agent Mode does not serve a session
   from a single named model. Both A10 and the manual now say exactly that, and keep the operational
   advice (do not rely on continuity; re-probe if behaviour changes) without asserting the mechanism.
3. **Verified, so left alone:** all four expected-but-absent state files, `STATE.md` at 15 bullets, the
   queue at 30 `done` / 1 `todo`, `INTENT.json` still naming `arena/5f76d922-…` at `c9e140c`, and still
   no CI run on the active branch.

One thing checked by reasoning rather than execution: the manual's bootstrap turn (create `HANDOFF.md`
and `GUARDS.md`, archive 30 `done` queue items, re-digest `STATE.md`, add `AGENTS.md`, fix ledger
statuses) cannot break `turn_check.py --strict`, because the validator reads only `QUEUE.json`,
`INTENT.json`, and `CLAIMS.csv`, and archiving `done` items leaves a one-item queue that satisfies the
schema and the at-most-one-`in_progress` rule. If that turn does turn the gate red, the cause is
`QUEUE.json` or `CLAIMS.csv` corruption, not the new files.

## 3. Corrections to v5's factual claims

### 3.1 `DisableWpbtExecution` is *still* not a documented contract — and the look-alike source is a trap

v5 keeps this `UNVERIFIED`, which is correct, and it says a primary source is needed. A search this
turn found what *looks* like exactly that: an "ADMX Viewer" page presenting policy `WPBT_Disable` under
`AddSystemHard.Policies.AddSystemHard`, mapping to `SYSTEM\CurrentControlSet\Control\Session Manager` /
`DisableWpbtExecution`, enabled 1 (`UNVERIFIED (snippet-only)`).

It is a mirror of a **community** template, not a Microsoft one: `AdditionalSystemHardening.admx` is a
file in the `Harvester57/Security-ADMX` project, a "Custom ADMX template focused on hardening Windows 10
& Windows 11 systems" (`UNVERIFIED (snippet-only)`; the catalogue page and the project listing agree on
the filename). Independent corroboration that the community agrees on the path and type is worth having.
It is not a vendor behavior contract.

This is the most instructive near-miss in the whole exercise: an agent under time pressure would have
promoted the claim to `SOURCED` on the strength of a clean-looking policy page. v6's
provenance-of-artifact rule (A5) and trap B5.2 exist to prevent exactly that.

### 3.2 The in-repo ADMX corpus could never have answered the open question

`VERIFIED-LOCAL`, by `grep`:

- The corpus (236 `.admx.txt` files) contains **no** WPBT policy and **no** `DisableWpbtExecution`
  string at all.
- `AutoEnrollMDM` appears in exactly one file, `staging_MDM.admx.txt`, mapped only to
  `Software\Policies\Microsoft\Windows\CurrentVersion\MDM`, with `supportedOn
  windows:SUPPORTED_Windows_10_0_NOSERVER`, enabled 1 / disabled 0.

So the fifteen-turn search was, structurally, searching an artifact class that cannot express the fact
being sought. v6 states the general principle (A4.1) and the ADMX-specific form (B5.1).

Related: Microsoft's security-baseline packages ship **their own** custom templates in a `Templates`
folder alongside the in-box set (`UNVERIFIED (snippet-only)`, two secondary sources). If that holds, an
in-box-only corpus is incomplete by construction for baseline work — worth checking before concluding
"no policy exists" for anything baseline-adjacent.

### 3.3 Autopilot device preparation (v2) — v5 is right in outline, thin on the trigger

v5 says: no hardware hash, GA June 2024, Entra-joined only, triggered by authentication at OOBE, not
blockable offline. Search results agree and add constraints v5 omits (`UNVERIFIED (snippet-only)` —
excerpts from `learn.microsoft.com/autopilot/device-preparation/overview` and `.../faq`, not opened page
bodies this turn):

- Windows 11 24H2+, or 23H2/22H2 with KB5035942+; Windows 10 unsupported.
- Where a tenant blocks personal-device enrollment, the device instead needs a **corporate identifier**
  or a **TPM-backed device association** — "no pre-registration" is therefore conditional, not absolute.
- A device already registered to classic Autopilot runs the **v1 profile**, which takes precedence.
- OOBE payload limits: 25 apps, 10 scripts; no ESP.

v6 states these with the conditional intact, because "no hash required" alone invites a wrong
conclusion about containment.

### 3.4 Platform claims corrected

| v5 claim | Correction | Basis |
|----------|-----------|-------|
| "Maximum 10 clips (file/image outputs) per turn" | The cap is on **generated media** (audio clips: 10/turn); images use an offer-then-save flow. It does not limit files written by tools | Tool contract (`CONFIRMED`) |
| Connector list of 11 apps | Launch list also includes Google Calendar; the list is volatile and the harness supplies a per-turn authoritative note | `UNVERIFIED (snippet-only)` for the public list; harness note is authoritative (`CONFIRMED`) |
| "Use the actual current branch from `git`" | The branch is fixed by the harness. Correct the *record*, never the checkout | Harness (`CONFIRMED`) |
| "never create/switch branches … unless the harness permits it" | Never, in this session model. Also: merge/close ends push ability; merge only on explicit instruction, by PR number, never auto | Harness (`CONFIRMED`) |
| Connector scopes/rate limits/audit "unknown" | Correct, and worth keeping — plus: confirm intent before write actions, since no confirmation policy is published | `UNVERIFIED (snippet-only)` + harness |
| Sandbox "Firecracker microVM" | Immaterial to behavior; dropped rather than repeated. The load-bearing parts are: disposable Linux, no target OS, bind `0.0.0.0`, preview-host origin, no `localhost` in browser code | Harness (`CONFIRMED`) |
| Daily credits, resets 24 h, unpublished amount, failures count | Confirmed by two help-center articles, still `UNVERIFIED (snippet-only)` as to the exact numbers — which are unpublished anyway | Search snippets |

---

## 4. What I verified this turn

`VERIFIED-LOCAL`:

- Branch `arena/a19119bd-windows-11-x64-installation-ha` at `bf73452`; working tree clean at intake.
- `python3 tools/turn_check.py --fast` → 10 tests OK, claims/queue valid. `--mutate` → both negative
  controls fire.
- `gh run list`: **no run on this branch**. Newest observed run `48656572340` (success) is on `main`.
- Queue 31 items (30 `done`, 1 `todo`); `INTENT.json` still points at the previous branch and `c9e140c`.
- Corpus: 236 `.admx.txt`; no WPBT string; `AutoEnrollMDM` in one file, `Policies` path only.
- `gh api repos/actions/runner-images/contents/images/windows/Windows2022-Readme.md` → Pester 3.4.0 and
  5.9.0, PowerShell 7.6.10 preinstalled.
- PyPI returns 200 for `regipy`, `python-registry`, `dissect.regf`.

**Not verified, and stated as such:** whether the hosted Windows runner can mount a WIM
(`Mount-WindowsImage`) or synthesize one (`New-WindowsImage`) — this is the single highest-value
unknown, because it decides whether apply/discard/rollback can be proven in CI instead of deferred to
hardware. Do not promise it; dispatch a capability-probe workflow first.

---

## 5. Cost accounting

Measured this turn with `wc -w` on the committed file:

| Part | Lines | Words | Paid |
|------|-------|-------|------|
| Part A (core) | 25–380 | 3,343 | every turn |
| Part B (domain pack) | 381–531 | 1,560 | only on Windows-image repos |
| Appendices | 532–621 | 867 | on demand, from disk |
| Total | 1–621 | 6,000 | — |

Measured with `sed -n 'a,bp' … | wc -w`. An earlier version of this table read 3,336 / 1,570 because the
ranges were selected by heading, which pulls in the *next* heading line — see audit pass 2.

**Correction to the first draft of this changelog.** It said v5 was "a single ~5,800-word block". That
figure was never measured — the pasted block was not a file, so it was an estimate presented as a
finding, which is exactly what v5 §0.5 and this prompt's A5 forbid. Removed.

What can be claimed honestly: the **per-turn payload** falls from "the entire prompt" to Part A's 3,343
words, because Part B and the appendices no longer ride along on repos that do not need them. The total
word count is not smaller than v5's — v6 trades duplication and frozen platform trivia for stopping
rules — and the saving on the turn you actually run is what pays for A4.1, A7, and Appendix D.

---

## 6. Recommended next actions (queue-ready)

1. `STATE-CONTRACT-ARCHIVE-001` — cap `STATE.md`, archive `done` queue items, add `HANDOFF.md`.
   Gate: `--strict` fails on a 41-line `STATE.md`.
2. `LEDGER-SCHEMA-001` — validate `LEDGER.jsonl` per Appendix D item 1; negative control per
   `--mutate` pattern. Fixes the existing `resolved`/`active` drift.
3. `CI-WIM-PROBE-001` — a probe workflow that reports whether `New-WindowsImage`/`Mount-WindowsImage`
   work on the hosted runner, then records the answer in `PLATFORM.md`. Unlocks rungs 4–5 for real.
4. `HIVE-PARSE-5B-001` — prove rung 5b: service a hive fixture and assert values with `regipy` in CI.
5. `SEC-MDM-AUTOENROLL-DIRECTPATH-004` — reclassify to `blocked(evidence-exhausted)` with the four
   source classes listed, per A4.1. Keeping it `todo` is what invited the fifteenth turn.
6. `AGENTS.md` — absent. Add a lean, command-first file; do not restate this prompt in it.
