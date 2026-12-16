"""Core CRSI + SIM outer loop (arXiv:2611.18856v2, Sections 3.1–3.3).

Implements:
- Eq. (3): C_t = P(H_t, F_t, D_t; M_t), H_{t+1} = S(H_t, F_t, C_t, F_t^C; M_t),
  M_{t+1} = U(M_t, e_t), with U(M_t, empty) = M_t.
- All 4 transfer conditions: cold_start, harness_transfer, problem_only, full_sim.
- Unified multi-policy synthesis (Section 4.3.3, S2) when extra_policy_backends set.
- Isolated candidate workspace copies (never mutating source tree during search).
- Frozen held-out evaluation strictly outside proposer, selector, SIM, and stopping.
- Pre-evaluation change manifest persistence (Appendix D.1).
- Cooperative STOP file and resumable round checkpointing.
- RRSI-style noise floor delta, cosine edit budget, and optional cost rule.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .domain import (
    CandidateProposal,
    DomainAdapter,
    EditOp,
    EvalFeedback,
    SelectionDecision,
    TaskResult,
    TaskSpec,
)
from .guards import GuardConfig, annealed_edit_budget, screen_proposal
from .llm import LLMBackend, LLMMessage, LLMRequestError, parse_json_response, redact_secrets
from .sim import MEMORY_MODES, AttemptRecord, SIMStore

PROPOSER_SYSTEM_PREFIX = (
    "You are an automated harness-optimization engineer running Continual Recursive "
    "Self-Improvement (CRSI). You only see evolve-set feedback; never attempt to access "
    "or hardcode held-out tasks. Propose minimal, generalizable, root-cause fixes. "
    "If no justified edit exists, return {\"abstain\": true, \"reason\": \"...\"}.\n\n"
    "Respond ONLY with a JSON object matching:\n"
    "{\n"
    '  "abstain": false,\n'
    '  "problem_id": "P1" or null,\n'
    '  "root_cause": "concise recurring harness problem",\n'
    '  "what": "concise summary of the edit",\n'
    '  "rationale": "why this edit addresses the root cause",\n'
    '  "predicted": ["evolve-task-id-1", ...],\n'
    '  "edits": [\n'
    '    {"path": "relative/path", "op": "replace|write|delete", "old_text": "...", "new_text": "..."}\n'
    "  ]\n"
    "}\n"
)

SELECTOR_SYSTEM_PREFIX = (
    "You are the selector in a Continual Recursive Self-Improvement (CRSI) loop. "
    "Assess evaluated candidates strictly on evolve-set evidence, weighing score gain, "
    "complexity, domain specificity, regression risk, and prior SIM history. "
    "If no candidate is clearly justified over the incumbent, return accept=false.\n\n"
    "Respond ONLY with a JSON object matching:\n"
    '{"accept": true, "chosen_sample": "s0", "reason": "concise justification"}\n'
)


@dataclass
class RunConfig:
    arm_name: str
    workspace_dir: Path
    output_dir: Path
    mode: str = "full_sim"
    rounds: int = 5
    candidates_per_round: int = 2
    max_edits_min: int = 1
    max_edits_max: int = 3
    max_diff_bytes: int = 64_000
    noise_floor: float = 0.0
    cost_beta0: float = 0.0
    cost_beta1: float = 0.0
    enforce_cost_rule: bool = False
    allow_test_edits: bool = False
    evaluate_held_out_each_round: bool = True
    apply_to_workspace: bool = False
    temperature_proposer: float = 0.3
    max_tokens_proposer: int = 4096
    max_tokens_selector: int = 1024
    source_sim_path: Path | None = None
    source_arm: str = ""
    source_domain: str = ""
    source_policy: str = ""
    stop_file_name: str = "STOP"
    resume: bool = False
    stop_when_all_evolve_pass: bool = True

    def validate(self) -> None:
        if self.mode not in MEMORY_MODES:
            raise ValueError(f"mode must be one of {MEMORY_MODES}, got {self.mode!r}")
        if self.rounds < 1:
            raise ValueError("rounds must be >= 1")
        if self.candidates_per_round < 1:
            raise ValueError("candidates_per_round must be >= 1")
        if self.max_edits_min < 1 or self.max_edits_max < self.max_edits_min:
            raise ValueError("require 1 <= max_edits_min <= max_edits_max")


@dataclass
class RunResult:
    arm_name: str
    mode: str
    domain: str
    policy_model: str
    proposer_model: str
    selector_model: str
    rounds_completed: int
    start_evolve_score: float
    final_evolve_score: float
    start_held_out_score: float | None
    final_held_out_score: float | None
    accepted_edits: int
    stopped_early_reason: str
    sim_path: str
    incumbent_dir: str
    summary_path: str
    held_out_curve: list[dict[str, Any]] = field(default_factory=list)
    evolve_curve: list[dict[str, Any]] = field(default_factory=list)
    prediction_stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _copy_workspace(src: Path, dst: Path, ignore_names: tuple[str, ...]) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    ignore_fn = shutil.ignore_patterns(*ignore_names) if ignore_names else None
    shutil.copytree(src, dst, ignore=ignore_fn, symlinks=False)


def _replace_directory_atomic(src: Path, dst: Path) -> None:
    """Replace ``dst`` contents from ``src`` safely via sibling staging."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    stage = dst.parent / f".{dst.name}.stage-{os.getpid()}-{int(time.time() * 1000)}"
    old = dst.parent / f".{dst.name}.old-{os.getpid()}-{int(time.time() * 1000)}"
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(src, stage, symlinks=False)
    moved_old = False
    try:
        if dst.exists():
            dst.rename(old)
            moved_old = True
        stage.rename(dst)
        if moved_old and old.exists():
            shutil.rmtree(old)
    except Exception:
        if moved_old and old.exists() and not dst.exists():
            old.rename(dst)
        if stage.exists():
            shutil.rmtree(stage)
        raise


def _aggregate_feedbacks(
    domain_name: str,
    split: str,
    feedbacks: list[EvalFeedback],
) -> EvalFeedback:
    """Equal-weight mean aggregation across policies (Section 4.3.3, S2)."""
    if len(feedbacks) == 1:
        return feedbacks[0]
    n = len(feedbacks)
    mean_score = sum(f.score for f in feedbacks) / n
    total_cost = sum(f.token_cost for f in feedbacks)
    task_ids = [r.task_id for r in feedbacks[0].results]
    # One by_task() map per feedback; policies are paired with THEIR OWN result
    # when a feedback is missing a task, so errors/summaries can never be
    # attributed to the wrong policy by a positional zip.
    by_policy = [(f, f.by_task()) for f in feedbacks]
    agg_results: list[TaskResult] = []
    passed_count = 0
    for tid in task_ids:
        present = [(f, m[tid]) for f, m in by_policy if tid in m]
        rs = [r for _, r in present]
        all_pass = all(r.passed for r in rs)
        if all_pass:
            passed_count += 1
        avg_s = sum(r.score for r in rs) / len(rs)
        errs = [f"[{f.policy_name}] {r.error}" for f, r in present if r.error]
        summaries = [f"[{f.policy_name}] {r.summary}" for f, r in present if r.summary]
        hints: list[str] = []
        for r in rs:
            for h in r.files_hint:
                if h not in hints:
                    hints.append(h)
        agg_results.append(
            TaskResult(
                task_id=tid,
                passed=all_pass,
                score=avg_s,
                summary=" | ".join(summaries)[:400],
                error="\n".join(errs)[:1200],
                trace="\n".join(r.trace[:400] for r in rs if r.trace)[:1200],
                token_cost=sum(r.token_cost for r in rs),
                files_hint=hints,
            )
        )
    return EvalFeedback(
        domain=domain_name,
        split=split,
        policy_name="+".join(f.policy_name for f in feedbacks),
        score=mean_score,
        passed=passed_count,
        total=len(task_ids),
        token_cost=total_cost,
        results=agg_results,
    )


def _repo_lessons_block(
    harness_dir: Path,
    *,
    held_out_ids: Sequence[str] = (),
    max_bytes: int = 9000,
    ledger_rows: int = 8,
    field_max: int = 280,
) -> str:
    """Bounded repo-scoped memory block (GUARDS + newest LEDGER rows) for prompts.

    The whitepaper's SIM is run-scoped; this is the repository-scoped equivalent:
    durable lessons compiled from state/ into the proposer/selector system
    prompts so any model continuing in this repo inherits them. Held-out task IDs
    are scrubbed (ledger rows may legitimately cite them historically) so the
    held-out split stays outside the loop. Missing state files yield "".
    """
    state_dir = harness_dir / "state"
    guards = ""
    try:
        guards = (state_dir / "GUARDS.md").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    lessons: list[str] = []
    try:
        raw_lines = (state_dir / "LEDGER.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        raw_lines = []
    rows: list[dict[str, Any]] = []
    for line in raw_lines:
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    for r in rows[-ledger_rows:]:
        def trim(key: str) -> str:
            val = str(r.get(key) or "").replace("\n", " ").strip()
            return val if len(val) <= field_max else val[: field_max - 1] + "…"
        lessons.append(
            f"- {r.get('id', '?')} [{r.get('category', '?')}] {r.get('status', '?')}: "
            f"{trim('root_cause') or trim('observed')} (guard: {trim('guard') or trim('enforcement')})"
        )
    if not guards and not lessons:
        return ""
    parts = ["## Repository lessons (durable repo-scoped memory — GUARDS + LEDGER)"]
    if guards:
        parts.append("### Guards\n" + guards)
    if lessons:
        parts.append("### Recent corrections\n" + "\n".join(lessons))
    block = "\n".join(parts)
    for hid in held_out_ids:
        if hid:
            block = block.replace(hid, "<held-out-id>")
    encoded = block.encode("utf-8")
    if len(encoded) > max_bytes:
        block = encoded[:max_bytes].decode("utf-8", errors="ignore") + "\n… (truncated)"
    return block


def _format_history_summary(history: list[dict[str, Any]], max_entries: int = 8) -> str:
    if not history:
        return "(no prior rounds in this run)"
    recent = history[-max_entries:]
    lines = []
    for rec in recent:
        lines.append(
            f"- Round {rec['round']}: score={rec['score_before']:.2f}->{rec['score_after']:.2f}, "
            f"accepted={rec['accepted']}, chosen={rec.get('chosen_sample')}, "
            f"summary={rec.get('summary', '')}"
        )
    return "\n".join(lines)


class CRSIOptimizer:
    """Continual Recursive Self-Improvement optimizer parameterized by domain & LLMs."""

    def __init__(
        self,
        *,
        domain: DomainAdapter,
        policy_backend: LLMBackend,
        proposer_backend: LLMBackend,
        selector_backend: LLMBackend,
        config: RunConfig,
        extra_policy_backends: list[LLMBackend] | None = None,
    ) -> None:
        config.validate()
        self.domain = domain
        self.policy_backend = policy_backend
        self.extra_policy_backends = list(extra_policy_backends or [])
        self.proposer_backend = proposer_backend
        self.selector_backend = selector_backend
        self.config = config

        self.out = Path(config.output_dir)
        self.incumbent_dir = self.out / "incumbent"
        self.sim_path = self.out / "sim.json"
        self.history_path = self.out / "history.json"
        self.events_path = self.out / "events.jsonl"
        self.checkpoint_path = self.out / "checkpoint.json"
        self.summary_path = self.out / "summary.json"
        self.stop_path = self.out / config.stop_file_name

    @property
    def _all_policies(self) -> list[LLMBackend]:
        return [self.policy_backend, *self.extra_policy_backends]

    @property
    def _policy_label(self) -> str:
        return "+".join(p.label for p in self._all_policies)

    def _held_out_task_ids(self) -> tuple[str, ...]:
        """Held-out task IDs for prompt scrubbing (isolation, paper section 3.1)."""
        try:
            return tuple(t.id for t in self.domain.list_tasks("held_out"))
        except Exception:
            return ()

    def _evaluate_split(self, harness_dir: Path, tasks: list[TaskSpec], split: str) -> EvalFeedback:
        feedbacks = [
            self.domain.evaluate(harness_dir, tasks, pol, split=split)
            for pol in self._all_policies
        ]
        return _aggregate_feedbacks(self.domain.name, split, feedbacks)

    def _initialize_state(self) -> tuple[SIMStore, list[dict[str, Any]], int, list[dict[str, Any]], list[dict[str, Any]]]:
        self.out.mkdir(parents=True, exist_ok=True)
        if self.config.resume and self.checkpoint_path.is_file() and self.incumbent_dir.is_dir():
            ckpt = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            sim = SIMStore.load(self.sim_path) if self.sim_path.is_file() else SIMStore()
            history = json.loads(self.history_path.read_text(encoding="utf-8")) if self.history_path.is_file() else []
            return (
                sim,
                history,
                int(ckpt["next_round"]),
                list(ckpt.get("evolve_curve", [])),
                list(ckpt.get("held_out_curve", [])),
            )

        # Fresh initialization (or carry from source run).
        _copy_workspace(self.config.workspace_dir, self.incumbent_dir, self.domain.ignore_copy_names)
        if self.config.source_sim_path and self.config.mode in ("problem_only", "full_sim"):
            source_sim = SIMStore.load(self.config.source_sim_path)
            sim = source_sim.carry_into(
                mode=self.config.mode,
                target_arm=self.config.arm_name,
                target_domain=self.domain.name,
                target_policy=self._policy_label,
                source_arm=self.config.source_arm or str(self.config.source_sim_path.parent.name),
                source_domain=self.config.source_domain,
                source_policy=self.config.source_policy,
            )
        else:
            sim = SIMStore()
        sim.save(self.sim_path)
        _atomic_write_json(self.history_path, [])
        if self.events_path.exists():
            self.events_path.unlink()
        return sim, [], 0, [], []

    def _propose_candidates(
        self,
        *,
        round_idx: int,
        feedback: EvalFeedback,
        sim: SIMStore,
        history: list[dict[str, Any]],
        edit_budget: int,
    ) -> list[CandidateProposal]:
        if self.proposer_backend.provider == "deterministic":
            return self.domain.deterministic_candidates(
                harness_dir=self.incumbent_dir,
                feedback=feedback,
                sim_text=sim.render_for_prompt(self.config.mode),
                max_candidates=self.config.candidates_per_round,
                round_idx=round_idx,
                max_edits_per_candidate=edit_budget,
            )

        sim_block = sim.render_for_prompt(self.config.mode)
        system = PROPOSER_SYSTEM_PREFIX
        if sim_block:
            system += "\n" + sim_block
        lessons_block = _repo_lessons_block(
            self.incumbent_dir, held_out_ids=self._held_out_task_ids()
        )
        if lessons_block:
            system += "\n" + lessons_block

        context_files = self.domain.read_context_files(self.incumbent_dir, feedback)
        user_payload = {
            "round": round_idx,
            "total_rounds": self.config.rounds,
            "domain": self.domain.name,
            "policy_model": self._policy_label,
            "edit_budget_max_edits": edit_budget,
            "editable_paths": list(self.domain.editable_paths),
            "protected_paths": list(self.domain.protected_paths),
            "evolve_feedback": feedback.to_public_summary(),
            "recent_history": _format_history_summary(history),
            "context_files": context_files,
            "instruction": (
                "Propose ONE targeted candidate harness modification addressing one root cause "
                "from evolve_feedback. Never exceed edit_budget_max_edits. List the exact "
                "evolve task IDs you predict this edit will fix before evaluation."
            ),
        }
        proposals: list[CandidateProposal] = []
        prior_drafts: list[str] = []
        for k_idx in range(self.config.candidates_per_round):
            sample_name = f"s{k_idx}"
            msg_obj = dict(user_payload)
            msg_obj["candidate_index"] = k_idx
            if prior_drafts:
                msg_obj["avoid_repeating_candidates"] = prior_drafts
            try:
                resp = self.proposer_backend.generate(
                    [LLMMessage(role="user", content=json.dumps(msg_obj, indent=2))],
                    system=system,
                    temperature=self.config.temperature_proposer,
                    max_tokens=self.config.max_tokens_proposer,
                    json_mode=True,
                )
                parsed, repair_notes = parse_json_response(resp.text)
                if not isinstance(parsed, dict):
                    raise ValueError("proposer JSON must be an object")
                if parsed.get("abstain"):
                    proposals.append(
                        CandidateProposal(
                            sample=sample_name,
                            problem_id=parsed.get("problem_id"),
                            root_cause=str(parsed.get("reason") or "abstained"),
                            what="abstain",
                            rationale=str(parsed.get("reason") or "no justified edit"),
                            predicted=[],
                            edits=[],
                            abstain=True,
                            optimizer_model=self.proposer_backend.label,
                            repair_notes=repair_notes,
                        )
                    )
                    continue
                edits = [
                    EditOp(
                        path=str(e.get("path", "")),
                        op=str(e.get("op", "replace")),
                        old_text=str(e.get("old_text", "")),
                        new_text=str(e.get("new_text", "")),
                    )
                    for e in (parsed.get("edits") or [])
                    if isinstance(e, dict)
                ]
                prop = CandidateProposal(
                    sample=sample_name,
                    problem_id=(str(parsed["problem_id"]) if parsed.get("problem_id") else None),
                    root_cause=str(parsed.get("root_cause") or "unspecified harness problem"),
                    what=str(parsed.get("what") or ""),
                    rationale=str(parsed.get("rationale") or ""),
                    predicted=[str(x) for x in (parsed.get("predicted") or [])],
                    edits=edits,
                    optimizer_model=self.proposer_backend.label,
                    repair_notes=repair_notes,
                )
                proposals.append(prop)
                prior_drafts.append(f"{prop.sample}: [{prop.root_cause}] {prop.what} ({prop.touched_files})")
            except (LLMRequestError, ValueError) as exc:
                _append_jsonl(
                    self.events_path,
                    {
                        "event": "proposer_error",
                        "round": round_idx,
                        "sample": sample_name,
                        "error": redact_secrets(str(exc)),
                    },
                )
        return proposals

    def _cost_rule_allows(self, incumbent: EvalFeedback, cand: EvalFeedback) -> bool:
        if not self.config.enforce_cost_rule:
            return True
        if incumbent.token_cost <= 0 and cand.token_cost <= 0:
            return True
        delta_cost = float(cand.token_cost - incumbent.token_cost)
        delta_score = float(cand.score - incumbent.score)
        return delta_cost <= (self.config.cost_beta0 + self.config.cost_beta1 * delta_score)

    def _select_candidate(
        self,
        *,
        round_idx: int,
        incumbent_fb: EvalFeedback,
        evaluated: list[tuple[CandidateProposal, EvalFeedback]],
        screened_out: dict[str, list[str]],
        sim: SIMStore,
    ) -> SelectionDecision:
        if not evaluated:
            return SelectionDecision(
                accepted=False,
                chosen_sample=None,
                reason="no candidates passed screening and execution",
                screened_out=screened_out,
            )

        # Deterministic hard filter: noise floor & RRSI cost rule.
        eligible: list[tuple[CandidateProposal, EvalFeedback]] = []
        cand_scores: dict[str, float] = {}
        for prop, fb in evaluated:
            cand_scores[prop.sample] = round(fb.score, 2)
            gain = fb.score - incumbent_fb.score
            if gain <= self.config.noise_floor:
                screened_out.setdefault(prop.sample, []).append(
                    f"NOISE_FLOOR: gain {gain:+.2f} <= {self.config.noise_floor:.2f}"
                )
                continue
            if not self._cost_rule_allows(incumbent_fb, fb):
                screened_out.setdefault(prop.sample, []).append(
                    f"COST_RULE: token delta {fb.token_cost - incumbent_fb.token_cost} not paid by gain {gain:+.2f}"
                )
                continue
            eligible.append((prop, fb))

        if not eligible:
            return SelectionDecision(
                accepted=False,
                chosen_sample=None,
                reason="no candidate exceeded noise floor and cost rule",
                screened_out=screened_out,
                candidate_scores=cand_scores,
            )

        # Deterministic tie-broken best: highest score, then fewer edits, then smaller payload.
        eligible.sort(
            key=lambda pair: (
                -round(pair[1].score, 6),
                len(pair[0].edits),
                sum(len(e.new_text) for e in pair[0].edits),
                pair[0].sample,
            )
        )

        if self.selector_backend.provider == "deterministic":
            best_prop, best_fb = eligible[0]
            return SelectionDecision(
                accepted=True,
                chosen_sample=best_prop.sample,
                reason=(
                    f"score improved {incumbent_fb.score:.2f} -> {best_fb.score:.2f} "
                    f"({best_fb.passed}/{best_fb.total})"
                ),
                screened_out=screened_out,
                candidate_scores=cand_scores,
            )

        # LLM selector reads COMPLETE SIM alongside candidate outcomes (Eq. 3).
        sim_block = sim.render_for_prompt(self.config.mode)
        system = SELECTOR_SYSTEM_PREFIX
        if sim_block:
            system += "\n" + sim_block
        lessons_block = _repo_lessons_block(
            self.incumbent_dir, held_out_ids=self._held_out_task_ids()
        )
        if lessons_block:
            system += "\n" + lessons_block
        inc_map = incumbent_fb.by_task()
        cand_summaries = []
        for prop, fb in eligible:
            fb_map = fb.by_task()
            fixed = sorted(tid for tid in inc_map if not inc_map[tid].passed and tid in fb_map and fb_map[tid].passed)
            regressed = sorted(tid for tid in inc_map if inc_map[tid].passed and tid in fb_map and not fb_map[tid].passed)
            missed = sorted(tid for tid in prop.predicted if tid not in fixed)
            cand_summaries.append(
                {
                    "sample": prop.sample,
                    "problem_id": prop.problem_id,
                    "root_cause": prop.root_cause,
                    "what": prop.what,
                    "rationale": prop.rationale,
                    "files": prop.touched_files,
                    "edit_count": len(prop.edits),
                    "score_before": round(incumbent_fb.score, 2),
                    "score_after": round(fb.score, 2),
                    "delta": round(fb.score - incumbent_fb.score, 2),
                    "passed": fb.passed,
                    "total": fb.total,
                    "predicted": prop.predicted,
                    "fixed": fixed,
                    "missed": missed,
                    "regressed": regressed,
                }
            )
        user_content = json.dumps(
            {
                "round": round_idx,
                "domain": self.domain.name,
                "policy_model": self._policy_label,
                "incumbent_score": round(incumbent_fb.score, 2),
                "candidates": cand_summaries,
            },
            indent=2,
        )
        try:
            resp = self.selector_backend.generate(
                [LLMMessage(role="user", content=user_content)],
                system=system,
                temperature=0.0,
                max_tokens=self.config.max_tokens_selector,
                json_mode=True,
            )
            parsed, _ = parse_json_response(resp.text)
            if isinstance(parsed, dict):
                if not parsed.get("accept", False):
                    return SelectionDecision(
                        accepted=False,
                        chosen_sample=None,
                        reason=str(parsed.get("reason") or "selector rejected all candidates"),
                        screened_out=screened_out,
                        candidate_scores=cand_scores,
                        selector_notes=resp.text[:500],
                    )
                pick = str(parsed.get("chosen_sample") or "")
                valid_samples = {p.sample for p, _ in eligible}
                if pick in valid_samples:
                    return SelectionDecision(
                        accepted=True,
                        chosen_sample=pick,
                        reason=str(parsed.get("reason") or "selected by LLM selector"),
                        screened_out=screened_out,
                        candidate_scores=cand_scores,
                        selector_notes=resp.text[:500],
                    )
        except (LLMRequestError, ValueError) as exc:
            _append_jsonl(
                self.events_path,
                {"event": "selector_error_fallback", "round": round_idx, "error": redact_secrets(str(exc))},
            )
        # Safe deterministic fallback if LLM selector output is malformed or names invalid sample.
        best_prop, best_fb = eligible[0]
        return SelectionDecision(
            accepted=True,
            chosen_sample=best_prop.sample,
            reason=f"fallback deterministic selection: {incumbent_fb.score:.2f} -> {best_fb.score:.2f}",
            screened_out=screened_out,
            candidate_scores=cand_scores,
        )

    def run(self) -> RunResult:
        """Execute up to ``config.rounds`` CRSI rounds with isolated evaluation."""
        sim, history, start_round, evolve_curve, held_out_curve = self._initialize_state()

        evolve_tasks = self.domain.list_tasks("evolve")
        held_out_tasks = self.domain.list_tasks("held_out")
        held_out_ids = tuple(t.id for t in held_out_tasks)

        # Ensure strict split disjointness before starting.
        overlap = {t.id for t in evolve_tasks} & set(held_out_ids)
        if overlap:
            raise ValueError(f"Evolve and held-out splits overlap: {sorted(overlap)}")

        incumbent_evolve = self._evaluate_split(self.incumbent_dir, evolve_tasks, "evolve")
        start_evolve_score = evolve_curve[0]["score"] if evolve_curve else incumbent_evolve.score
        if not evolve_curve:
            evolve_curve.append(
                {"round": 0, "score": round(incumbent_evolve.score, 2), "passed": incumbent_evolve.passed, "total": incumbent_evolve.total}
            )

        start_held_out_score: float | None = None
        last_held_out_score: float | None = None
        if held_out_tasks:
            if held_out_curve:
                start_held_out_score = float(held_out_curve[0]["score"])
                last_held_out_score = float(held_out_curve[-1]["score"])
            else:
                ho_fb = self._evaluate_split(self.incumbent_dir, held_out_tasks, "held_out")
                start_held_out_score = ho_fb.score
                last_held_out_score = ho_fb.score
                held_out_curve.append(
                    {"round": 0, "score": round(ho_fb.score, 2), "passed": ho_fb.passed, "total": ho_fb.total}
                )

        accepted_edits = sum(1 for h in history if h.get("accepted"))
        stopped_reason = ""
        rounds_completed = start_round

        for round_idx in range(start_round, self.config.rounds):
            if self.stop_path.exists():
                stopped_reason = f"cooperative STOP file detected at {self.stop_path}"
                break
            if self.config.stop_when_all_evolve_pass and incumbent_evolve.total > 0 and incumbent_evolve.passed == incumbent_evolve.total:
                stopped_reason = "all evolve-set tasks passed"
                break

            edit_budget = annealed_edit_budget(
                round_idx,
                self.config.rounds,
                self.config.max_edits_min,
                self.config.max_edits_max,
            )
            proposals = self._propose_candidates(
                round_idx=round_idx,
                feedback=incumbent_evolve,
                sim=sim,
                history=history,
                edit_budget=edit_budget,
            )

            # Appendix D.1: persist change manifest BEFORE evaluation.
            manifest_path = self.out / "manifests" / f"round-{round_idx:03d}.json"
            _atomic_write_json(
                manifest_path,
                {
                    "round": round_idx,
                    "domain": self.domain.name,
                    "mode": self.config.mode,
                    "policy_model": self._policy_label,
                    "proposer_model": self.proposer_backend.label,
                    "edit_budget": edit_budget,
                    "candidates": [p.to_manifest_dict() for p in proposals],
                },
            )

            guard_cfg = GuardConfig(
                protected_paths=self.domain.protected_paths,
                editable_paths=self.domain.editable_paths,
                held_out_task_ids=held_out_ids,
                max_edits_min=self.config.max_edits_min,
                max_edits_max=self.config.max_edits_max,
                max_diff_bytes=self.config.max_diff_bytes,
                allow_test_edits=self.config.allow_test_edits,
            )

            screened_out: dict[str, list[str]] = {}
            evaluated: list[tuple[CandidateProposal, EvalFeedback]] = []

            with tempfile.TemporaryDirectory(prefix=f"crsi-r{round_idx}-") as tmp_root:
                cand_dirs: dict[str, Path] = {}
                for prop in proposals:
                    if prop.abstain:
                        screened_out[prop.sample] = [f"ABSTAIN: {prop.rationale}"]
                        continue
                    report = screen_proposal(
                        prop,
                        guard_cfg,
                        round_idx=round_idx,
                        total_rounds=self.config.rounds,
                        baseline_root=self.incumbent_dir,
                    )
                    if not report.passed:
                        screened_out[prop.sample] = report.reasons
                        continue
                    cand_dir = Path(tmp_root) / prop.sample
                    _copy_workspace(self.incumbent_dir, cand_dir, ())
                    edit_errors = self.domain.apply_edits(cand_dir, prop.edits)
                    if edit_errors:
                        screened_out[prop.sample] = [f"APPLY_ERROR: {e}" for e in edit_errors]
                        continue
                    iface_errors = self.domain.validate_interface(cand_dir)
                    if iface_errors:
                        screened_out[prop.sample] = [f"INTERFACE_ERROR: {e}" for e in iface_errors]
                        continue
                    cand_fb = self._evaluate_split(cand_dir, evolve_tasks, "evolve")
                    evaluated.append((prop, cand_fb))
                    cand_dirs[prop.sample] = cand_dir

                decision = self._select_candidate(
                    round_idx=round_idx,
                    incumbent_fb=incumbent_evolve,
                    evaluated=evaluated,
                    screened_out=screened_out,
                    sim=sim,
                )

                score_before = incumbent_evolve.score
                round_record: dict[str, Any] = {
                    "round": round_idx,
                    "score_before": round(score_before, 2),
                    "score_after": round(score_before, 2),
                    "accepted": False,
                    "chosen_sample": None,
                    "reason": decision.reason,
                    "screened_out": screened_out,
                    "candidate_scores": decision.candidate_scores,
                    "summary": decision.reason,
                }

                if decision.accepted and decision.chosen_sample is not None:
                    chosen_pair = next(p for p in evaluated if p[0].sample == decision.chosen_sample)
                    chosen_prop, chosen_fb = chosen_pair
                    chosen_dir = cand_dirs[decision.chosen_sample]

                    inc_map = incumbent_evolve.by_task()
                    new_map = chosen_fb.by_task()
                    fixed = sorted(
                        tid for tid in inc_map if not inc_map[tid].passed and tid in new_map and new_map[tid].passed
                    )
                    regressed = sorted(
                        tid for tid in inc_map if inc_map[tid].passed and tid in new_map and not new_map[tid].passed
                    )
                    missed = sorted(tid for tid in chosen_prop.predicted if tid not in fixed)

                    _replace_directory_atomic(chosen_dir, self.incumbent_dir)
                    if self.config.apply_to_workspace:
                        self.domain.apply_edits(self.config.workspace_dir, chosen_prop.edits)

                    incumbent_evolve = chosen_fb
                    accepted_edits += 1
                    round_record["accepted"] = True
                    round_record["chosen_sample"] = chosen_prop.sample
                    round_record["score_after"] = round(chosen_fb.score, 2)
                    round_record["root_cause"] = chosen_prop.root_cause
                    round_record["files"] = chosen_prop.touched_files
                    round_record["predicted"] = list(chosen_prop.predicted)
                    round_record["fixed"] = fixed
                    round_record["missed"] = missed
                    round_record["regressed"] = regressed
                    round_record["summary"] = f"{chosen_prop.what} (fixed={fixed}, missed={missed})"

                    # Update SIM according to assigned memory condition (Section 3.3).
                    if self.config.mode == "full_sim":
                        attempt = AttemptRecord(
                            round=round_idx,
                            sample=chosen_prop.sample,
                            accepted=True,
                            what=chosen_prop.what,
                            files=", ".join(chosen_prop.touched_files),
                            predicted=list(chosen_prop.predicted),
                            fixed=fixed,
                            missed=missed,
                            regressed=regressed,
                            passed=chosen_fb.passed,
                            total=chosen_fb.total,
                            score=round(chosen_fb.score, 2),
                            score_delta=round(chosen_fb.score - score_before, 2),
                            token_cost=chosen_fb.token_cost,
                            domain=self.domain.name,
                            policy=self._policy_label,
                            optimizer_model=self.proposer_backend.label,
                            diff_sha256=chosen_prop.diff_sha256(),
                            rationale=chosen_prop.rationale,
                            source_run=self.config.arm_name,
                        )
                        entry = sim.record_attempt(
                            root_cause=chosen_prop.root_cause,
                            attempt=attempt,
                            problem_id=chosen_prop.problem_id,
                        )
                        round_record["problem_id"] = entry.id
                    elif self.config.mode == "problem_only":
                        entry = sim.record_problem_only(
                            root_cause=chosen_prop.root_cause,
                            opened_round=round_idx,
                            problem_id=chosen_prop.problem_id,
                        )
                        round_record["problem_id"] = entry.id

            # Held-out evaluation stays strictly outside the loop.
            evolve_curve.append(
                {
                    "round": round_idx + 1,
                    "score": round(incumbent_evolve.score, 2),
                    "passed": incumbent_evolve.passed,
                    "total": incumbent_evolve.total,
                }
            )
            if held_out_tasks and self.config.evaluate_held_out_each_round:
                ho_fb = self._evaluate_split(self.incumbent_dir, held_out_tasks, "held_out")
                last_held_out_score = ho_fb.score
                held_out_curve.append(
                    {
                        "round": round_idx + 1,
                        "score": round(ho_fb.score, 2),
                        "passed": ho_fb.passed,
                        "total": ho_fb.total,
                    }
                )

            history.append(round_record)
            rounds_completed = round_idx + 1
            sim.save(self.sim_path)
            _atomic_write_json(self.history_path, history)
            _atomic_write_json(
                self.checkpoint_path,
                {
                    "next_round": rounds_completed,
                    "evolve_curve": evolve_curve,
                    "held_out_curve": held_out_curve,
                },
            )
            _append_jsonl(self.events_path, {"event": "round_complete", **round_record})

        # Ensure final held-out score is always evaluated when per-round tracing is off.
        if held_out_tasks and (not self.config.evaluate_held_out_each_round or last_held_out_score is None):
            ho_fb = self._evaluate_split(self.incumbent_dir, held_out_tasks, "held_out")
            last_held_out_score = ho_fb.score
            held_out_curve.append(
                {
                    "round": rounds_completed,
                    "score": round(ho_fb.score, 2),
                    "passed": ho_fb.passed,
                    "total": ho_fb.total,
                }
            )

        result = RunResult(
            arm_name=self.config.arm_name,
            mode=self.config.mode,
            domain=self.domain.name,
            policy_model=self._policy_label,
            proposer_model=self.proposer_backend.label,
            selector_model=self.selector_backend.label,
            rounds_completed=rounds_completed,
            start_evolve_score=round(start_evolve_score, 2),
            final_evolve_score=round(incumbent_evolve.score, 2),
            start_held_out_score=round(start_held_out_score, 2) if start_held_out_score is not None else None,
            final_held_out_score=round(last_held_out_score, 2) if last_held_out_score is not None else None,
            accepted_edits=accepted_edits,
            stopped_early_reason=stopped_reason,
            sim_path=str(self.sim_path),
            incumbent_dir=str(self.incumbent_dir),
            summary_path=str(self.summary_path),
            evolve_curve=evolve_curve,
            held_out_curve=held_out_curve,
            prediction_stats=sim.prediction_stats(),
        )
        _atomic_write_json(self.summary_path, result.to_dict())
        return result
