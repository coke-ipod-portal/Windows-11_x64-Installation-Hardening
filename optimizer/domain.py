"""Domain-adapter contract for the CRSI + SIM outer loop.

Keeps evaluation, edit application, and split management strictly behind an
interface so the same optimizer drives any compatible harness or repository.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .llm import LLMBackend


@dataclass(frozen=True)
class TaskSpec:
    """Single evaluable task in either the evolve or held-out split."""

    id: str
    title: str
    category: str
    description: str
    split: str  # "evolve" or "held_out"
    weight: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskResult:
    """Outcome of running one task under the current harness and frozen policy."""

    task_id: str
    passed: bool
    score: float  # 0.0 to 100.0
    summary: str = ""
    trace: str = ""
    error: str = ""
    token_cost: int = 0
    files_hint: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvalFeedback:
    """Aggregated evaluation result F_t over a split."""

    domain: str
    split: str
    policy_name: str
    score: float  # 0.0 to 100.0
    passed: int
    total: int
    token_cost: int
    results: list[TaskResult]

    def by_task(self) -> dict[str, TaskResult]:
        return {r.task_id: r for r in self.results}

    def failing_tasks(self) -> list[TaskResult]:
        return [r for r in self.results if not r.passed]

    def to_public_summary(self, *, max_trace_chars: int = 1200) -> dict[str, Any]:
        """Serialize evolve-split feedback for proposer/selector consumption."""
        items = []
        for r in self.results:
            items.append(
                {
                    "task_id": r.task_id,
                    "passed": r.passed,
                    "score": round(r.score, 2),
                    "summary": r.summary[:400],
                    "error": r.error[:max_trace_chars],
                    "trace": r.trace[:max_trace_chars],
                    "files_hint": r.files_hint,
                }
            )
        return {
            "domain": self.domain,
            "split": self.split,
            "policy_name": self.policy_name,
            "score": round(self.score, 2),
            "passed": self.passed,
            "total": self.total,
            "token_cost": self.token_cost,
            "tasks": items,
        }


@dataclass
class EditOp:
    """Atomic file modification inside a candidate harness workspace."""

    path: str  # relative POSIX path
    op: str  # "replace" | "write" | "delete"
    old_text: str = ""
    new_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CandidateProposal:
    """Structured edit proposal generated before evaluation (Appendix D.1)."""

    sample: str
    root_cause: str
    what: str
    rationale: str
    predicted: list[str]
    edits: list[EditOp]
    problem_id: str | None = None
    abstain: bool = False
    optimizer_model: str = ""
    repair_notes: list[str] = field(default_factory=list)

    @property
    def touched_files(self) -> list[str]:
        seen: list[str] = []
        for e in self.edits:
            norm = e.path.replace("\\", "/")
            if norm not in seen:
                seen.append(norm)
        return seen

    def diff_sha256(self) -> str:
        canonical = json.dumps(
            [e.to_dict() for e in self.edits],
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_manifest_dict(self) -> dict[str, Any]:
        """Pre-evaluation change manifest record (Appendix D.1)."""
        return {
            "sample": self.sample,
            "problem_id": self.problem_id,
            "root_cause": self.root_cause,
            "what": self.what,
            "rationale": self.rationale,
            "files": self.touched_files,
            "predicted": list(self.predicted),
            "abstain": self.abstain,
            "edit_count": len(self.edits),
            "diff_sha256": self.diff_sha256(),
            "optimizer_model": self.optimizer_model,
            "repair_notes": list(self.repair_notes),
        }


@dataclass
class SelectionDecision:
    """Outcome of screening + selecting among candidate harnesses."""

    accepted: bool
    chosen_sample: str | None
    reason: str
    screened_out: dict[str, list[str]] = field(default_factory=dict)
    candidate_scores: dict[str, float] = field(default_factory=dict)
    selector_notes: str = ""


class DomainAdapter(ABC):
    """Interface separating benchmark/harness specifics from the CRSI+SIM loop."""

    name: str
    editable_paths: tuple[str, ...] = ()
    protected_paths: tuple[str, ...] = ()
    ignore_copy_names: tuple[str, ...] = (".git", "__pycache__", ".pytest_cache", "node_modules", ".arena", ".crsi-runs")

    @abstractmethod
    def list_tasks(self, split: str) -> list[TaskSpec]:
        """Return tasks for ``split`` in {'evolve', 'held_out'}."""

    @abstractmethod
    def evaluate(
        self,
        harness_dir: Path,
        tasks: list[TaskSpec],
        policy_backend: LLMBackend,
        *,
        split: str,
    ) -> EvalFeedback:
        """Execute ``harness_dir`` against ``tasks`` using ``policy_backend``."""

    def read_context_files(self, harness_dir: Path, feedback: EvalFeedback) -> dict[str, str]:
        """Return a bounded snapshot of relevant files for the proposer/selector."""
        return {}

    def deterministic_candidates(
        self,
        *,
        harness_dir: Path,
        feedback: EvalFeedback,
        sim_text: str,
        max_candidates: int,
        round_idx: int,
        max_edits_per_candidate: int,
    ) -> list[CandidateProposal]:
        """Optional zero-API domain-native candidate generator for offline mode."""
        return []

    def validate_interface(self, harness_dir: Path) -> list[str]:
        """Verify the executable harness interface remains intact after edits."""
        return []

    def apply_edits(self, harness_dir: Path, edits: list[EditOp]) -> list[str]:
        """Apply atomic edits strictly inside ``harness_dir``. Returns error list."""
        errors: list[str] = []
        root = harness_dir.resolve()
        for edit in edits:
            rel = edit.path.replace("\\", "/").lstrip("/")
            target = (root / rel).resolve()
            try:
                target.relative_to(root)
            except ValueError:
                errors.append(f"path escapes workspace: {edit.path}")
                continue
            if edit.op == "delete":
                if not target.exists():
                    errors.append(f"delete target missing: {edit.path}")
                    continue
                target.unlink()
            elif edit.op == "write":
                target.parent.mkdir(parents=True, exist_ok=True)
                raw = edit.new_text.encode("utf-8")
                if target.exists() and target.read_bytes().startswith(b"\xef\xbb\xbf") and not raw.startswith(b"\xef\xbb\xbf"):
                    raw = b"\xef\xbb\xbf" + raw
                target.write_bytes(raw.replace(b"\r\n", b"\n"))
            elif edit.op == "replace":
                if not target.is_file():
                    errors.append(f"replace target missing: {edit.path}")
                    continue
                raw_bytes = target.read_bytes()
                had_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
                text = raw_bytes.decode("utf-8-sig")
                if not edit.old_text:
                    errors.append(f"replace old_text is empty for {edit.path}")
                    continue
                count = text.count(edit.old_text)
                if count != 1:
                    errors.append(
                        f"replace old_text matched {count} time(s) in {edit.path} (expected 1)"
                    )
                    continue
                updated = text.replace(edit.old_text, edit.new_text, 1).replace("\r\n", "\n")
                out_bytes = updated.encode("utf-8")
                if had_bom:
                    out_bytes = b"\xef\xbb\xbf" + out_bytes
                target.write_bytes(out_bytes)
            else:
                errors.append(f"unsupported edit op {edit.op!r} for {edit.path}")
        return errors
