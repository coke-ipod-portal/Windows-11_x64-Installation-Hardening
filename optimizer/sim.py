"""Self-Improvement Memory (SIM) store for Continual RSI (arXiv:2611.18856v2).

Follows Section 3.2 and Appendix D.1–D.3 closely:
- Groups accepted edits under recurring harness root-cause hypotheses (P1, P2, ...).
- Stores rationale/edit summary, touched files, pre-evaluation task predictions,
  observed fixed/missed/regressed tasks, score, provenance (domain, policy, round).
- Preserves earlier attempts permanently, including edits that missed predictions,
  regressed, or were later replaced/reverted.
- Merges duplicate root-cause entries deterministically while preserving histories
  and recording merged IDs in ``aliases``.
- Supplies the complete SIM without retrieval or truncation to both proposer and
  selector, alongside the 8 usage rules from Appendix D.2.
- Supports all four transfer conditions: ``cold_start``, ``harness_transfer``,
  ``problem_only`` (root causes only, omitting edits/outcomes/provenance), and
  ``full_sim``.
"""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SIM_SCHEMA_VERSION = 1

MEMORY_MODES = ("cold_start", "harness_transfer", "problem_only", "full_sim")

# Adapted directly from Appendix D.2 of arXiv:2611.18856v2.
SIM_GUIDANCE_RULES: tuple[str, ...] = (
    "1. Treat SIM entries as prior experience, with flexibility to choose a different edit.",
    "2. Check the domain, benchmark, and policy model behind each entry before trusting it.",
    "3. Start from an existing diagnosis when it explains the current failure.",
    "4. Reuse the rationale and reassess the concrete edit after a benchmark or model change.",
    "5. Revise, replace, or override an inherited modification when new evidence warrants it.",
    "6. Revisit an already-tested direction only when new evidence justifies trying again.",
    "7. Open a new problem entry when existing diagnoses do not explain the current failure.",
    "8. Weight task-specific evidence higher in similar settings and lower when both benchmark and model changed.",
)


def normalize_root_cause(text: str) -> str:
    """Canonical key for deterministic identical-text root-cause merging."""
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


@dataclass
class AttemptRecord:
    """One selected edit attempt under a recurring root-cause problem entry."""

    round: int
    sample: str
    accepted: bool
    what: str
    files: str
    predicted: list[str]
    fixed: list[str]
    missed: list[str]
    passed: int
    total: int
    domain: str
    backfilled: bool = False
    policy: str = ""
    optimizer_model: str = ""
    regressed: list[str] = field(default_factory=list)
    score: float = 0.0
    score_delta: float = 0.0
    token_cost: int = 0
    diff_sha256: str = ""
    rationale: str = ""
    source_run: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttemptRecord:
        return cls(
            round=int(data.get("round", 0)),
            sample=str(data.get("sample", "")),
            accepted=bool(data.get("accepted", False)),
            backfilled=bool(data.get("backfilled", False)),
            what=str(data.get("what", "")),
            files=str(data.get("files", "")),
            predicted=[str(x) for x in data.get("predicted", [])],
            fixed=[str(x) for x in data.get("fixed", [])],
            missed=[str(x) for x in data.get("missed", [])],
            passed=int(data.get("passed", 0)),
            total=int(data.get("total", 0)),
            domain=str(data.get("domain", "")),
            policy=str(data.get("policy", "")),
            optimizer_model=str(data.get("optimizer_model", "")),
            regressed=[str(x) for x in data.get("regressed", [])],
            score=float(data.get("score", 0.0)),
            score_delta=float(data.get("score_delta", 0.0)),
            token_cost=int(data.get("token_cost", 0)),
            diff_sha256=str(data.get("diff_sha256", "")),
            rationale=str(data.get("rationale", "")),
            source_run=str(data.get("source_run", "")),
        )


@dataclass
class ProblemEntry:
    """A recurring harness problem and all ordered attempts made against it."""

    id: str
    name: str
    opened_round: int
    attempts: list[AttemptRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "opened_round": self.opened_round,
            "attempts": [a.to_dict() for a in self.attempts],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProblemEntry:
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            opened_round=int(data.get("opened_round", 0)),
            attempts=[AttemptRecord.from_dict(a) for a in data.get("attempts", [])],
        )


class SIMStore:
    """Structured Self-Improvement Memory container matching Appendix D.3."""

    def __init__(
        self,
        *,
        next_id: int = 1,
        carried_from: dict[str, Any] | None = None,
        aliases: dict[str, str] | None = None,
        problems: list[ProblemEntry] | None = None,
        schema_version: int = SIM_SCHEMA_VERSION,
    ) -> None:
        self.schema_version = int(schema_version)
        self.next_id = max(1, int(next_id))
        self.carried_from = copy.deepcopy(carried_from)
        self.aliases: dict[str, str] = dict(aliases or {})
        self.problems: list[ProblemEntry] = list(problems or [])
        self._ensure_next_id()

    def _ensure_next_id(self) -> None:
        max_num = 0
        for p in self.problems:
            if p.id.startswith("P") and p.id[1:].isdigit():
                max_num = max(max_num, int(p.id[1:]))
        for old_id, target_id in self.aliases.items():
            for token in (old_id, target_id):
                if token.startswith("P") and token[1:].isdigit():
                    max_num = max(max_num, int(token[1:]))
        if self.next_id <= max_num:
            self.next_id = max_num + 1

    def resolve_id(self, problem_id: str) -> str:
        """Follow alias chain to canonical problem ID (cycle-safe)."""
        cur = problem_id.strip()
        seen: set[str] = set()
        while cur in self.aliases and cur not in seen:
            seen.add(cur)
            cur = self.aliases[cur]
        return cur

    def find_by_id(self, problem_id: str) -> ProblemEntry | None:
        if not problem_id:
            return None
        resolved = self.resolve_id(problem_id)
        for entry in self.problems:
            if entry.id == resolved:
                return entry
        return None

    def find_by_name(self, root_cause: str) -> ProblemEntry | None:
        norm = normalize_root_cause(root_cause)
        if not norm:
            return None
        for entry in self.problems:
            if normalize_root_cause(entry.name) == norm:
                return entry
        return None

    def merge_duplicates(self) -> list[tuple[str, str]]:
        """Deterministically merge entries with identical normalized root-cause text.

        Preserves every attempt in chronological order (by round, then original order)
        and records merged IDs in ``self.aliases``. Returns list of ``(merged, kept)``.
        """
        by_norm: dict[str, ProblemEntry] = {}
        kept: list[ProblemEntry] = []
        merges: list[tuple[str, str]] = []
        for entry in self.problems:
            norm = normalize_root_cause(entry.name)
            if norm in by_norm:
                canonical = by_norm[norm]
                canonical.attempts.extend(entry.attempts)
                canonical.attempts.sort(key=lambda a: (a.round, a.sample))
                canonical.opened_round = min(canonical.opened_round, entry.opened_round)
                self.aliases[entry.id] = canonical.id
                # Rewrite any existing alias pointing to the retired ID.
                for k, v in list(self.aliases.items()):
                    if v == entry.id and k != canonical.id:
                        self.aliases[k] = canonical.id
                merges.append((entry.id, canonical.id))
            else:
                by_norm[norm] = entry
                kept.append(entry)
        self.problems = kept
        return merges

    def record_attempt(
        self,
        *,
        root_cause: str,
        attempt: AttemptRecord,
        problem_id: str | None = None,
    ) -> ProblemEntry:
        """Append an accepted attempt to an existing problem or open a new entry.

        Note: per Section 3.2, failed/unresolved predictions on an accepted edit
        are still recorded and preserved permanently.
        """
        target = self.find_by_id(problem_id) if problem_id else None
        if target is None and root_cause:
            target = self.find_by_name(root_cause)
        if target is None:
            clean_name = re.sub(r"\s+", " ", (root_cause or "unspecified harness problem").strip())
            new_id = f"P{self.next_id}"
            self.next_id += 1
            target = ProblemEntry(
                id=new_id,
                name=clean_name,
                opened_round=attempt.round,
                attempts=[],
            )
            self.problems.append(target)
        target.attempts.append(attempt)
        self.merge_duplicates()
        return self.find_by_id(target.id) or target

    def record_problem_only(
        self,
        *,
        root_cause: str,
        opened_round: int,
        problem_id: str | None = None,
    ) -> ProblemEntry:
        """Record only the root-cause diagnosis (used by the Problem-Only ablation)."""
        target = self.find_by_id(problem_id) if problem_id else None
        if target is None and root_cause:
            target = self.find_by_name(root_cause)
        if target is None:
            clean_name = re.sub(r"\s+", " ", (root_cause or "unspecified harness problem").strip())
            new_id = f"P{self.next_id}"
            self.next_id += 1
            target = ProblemEntry(
                id=new_id,
                name=clean_name,
                opened_round=opened_round,
                attempts=[],
            )
            self.problems.append(target)
        return target

    def carry_into(
        self,
        *,
        mode: str,
        target_arm: str,
        target_domain: str = "",
        target_policy: str = "",
        source_arm: str = "",
        source_domain: str = "",
        source_policy: str = "",
    ) -> SIMStore:
        """Produce the initialized target-run SIM for one of the four transfer arms."""
        if mode not in MEMORY_MODES:
            raise ValueError(f"Invalid SIM mode {mode!r}; expected one of {MEMORY_MODES}")
        if mode in ("cold_start", "harness_transfer"):
            return SIMStore()
        carried = {
            "arm": source_arm or (self.carried_from or {}).get("arm", "unknown-source"),
            "domain": source_domain or (self.carried_from or {}).get("domain", "unknown-domain"),
            "policy": source_policy,
            "into": target_arm,
            "target_domain": target_domain,
            "target_policy": target_policy,
            "mode": mode,
        }
        if mode == "problem_only":
            # Mc_S: retain root causes only; omit edits, outcomes, and provenance.
            stripped = [
                ProblemEntry(id=p.id, name=p.name, opened_round=p.opened_round, attempts=[])
                for p in self.problems
            ]
            return SIMStore(
                next_id=self.next_id,
                carried_from=carried,
                aliases=dict(self.aliases),
                problems=stripped,
            )
        # full_sim: carry complete history intact.
        return SIMStore(
            next_id=self.next_id,
            carried_from=carried,
            aliases=dict(self.aliases),
            problems=copy.deepcopy(self.problems),
        )

    def prediction_stats(self) -> dict[str, Any]:
        """Aggregate realized-vs-predicted outcome accounting across all attempts."""
        total_predicted = 0
        total_fixed = 0
        total_missed = 0
        total_regressed = 0
        total_attempts = 0
        for p in self.problems:
            for a in p.attempts:
                total_attempts += 1
                total_predicted += len(a.predicted)
                total_fixed += len(a.fixed)
                total_missed += len(a.missed)
                total_regressed += len(a.regressed)
        precision = (total_fixed / total_predicted) if total_predicted else None
        return {
            "problems": len(self.problems),
            "attempts": total_attempts,
            "predicted": total_predicted,
            "fixed": total_fixed,
            "missed": total_missed,
            "regressed": total_regressed,
            "realized_prediction_rate": round(precision, 4) if precision is not None else None,
        }

    def render_for_prompt(self, mode: str = "full_sim") -> str:
        """Render the COMPLETE SIM without retrieval or truncation for proposer/selector."""
        if mode in ("cold_start", "harness_transfer"):
            return ""
        if not self.problems:
            return (
                "## Self-Improvement Memory (SIM)\n"
                "No problem entries recorded yet.\n\n"
                "### How to use SIM\n" + "\n".join(SIM_GUIDANCE_RULES)
            )
        lines: list[str] = ["## Self-Improvement Memory (SIM)"]
        if self.carried_from:
            lines.append(
                "Carried from: "
                + json.dumps(self.carried_from, ensure_ascii=False, sort_keys=True)
            )
        if self.aliases:
            lines.append("Merged aliases: " + json.dumps(self.aliases, sort_keys=True))
        lines.append("")
        if mode == "problem_only":
            lines.append("Mode: problem_only (root causes only; prior edits and outcomes omitted).")
            for entry in self.problems:
                lines.append(f"- {entry.id}: {entry.name}")
            lines.append("")
            lines.append("### How to use SIM")
            lines.extend(SIM_GUIDANCE_RULES)
            return "\n".join(lines)

        lines.append(
            f"Mode: full_sim ({len(self.problems)} problem(s), full history without truncation)."
        )
        for entry in self.problems:
            lines.append(f"\n### {entry.id} (opened round {entry.opened_round}): {entry.name}")
            if not entry.attempts:
                lines.append("  (no attempts recorded yet)")
                continue
            for idx, a in enumerate(entry.attempts, start=1):
                prov = f"domain={a.domain or 'unknown'}"
                if a.policy:
                    prov += f", policy={a.policy}"
                if a.optimizer_model:
                    prov += f", optimizer={a.optimizer_model}"
                prov += f", round={a.round}, sample={a.sample}"
                if a.source_run:
                    prov += f", source_run={a.source_run}"
                lines.append(f"  Attempt {idx} [{prov}] accepted={a.accepted}")
                lines.append(f"    Edit: {a.what}")
                if a.rationale and a.rationale != a.what:
                    lines.append(f"    Rationale: {a.rationale}")
                lines.append(f"    Files: {a.files or '(none)'}")
                lines.append(
                    f"    Score: {a.passed}/{a.total} ({a.score:.2f}, delta={a.score_delta:+.2f})"
                )
                lines.append(f"    Predicted: {a.predicted}")
                lines.append(f"    Fixed: {a.fixed}")
                lines.append(f"    Missed (unresolved): {a.missed}")
                if a.regressed:
                    lines.append(f"    Regressed: {a.regressed}")
        lines.append("")
        lines.append("### How to use SIM")
        lines.extend(SIM_GUIDANCE_RULES)
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "next_id": self.next_id,
            "carried_from": self.carried_from,
            "aliases": self.aliases,
            "problems": [p.to_dict() for p in self.problems],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SIMStore:
        version = int(data.get("schema_version", SIM_SCHEMA_VERSION))
        if version != SIM_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported SIM schema_version {version}; expected {SIM_SCHEMA_VERSION}"
            )
        return cls(
            next_id=int(data.get("next_id", 1)),
            carried_from=data.get("carried_from"),
            aliases=data.get("aliases") or {},
            problems=[ProblemEntry.from_dict(p) for p in data.get("problems", [])],
            schema_version=version,
        )

    def save(self, path: str | Path) -> Path:
        """Atomically persist SIM JSON (UTF-8, LF-only)."""
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(dest.parent), prefix=f".{dest.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, dest)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return dest

    @classmethod
    def load(cls, path: str | Path) -> SIMStore:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)
