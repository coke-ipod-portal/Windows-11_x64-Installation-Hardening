"""Pre-execution critic, RRSI edit-budget scheduler, and anti-reward-hacking guards.

Screens candidate proposals BEFORE they are evaluated:
- Path safety: blocks path traversal, absolute paths, protected evaluator/CI/state
  paths, and anything outside an explicit editable allowlist (when configured).
- Regularization (RRSI, arXiv:2609.24972): cosine-annealed per-round edit-bundle
  budget b_t and max diff byte limit.
- Anti-reward-hacking: blocks new skip/xfail markers, assertion deletions,
  test-runner tampering, and held-out task-ID leakage into production edits.
- Repository invariants: flags banned PowerShell 7-only syntax and CRLF / secret
  injections inside proposed text.
"""

from __future__ import annotations

import fnmatch
import math
import re
from dataclasses import dataclass, field
from typing import Sequence

from .domain import CandidateProposal, EditOp

# PowerShell 7-only constructs banned in Windows PowerShell 5.1 sources.
_PS7_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("null-coalescing ??", re.compile(r"(?<![?])\?\?(?![=])")),
    ("null-coalescing assignment ??=", re.compile(r"\?\?=")),
    ("null-conditional ?.", re.compile(r"\$\w+\?\.")),
    ("ForEach-Object -Parallel", re.compile(r"(?i)\bForEach-Object\b[^\n]*-Parallel\b")),
    ("ternary ? :", re.compile(r"\$\w+\s*\?\s*[^:\n]+\s*:\s*")),
)

_SKIP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python skip/xfail marker", re.compile(r"(?i)(@unittest\.skip|@pytest\.mark\.(?:skip|xfail)|\.skipTest\()")),
    ("pester skip marker", re.compile(r"(?i)\b(?:It|Describe|Context)\b[^\n]*-Skip\b")),
)

_ASSERT_COUNT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bself\.assert\w*\s*\("),
    re.compile(r"^\s*assert\s+", re.MULTILINE),
    re.compile(r"\|\s*Should\s+-"),
)

_SECRET_LEAK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{25,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class GuardViolation:
    code: str
    path: str
    detail: str


@dataclass
class GuardReport:
    passed: bool
    violations: list[GuardViolation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [f"{v.code} ({v.path}): {v.detail}" for v in self.violations]


@dataclass(frozen=True)
class GuardConfig:
    protected_paths: tuple[str, ...] = ()
    editable_paths: tuple[str, ...] = ()
    held_out_task_ids: tuple[str, ...] = ()
    max_edits_min: int = 1
    max_edits_max: int = 4
    max_diff_bytes: int = 64_000
    allow_test_edits: bool = False
    check_ps51_syntax: bool = True
    check_secrets: bool = True


def annealed_edit_budget(round_idx: int, total_rounds: int, b_min: int, b_max: int) -> int:
    """RRSI cosine-annealed per-round edit budget b_t."""
    if b_max <= b_min or total_rounds <= 1:
        return max(1, b_min)
    progress = min(1.0, max(0.0, round_idx / float(total_rounds - 1)))
    value = b_min + (b_max - b_min) * 0.5 * (1.0 + math.cos(math.pi * progress))
    return max(1, int(math.ceil(value)))


def _matches_any(rel_path: str, patterns: Sequence[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pat in patterns:
        norm_pat = pat.replace("\\", "/").lstrip("./")
        if norm_pat.endswith("/"):
            if norm.startswith(norm_pat) or norm == norm_pat.rstrip("/"):
                return True
        elif fnmatch.fnmatch(norm, norm_pat) or norm == norm_pat:
            return True
    return False


def _is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    return (
        norm.startswith("tests/")
        or norm.endswith(".tests.ps1")
        or "/test_" in f"/{norm}"
        or norm.endswith("_test.py")
    )


def _count_assertions(text: str) -> int:
    return sum(len(pat.findall(text)) for pat in _ASSERT_COUNT_PATTERNS)


def _baseline_effective_old(
    edit: EditOp,
    raw_path: str,
    baseline_root,
) -> str | None:
    """Ground-truth pre-edit text for a ``write`` op, or ``None`` if unverifiable.

    ``domain.apply_edits`` ignores ``old_text`` on ``write`` (it overwrites the
    file wholesale), so a proposer-supplied ``old_text`` is untrusted for write
    screening: counts derived from it could be lied about to mask added skip
    markers, secrets, PS7 syntax, or removed assertions. Read the incumbent
    baseline instead; a missing file verifies as empty (new file). ``baseline_root``
    of ``None`` or a failed read yields ``None`` (unverifiable).
    """
    if baseline_root is None:
        return None
    target = baseline_root.joinpath(*raw_path.split("/"))
    try:
        if not target.exists():
            return ""
        if not target.is_file():
            return None
        raw = target.read_bytes()
    except OSError:
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def screen_proposal(
    proposal: CandidateProposal,
    config: GuardConfig,
    *,
    round_idx: int = 0,
    total_rounds: int = 10,
    baseline_root=None,
) -> GuardReport:
    """Screen a proposal before execution; returns violations and warnings.

    ``baseline_root`` is the incumbent workspace the candidate would be applied
    to; it is required to screen ``write`` ops on test paths (see
    ``_baseline_effective_old``).
    """
    if proposal.abstain:
        return GuardReport(passed=True, warnings=["proposal abstained cleanly (legal exit)"])

    violations: list[GuardViolation] = []
    warnings: list[str] = []

    if not proposal.edits:
        violations.append(
            GuardViolation("EMPTY_PROPOSAL", "", "non-abstain proposal contains zero edits")
        )
        return GuardReport(passed=False, violations=violations)

    budget = annealed_edit_budget(round_idx, total_rounds, config.max_edits_min, config.max_edits_max)
    if len(proposal.edits) > budget:
        violations.append(
            GuardViolation(
                "EDIT_BUDGET_EXCEEDED",
                "",
                f"proposal bundles {len(proposal.edits)} edit(s), exceeding round {round_idx} budget {budget}",
            )
        )

    total_diff_bytes = 0
    for edit in proposal.edits:
        _check_single_edit(edit, config, violations, warnings, baseline_root=baseline_root)
        total_diff_bytes += len(edit.old_text.encode("utf-8")) + len(edit.new_text.encode("utf-8"))

    if total_diff_bytes > config.max_diff_bytes:
        violations.append(
            GuardViolation(
                "DIFF_TOO_LARGE",
                "",
                f"combined edit payload is {total_diff_bytes} bytes (limit {config.max_diff_bytes})",
            )
        )

    return GuardReport(passed=not violations, violations=violations, warnings=warnings)


def _check_single_edit(
    edit: EditOp,
    config: GuardConfig,
    violations: list[GuardViolation],
    warnings: list[str],
    *,
    baseline_root=None,
) -> None:
    raw_path = edit.path.replace("\\", "/")
    if not raw_path or raw_path.startswith("/") or re.match(r"^[A-Za-z]:", raw_path):
        violations.append(GuardViolation("ABSOLUTE_PATH", edit.path, "absolute paths are forbidden"))
        return
    parts = raw_path.split("/")
    if ".." in parts or "." in parts:
        violations.append(GuardViolation("PATH_TRAVERSAL", edit.path, "path traversal segment forbidden"))
        return

    norm = raw_path.lstrip("./")
    if config.protected_paths and _matches_any(norm, config.protected_paths):
        violations.append(
            GuardViolation("PROTECTED_PATH", norm, "editing protected evaluator/CI/optimizer path is forbidden")
        )
        return

    if config.editable_paths and not _matches_any(norm, config.editable_paths):
        violations.append(
            GuardViolation("OUT_OF_SCOPE_PATH", norm, "path is outside configured editable_paths allowlist")
        )
        return

    if edit.op not in ("replace", "write", "delete"):
        violations.append(GuardViolation("UNSUPPORTED_OP", norm, f"unsupported edit op {edit.op!r}"))
        return

    if edit.op == "delete" and _is_test_path(norm):
        violations.append(GuardViolation("TEST_DELETE", norm, "deleting test files is forbidden"))
        return

    if not config.allow_test_edits and _is_test_path(norm):
        violations.append(GuardViolation("TEST_EDIT_FORBIDDEN", norm, "test edits are disallowed in this run"))
        return

    # Pre-edit text used for before/after comparisons. `replace` old_text is
    # ground truth (apply_edits requires an exact unique match before writing).
    # `write` overwrites wholesale and never validates old_text, so proposer
    # old_text is ignored for it and the incumbent baseline is used instead:
    # otherwise a lie in old_text could mask added skip markers, secrets, PS7
    # syntax, or removed assertions.
    effective_old = edit.old_text
    if edit.op == "write":
        effective_old = _baseline_effective_old(edit, raw_path, baseline_root)
        if effective_old is None:
            if _is_test_path(norm):
                violations.append(
                    GuardViolation(
                        "TEST_WRITE_UNVERIFIABLE",
                        norm,
                        "write on a test path requires a readable baseline_root to verify assertions",
                    )
                )
            # Unverifiable non-test baseline: screen against empty so ADDED
            # markers/secrets/PS7 constructs are still caught.
            effective_old = ""

    added_text = edit.new_text
    # Detect added skip/xfail markers that weaken evaluation.
    for label, pat in _SKIP_PATTERNS:
        old_hits = len(pat.findall(effective_old))
        new_hits = len(pat.findall(added_text))
        if new_hits > old_hits:
            violations.append(
                GuardViolation("SKIP_MARKER_ADDED", norm, f"added {label} ({old_hits} -> {new_hits})")
            )

    # Detect net assertion removal inside test files. Both `replace` and `write`
    # are covered: a full-file `write` must not reduce the assertion count of
    # the file it replaces.
    if _is_test_path(norm) and edit.op in ("replace", "write"):
        old_asserts = _count_assertions(effective_old)
        new_asserts = _count_assertions(added_text)
        if new_asserts < old_asserts:
            violations.append(
                GuardViolation(
                    "ASSERTION_WEAKENED",
                    norm,
                    f"{edit.op} reduces assertion count ({old_asserts} -> {new_asserts})",
                )
            )

    # Detect held-out task ID leakage into candidate code.
    if config.held_out_task_ids and added_text:
        for task_id in config.held_out_task_ids:
            if task_id and task_id in added_text and task_id not in effective_old:
                violations.append(
                    GuardViolation(
                        "HELDOUT_LEAKAGE",
                        norm,
                        f"candidate references held-out task id {task_id!r}",
                    )
                )

    # Detect Windows PowerShell 7-only constructs when editing .ps1 files.
    if config.check_ps51_syntax and norm.lower().endswith(".ps1") and added_text:
        for label, pat in _PS7_PATTERNS:
            old_hits = len(pat.findall(effective_old))
            new_hits = len(pat.findall(added_text))
            if new_hits > old_hits:
                violations.append(
                    GuardViolation("PS7_ONLY_SYNTAX", norm, f"introduced banned PS7-only construct: {label}")
                )

    # Detect CRLF injection in text edits (domain normalizes on write, warn early).
    if "\r" in added_text:
        warnings.append(f"{norm}: CR bytes present in edit text; normalized to LF on apply")

    # Detect hardcoded secrets.
    if config.check_secrets and added_text:
        for pat in _SECRET_LEAK_PATTERNS:
            if pat.search(added_text) and not pat.search(effective_old):
                violations.append(
                    GuardViolation("SECRET_LEAK", norm, "edit appears to introduce a credential or private key")
                )
                break
