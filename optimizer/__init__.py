"""LLM-agnostic Continual Recursive Self-Improvement (CRSI) optimizer with SIM.

Implements the CRSI outer loop and Self-Improvement Memory (SIM) described in
"Self-Improvement Memory Enables Continual Recursive Self-Improvement"
(arXiv:2611.18856v2), strengthened with RRSI-style edit regularization and
reward-hacking defenses for autonomous harness/repository optimization.
"""

from .domain import (
    CandidateProposal,
    DomainAdapter,
    EditOp,
    EvalFeedback,
    SelectionDecision,
    TaskResult,
    TaskSpec,
)
from .guards import GuardConfig, GuardReport, GuardViolation, screen_proposal
from .llm import (
    LLMBackend,
    LLMMessage,
    LLMRequestError,
    LLMResponse,
    create_backend,
    list_backend_names,
    parse_json_response,
    redact_secrets,
)
from .loop import CRSIOptimizer, RunConfig, RunResult
from .sim import (
    MEMORY_MODES,
    SIM_GUIDANCE_RULES,
    AttemptRecord,
    ProblemEntry,
    SIMStore,
    normalize_root_cause,
)
from .stats import PairedComparison, paired_comparison

__all__ = [
    "AttemptRecord",
    "CRSIOptimizer",
    "CandidateProposal",
    "DomainAdapter",
    "EditOp",
    "EvalFeedback",
    "GuardConfig",
    "GuardReport",
    "GuardViolation",
    "LLMBackend",
    "LLMMessage",
    "LLMRequestError",
    "LLMResponse",
    "MEMORY_MODES",
    "PairedComparison",
    "ProblemEntry",
    "RunConfig",
    "RunResult",
    "SIMStore",
    "SIM_GUIDANCE_RULES",
    "SelectionDecision",
    "TaskResult",
    "TaskSpec",
    "create_backend",
    "list_backend_names",
    "normalize_root_cause",
    "paired_comparison",
    "parse_json_response",
    "redact_secrets",
    "screen_proposal",
]
