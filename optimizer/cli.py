"""Command-line interface for the LLM-agnostic CRSI + SIM recursive optimizer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .domains import Win11HardeningDomain
from .llm import create_backend, list_backend_names
from .loop import CRSIOptimizer, RunConfig
from .sim import MEMORY_MODES, SIMStore
from .stats import paired_comparison


def _load_config_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _resolve_backend(cli_spec: str | None, cfg_spec: Any, fallback: str) -> Any:
    if cli_spec:
        return create_backend(cli_spec)
    if cfg_spec is not None:
        return create_backend(cfg_spec)
    return create_backend(fallback)


def _cmd_list_backends(_args: argparse.Namespace) -> int:
    for name in list_backend_names():
        print(name)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    file_cfg = _load_config_file(args.config)
    suite = args.suite or file_cfg.get("suite", "all")
    domain = Win11HardeningDomain(suite=suite)

    policy_backend = _resolve_backend(args.policy, file_cfg.get("policy_backend"), "deterministic:offline")
    proposer_backend = _resolve_backend(args.proposer, file_cfg.get("proposer_backend"), "deterministic:win11-hardening-engine")
    selector_backend = _resolve_backend(args.selector, file_cfg.get("selector_backend"), "deterministic:score-selector")
    extra_policies = [
        create_backend(spec) for spec in (file_cfg.get("extra_policy_backends") or [])
    ]

    workspace = Path(args.workspace or file_cfg.get("workspace_dir") or Path.cwd()).resolve()
    output_dir = Path(args.output_dir or file_cfg.get("output_dir") or (workspace / ".crsi-runs" / args.arm_name)).resolve()

    source_sim = Path(args.source_sim).resolve() if args.source_sim else (
        Path(file_cfg["source_sim_path"]).resolve() if file_cfg.get("source_sim_path") else None
    )

    run_cfg = RunConfig(
        arm_name=args.arm_name,
        workspace_dir=workspace,
        output_dir=output_dir,
        mode=args.mode or file_cfg.get("mode", "full_sim"),
        rounds=int(args.rounds if args.rounds is not None else file_cfg.get("rounds", 5)),
        candidates_per_round=int(
            args.candidates if args.candidates is not None else file_cfg.get("candidates_per_round", 3)
        ),
        max_edits_min=int(file_cfg.get("max_edits_min", 1)),
        max_edits_max=int(file_cfg.get("max_edits_max", 3)),
        noise_floor=float(file_cfg.get("noise_floor", 0.0)),
        enforce_cost_rule=bool(file_cfg.get("enforce_cost_rule", False)),
        cost_beta0=float(file_cfg.get("cost_beta0", 0.0)),
        cost_beta1=float(file_cfg.get("cost_beta1", 0.0)),
        allow_test_edits=bool(args.allow_test_edits or file_cfg.get("allow_test_edits", False)),
        evaluate_held_out_each_round=not bool(args.final_held_out_only),
        apply_to_workspace=bool(args.apply_to_workspace),
        source_sim_path=source_sim,
        source_arm=args.source_arm or str(file_cfg.get("source_arm", "")),
        source_domain=args.source_domain or str(file_cfg.get("source_domain", "")),
        source_policy=args.source_policy or str(file_cfg.get("source_policy", "")),
        resume=bool(args.resume),
    )

    opt = CRSIOptimizer(
        domain=domain,
        policy_backend=policy_backend,
        proposer_backend=proposer_backend,
        selector_backend=selector_backend,
        config=run_cfg,
        extra_policy_backends=extra_policies,
    )
    result = opt.run()
    print(json.dumps(result.to_dict(), indent=2))
    return 0


def _cmd_continue(args: argparse.Namespace) -> int:
    source_dir = Path(args.from_run).resolve()
    source_summary = json.loads((source_dir / "summary.json").read_text(encoding="utf-8"))
    args.workspace = str(source_dir / "incumbent")
    args.source_sim = str(source_dir / "sim.json")
    args.source_arm = source_summary.get("arm_name", source_dir.name)
    args.source_domain = source_summary.get("domain", "")
    args.source_policy = source_summary.get("policy_model", "")
    return _cmd_run(args)


def _cmd_inspect_sim(args: argparse.Namespace) -> int:
    sim = SIMStore.load(args.sim_path)
    if args.format == "prompt":
        print(sim.render_for_prompt(args.mode))
    else:
        print(json.dumps({"stats": sim.prediction_stats(), "sim": sim.to_dict()}, indent=2))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    payload = json.loads(Path(args.scores_json).read_text(encoding="utf-8"))
    res = paired_comparison(payload["baseline"], payload["treatment"])
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m optimizer",
        description="LLM-agnostic Continual Recursive Self-Improvement (CRSI) optimizer with SIM.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-backends", help="List built-in LLM backend providers.")
    p_list.set_defaults(func=_cmd_list_backends)

    def add_run_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", help="Optional JSON config file (see optimizer/config.example.json).")
        p.add_argument("--arm-name", default="crsi-run", help="Name of this optimization run.")
        p.add_argument("--suite", choices=("structural", "safety_docs", "prompt_compliance", "deep_correctness", "all"), help="Evaluation suite.")
        p.add_argument("--mode", choices=MEMORY_MODES, help="SIM transfer condition.")
        p.add_argument("--rounds", type=int, help="Maximum RSI rounds.")
        p.add_argument("--candidates", type=int, help="Candidate proposals per round.")
        p.add_argument("--policy", help="Policy backend spec (provider:model).")
        p.add_argument("--proposer", help="Proposer backend spec (provider:model).")
        p.add_argument("--selector", help="Selector backend spec (provider:model).")
        p.add_argument("--output-dir", help="Directory for run artifacts (sim.json, incumbent/, summary.json).")
        p.add_argument("--allow-test-edits", action="store_true", help="Permit edits to test files (default off).")
        p.add_argument("--final-held-out-only", action="store_true", help="Evaluate held-out split only at start/end.")
        p.add_argument(
            "--apply-to-workspace",
            action="store_true",
            help="Mirror accepted edits back into --workspace (default is isolated copy only).",
        )
        p.add_argument("--resume", action="store_true", help="Resume from checkpoint.json in output-dir.")

    p_run = sub.add_parser("run", help="Run CRSI optimization from a starting workspace.")
    p_run.add_argument("--workspace", help="Source repository path (default: cwd; read-only unless --apply-to-workspace).")
    p_run.add_argument("--source-sim", help="Optional source sim.json to inherit.")
    p_run.add_argument("--source-arm", default="", help="Optional label for source run.")
    p_run.add_argument("--source-domain", default="", help="Optional domain label for source run.")
    p_run.add_argument("--source-policy", default="", help="Optional policy label for source run.")
    add_run_flags(p_run)
    p_run.set_defaults(func=_cmd_run)

    p_cont = sub.add_parser("continue", help="Continue CRSI from a completed run's incumbent + SIM.")
    p_cont.add_argument("--from-run", required=True, help="Path to a previous run output directory.")
    add_run_flags(p_cont)
    p_cont.set_defaults(func=_cmd_continue)

    p_sim = sub.add_parser("inspect-sim", help="Inspect a saved sim.json file or render its prompt view.")
    p_sim.add_argument("sim_path", help="Path to sim.json.")
    p_sim.add_argument("--format", choices=("json", "prompt"), default="prompt")
    p_sim.add_argument("--mode", choices=MEMORY_MODES, default="full_sim")
    p_sim.set_defaults(func=_cmd_inspect_sim)

    p_cmp = sub.add_parser("compare", help="Run paired statistical comparison (t-test + exact signed-rank).")
    p_cmp.add_argument("scores_json", help="JSON file with {\"baseline\": [...], \"treatment\": [...]}.")
    p_cmp.set_defaults(func=_cmd_compare)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
