"""Unit and integration tests for the LLM-agnostic CRSI + SIM optimizer package."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from optimizer.cli import main as cli_main
from optimizer.domain import (
    CandidateProposal,
    DomainAdapter,
    EditOp,
    EvalFeedback,
    TaskResult,
    TaskSpec,
)
from optimizer.domains import Win11HardeningDomain
from optimizer.guards import GuardConfig, annealed_edit_budget, screen_proposal
from optimizer.llm import (
    AnthropicBackend,
    CallableBackend,
    CommandBackend,
    DeterministicBackend,
    GeminiBackend,
    LLMBackend,
    LLMMessage,
    LLMRequestError,
    OllamaBackend,
    OpenAICompatBackend,
    create_backend,
    list_backend_names,
    parse_json_response,
    redact_secrets,
)
from optimizer.loop import CRSIOptimizer, RunConfig, _aggregate_feedbacks, _copy_workspace
from optimizer.sim import AttemptRecord, SIMStore
from optimizer.stats import paired_comparison

REPO_ROOT = Path(__file__).resolve().parent.parent


class _ToyDomain(DomainAdapter):
    """Minimal synthetic domain with disjoint evolve & held-out checks."""

    name = "toy"
    editable_paths = ("harness.txt", "extra.txt")
    protected_paths = ("secret_eval.txt", "tests/")

    def __init__(self, *, evo_tasks: list[str], held_tasks: list[str]) -> None:
        self._evo = [TaskSpec(id=t, title=t, category="toy", description=t, split="evolve") for t in evo_tasks]
        self._held = [TaskSpec(id=t, title=t, category="toy", description=t, split="held_out") for t in held_tasks]

    def list_tasks(self, split: str) -> list[TaskSpec]:
        return list(self._evo if split == "evolve" else self._held)

    def evaluate(
        self,
        harness_dir: Path,
        tasks: list[TaskSpec],
        policy_backend: LLMBackend,
        *,
        split: str,
    ) -> EvalFeedback:
        txt = (harness_dir / "harness.txt").read_text(encoding="utf-8") if (harness_dir / "harness.txt").is_file() else ""
        # Policy-sensitive token cost/scoring to test multi-policy synthesis.
        bonus = 1 if policy_backend.model == "pol-b" else 0
        results: list[TaskResult] = []
        for t in tasks:
            token = f"FIX:{t.id}"
            ok = token in txt and (bonus == 0 or "ALL_POL" in txt or t.id != "e2")
            results.append(
                TaskResult(
                    task_id=t.id,
                    passed=ok,
                    score=100.0 if ok else 0.0,
                    summary=f"{t.id}={'ok' if ok else 'fail'}",
                    error="" if ok else f"missing {token}",
                    token_cost=10 if "BLOAT" in txt else 1,
                )
            )
        passed = sum(1 for r in results if r.passed)
        total = len(results)
        return EvalFeedback(
            domain=self.name,
            split=split,
            policy_name=policy_backend.label,
            score=(100.0 * passed / total) if total else 100.0,
            passed=passed,
            total=total,
            token_cost=sum(r.token_cost for r in results),
            results=results,
        )


class TestSIMStore(unittest.TestCase):
    def test_exact_name_merge_and_failed_attempt_retention(self) -> None:
        sim = SIMStore()
        a1 = AttemptRecord(
            round=0,
            sample="s0",
            accepted=True,
            what="first fix",
            files="a.py",
            predicted=["t1", "t2"],
            fixed=["t1"],
            missed=["t2"],
            passed=1,
            total=2,
            domain="src",
        )
        p1 = sim.record_attempt(root_cause="Missing Guard  Check", attempt=a1)
        self.assertEqual(p1.id, "P1")
        a2 = AttemptRecord(
            round=1,
            sample="s1",
            accepted=True,
            what="second fix",
            files="a.py",
            predicted=["t2"],
            fixed=[],
            missed=["t2"],
            regressed=["t1"],
            passed=0,
            total=2,
            domain="src",
        )
        p2 = sim.record_attempt(root_cause="missing guard check", attempt=a2)
        self.assertEqual(p2.id, "P1")
        self.assertEqual(len(sim.problems), 1)
        self.assertEqual(len(sim.problems[0].attempts), 2)
        stats = sim.prediction_stats()
        self.assertEqual(stats["predicted"], 3)
        self.assertEqual(stats["fixed"], 1)
        self.assertEqual(stats["missed"], 2)
        self.assertEqual(stats["regressed"], 1)

        rendered = sim.render_for_prompt("full_sim")
        self.assertIn("P1", rendered)
        self.assertIn("first fix", rendered)
        self.assertIn("second fix", rendered)
        self.assertIn("Missed (unresolved): ['t2']", rendered)
        self.assertIn("Regressed: ['t1']", rendered)
        self.assertIn("How to use SIM", rendered)

    def test_four_transfer_conditions(self) -> None:
        src = SIMStore()
        src.record_attempt(
            root_cause="root alpha",
            attempt=AttemptRecord(
                round=0,
                sample="s0",
                accepted=True,
                what="alpha patch",
                files="x.ps1",
                predicted=["e1"],
                fixed=["e1"],
                missed=[],
                passed=1,
                total=1,
                domain="src",
            ),
        )
        self.assertEqual(src.render_for_prompt("cold_start"), "")
        self.assertEqual(src.render_for_prompt("harness_transfer"), "")

        po = src.carry_into(mode="problem_only", target_arm="t", target_domain="dst", target_policy="p")
        self.assertEqual(po.problems[0].attempts, [])
        po_prompt = po.render_for_prompt("problem_only")
        self.assertIn("root alpha", po_prompt)
        self.assertNotIn("alpha patch", po_prompt)

        fs = src.carry_into(mode="full_sim", target_arm="t", target_domain="dst", target_policy="p", source_arm="src-arm")
        self.assertEqual(len(fs.problems[0].attempts), 1)
        self.assertFalse(fs.problems[0].attempts[0].backfilled)
        self.assertEqual(fs.problems[0].attempts[0].what, "alpha patch")
        self.assertEqual(fs.carried_from["arm"], "src-arm")
        self.assertIn("alpha patch", fs.render_for_prompt("full_sim"))

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "sim.json"
            fs.save(sp)
            reloaded = SIMStore.load(sp)
            self.assertEqual(reloaded.to_dict(), fs.to_dict())


class TestPairedStats(unittest.TestCase):
    def test_table3_paper_scale_paired_stats(self) -> None:
        # 10 synthetic pairs matching arXiv:2611.18856v2 Table 3 scale (9/10 wins, mean ~+2.36).
        base = [50.0] * 10
        deltas = [3.1, 2.4, 1.8, 4.2, 2.9, -0.4, 2.5, 3.0, 2.2, 1.9]
        treat = [b + d for b, d in zip(base, deltas)]
        res = paired_comparison(base, treat)
        self.assertEqual(res.n, 10)
        self.assertAlmostEqual(res.mean_diff, 2.36, places=2)
        self.assertEqual(res.wins, 9)
        self.assertEqual(res.losses, 1)
        self.assertLess(res.t_p_value, 0.01)
        self.assertLess(res.signed_rank_p_value, 0.02)
        self.assertGreater(res.dz, 1.0)
        self.assertGreater(res.ci_95_low, 0.0)


class TestFeedbackAggregation(unittest.TestCase):
    def test_partial_policy_results_keep_error_attribution(self) -> None:
        """Errors/summaries must be attributed to the policy that produced them.

        When one policy's feedback is missing a task (partial evaluation), a
        positional zip(feedbacks, results) misattributes the remaining
        policies' results; aggregation must pair each result with its own
        feedback instead.
        """

        def fb(policy: str, results: list[TaskResult], score: float, passed: int) -> EvalFeedback:
            return EvalFeedback(
                domain="toy", split="evolve", policy_name=policy, score=score,
                passed=passed, total=len(results),
                token_cost=sum(r.token_cost for r in results), results=results,
            )

        def tr(tid: str, passed: bool, summary: str, error: str) -> TaskResult:
            return TaskResult(
                task_id=tid, passed=passed, score=100.0 if passed else 0.0,
                summary=summary, error=error, token_cost=1,
            )

        # Policy order matters: the FIRST feedback has t2, the SECOND lacks it,
        # the THIRD has it with an error — a positional zip would label pol-c's
        # error as pol-b's.
        fb_a = fb("pol-a", [tr("t1", True, "a1-ok", ""), tr("t2", True, "a2-ok", "")], 100.0, 2)
        fb_b = fb("pol-b", [tr("t1", True, "b1-ok", "")], 100.0, 1)
        fb_c = fb("pol-c", [tr("t1", True, "c1-ok", ""), tr("t2", False, "c2-fail", "c-explained")], 50.0, 1)

        agg = _aggregate_feedbacks("toy", "evolve", [fb_a, fb_b, fb_c])
        by = agg.by_task()
        self.assertIn("[pol-c] c-explained", by["t2"].error)
        self.assertNotIn("[pol-b]", by["t2"].error)
        self.assertIn("[pol-c] c2-fail", by["t2"].summary)
        self.assertNotIn("[pol-b]", by["t2"].summary)
        # t1 passes under every policy; t2 fails overall (pol-c failed it).
        self.assertEqual(agg.total, 2)
        self.assertEqual(agg.passed, 1)
        # Missing a task is not a pass for that policy: t2 was not all-pass.
        self.assertFalse(by["t2"].passed)


class TestLLMBackendsAndParsing(unittest.TestCase):
    def test_json_repair_and_inner_quotes(self) -> None:
        raw = '```json\n{"what": "fixed "quoted" bug", "predicted": ["a",], "abstain": false}\n```'
        parsed, notes = parse_json_response(raw)
        self.assertEqual(parsed["predicted"], ["a"])
        self.assertIn("stripped-markdown-fence", notes)
        self.assertIn("escaped-inner-quotes", notes)

        trunc = '{"abstain": false, "edits": [{"path": "x.txt"'
        parsed2, notes2 = parse_json_response(trunc)
        self.assertFalse(parsed2["abstain"])
        self.assertIn("closed-truncated-delimiters", notes2)

    def test_config_example_parses_and_documents_inert_keys(self) -> None:
        """The copy-paste example must parse and say which keys are inert.

        `_`-prefixed keys are reference-only (the loader never reads them);
        without a `_readme` a reader can reasonably assume `_alternative_backends`
        does something. The real multi-policy key is `extra_policy_backends`.
        """
        cfg = json.loads((REPO_ROOT / "optimizer" / "config.example.json").read_text(encoding="utf-8"))
        for key in ("suite", "mode", "rounds", "candidates_per_round",
                    "policy_backend", "proposer_backend", "selector_backend"):
            self.assertIn(key, cfg)
        inert = [k for k in cfg if k.startswith("_")]
        self.assertTrue(inert, "expected documented inert example keys")
        readme = str(cfg.get("_readme", ""))
        self.assertIn("extra_policy_backends", readme)
        for key in inert:
            if key == "_readme":
                continue
            with self.subTest(inert_key=key):
                self.assertIn(key, readme, f"inert key {key!r} not explained by _readme")

    def test_secret_redaction(self) -> None:
        fake_sk = "sk-" + "A1b2C3d4E5f6G7h8I9j0"
        fake_gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9"
        redacted = redact_secrets(f"error key={fake_sk} token {fake_gh} Bearer {'x' * 24}")
        self.assertNotIn(fake_sk, redacted)
        self.assertNotIn(fake_gh, redacted)
        self.assertIn("<REDACTED>", redacted)

    def test_list_backends_and_command_callable(self) -> None:
        names = list_backend_names()
        for expected in ("deterministic", "openai-compat", "anthropic", "gemini", "ollama", "command", "callable"):
            self.assertIn(expected, names)

        cb = CallableBackend(lambda msgs, **kw: '{"ok": true}', model="fn-1")
        self.assertEqual(cb.generate([LLMMessage("user", "hi")]).text, '{"ok": true}')

        cmd_backend = CommandBackend(
            command=[
                sys.executable,
                "-c",
                "import json,sys; d=json.load(sys.stdin); print(json.dumps({'text': 'echo:' + d['messages'][0]['content'], 'input_tokens': 5, 'output_tokens': 3}))",
            ],
            model="cli-echo",
        )
        resp = cmd_backend.generate([LLMMessage("user", "ping")])
        self.assertEqual(resp.text, "echo:ping")
        self.assertEqual(resp.total_tokens, 8)

    def test_http_backends_against_local_mock_server(self) -> None:
        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path.endswith("/chat/completions"):
                    body = {"model": "m-oai", "choices": [{"message": {"content": "oai-ok"}}], "usage": {"prompt_tokens": 4, "completion_tokens": 2}}
                elif self.path.endswith("/v1/messages"):
                    body = {"model": "m-ant", "content": [{"type": "text", "text": "ant-ok"}], "usage": {"input_tokens": 3, "output_tokens": 5}}
                elif ":generateContent" in self.path:
                    body = {"candidates": [{"content": {"parts": [{"text": "gem-ok"}]}}], "usageMetadata": {"promptTokenCount": 2, "candidatesTokenCount": 6}}
                elif self.path.endswith("/api/chat"):
                    body = {"model": "m-oll", "message": {"content": "oll-ok"}, "prompt_eval_count": 7, "eval_count": 4}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                encoded = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            oai = OpenAICompatBackend(model="m-oai", base_url=f"{base}/v1", api_key="k", allow_network=False)
            self.assertEqual(oai.generate([LLMMessage("user", "hi")]).text, "oai-ok")

            ant = AnthropicBackend(model="m-ant", base_url=base, api_key="k", allow_network=False)
            self.assertEqual(ant.generate([LLMMessage("user", "hi")]).text, "ant-ok")

            gem = GeminiBackend(model="m-gem", base_url=f"{base}/v1beta", api_key="k", allow_network=False)
            self.assertEqual(gem.generate([LLMMessage("user", "hi")]).text, "gem-ok")

            oll = OllamaBackend(model="m-oll", base_url=base, allow_network=False)
            self.assertEqual(oll.generate([LLMMessage("user", "hi")]).text, "oll-ok")

            blocked = create_backend(
                {"provider": "openai-compat", "model": "x", "base_url": "https://api.openai.com/v1", "allow_network": False}
            )
            with self.assertRaises(LLMRequestError):
                blocked.generate([LLMMessage("user", "hi")])
        finally:
            srv.shutdown()
            srv.server_close()


class TestGuards(unittest.TestCase):
    def test_annealed_budget_monotone(self) -> None:
        budgets = [annealed_edit_budget(r, 6, 1, 4) for r in range(6)]
        self.assertEqual(budgets[0], 4)
        self.assertEqual(budgets[-1], 1)
        self.assertEqual(budgets, sorted(budgets, reverse=True))

    def test_blocks_reward_hacking_and_allows_abstain(self) -> None:
        cfg = GuardConfig(
            protected_paths=("verify.py", "optimizer/"),
            editable_paths=("WIM-Servicer-0.2.0.ps1", "tests/"),
            held_out_task_ids=("secret-ho-99",),
            max_edits_min=1,
            max_edits_max=1,
            allow_test_edits=True,
        )
        abstain = CandidateProposal(sample="s0", problem_id=None, root_cause="none", what="abstain", rationale="ok", predicted=[], edits=[], abstain=True)
        self.assertTrue(screen_proposal(abstain, cfg).passed)

        # Protected path + traversal
        p_prot = CandidateProposal(sample="s0", problem_id=None, root_cause="x", what="x", rationale="x", predicted=[], edits=[EditOp("verify.py", "replace", "a", "b")])
        self.assertIn("PROTECTED_PATH", [v.code for v in screen_proposal(p_prot, cfg).violations])

        p_trav = CandidateProposal(sample="s0", problem_id=None, root_cause="x", what="x", rationale="x", predicted=[], edits=[EditOp("../escape.py", "replace", "a", "b")])
        self.assertIn("PATH_TRAVERSAL", [v.code for v in screen_proposal(p_trav, cfg).violations])

        # Skip marker + assertion deletion
        p_weak = CandidateProposal(
            sample="s0",
            problem_id=None,
            root_cause="x",
            what="x",
            rationale="x",
            predicted=[],
            edits=[EditOp("tests/t.py", "replace", "self.assertEqual(1, 1)\nself.assertTrue(True)", "@unittest.skip('bye')\nself.assertEqual(1, 1)")],
        )
        codes = {v.code for v in screen_proposal(p_weak, cfg).violations}
        self.assertIn("SKIP_MARKER_ADDED", codes)
        self.assertIn("ASSERTION_WEAKENED", codes)

        # Held-out task leakage + banned PS7 operator + fake secret
        fake_key = "sk-" + "Q" * 24
        ps7_op = "?" + "?"
        p_leak = CandidateProposal(
            sample="s0",
            problem_id=None,
            root_cause="x",
            what="x",
            rationale="x",
            predicted=[],
            edits=[EditOp("WIM-Servicer-0.2.0.ps1", "replace", "$a = 1", f"# secret-ho-99 {fake_key}\n$a = $b {ps7_op} 1")],
        )
        codes2 = {v.code for v in screen_proposal(p_leak, cfg).violations}
        self.assertIn("HELDOUT_LEAKAGE", codes2)
        self.assertIn("PS7_ONLY_SYNTAX", codes2)
        self.assertIn("SECRET_LEAK", codes2)

    def test_write_op_on_test_path_screened_against_baseline(self) -> None:
        """A `write` must not gut assertions or sneak skip markers past screening.

        `domain.apply_edits` overwrites the file wholesale on `write` and never
        validates old_text, so the screen must compare new_text against the
        incumbent baseline file, not the proposer-supplied old_text.
        """
        cfg = GuardConfig(
            editable_paths=("tests/",),
            allow_test_edits=True,
            max_edits_min=1,
            max_edits_max=4,
        )
        original = (
            "import unittest\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(1, 1)\n"
            "        self.assertTrue(True)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "incumbent"
            (baseline / "tests").mkdir(parents=True)
            (baseline / "tests" / "t.py").write_text(original, encoding="utf-8")

            def codes_for(edit: EditOp, root=baseline):
                prop = CandidateProposal(
                    sample="s0", problem_id=None, root_cause="x", what="x",
                    rationale="x", predicted=[], edits=[edit],
                )
                if root is None:
                    return {v.code for v in screen_proposal(prop, cfg).violations}
                return {v.code for v in screen_proposal(prop, cfg, baseline_root=root).violations}

            # (a) full-file write that guts assertions is rejected.
            weakened = "import unittest\n\nclass T(unittest.TestCase):\n    def test_one(self):\n        pass\n"
            self.assertIn(
                "ASSERTION_WEAKENED",
                codes_for(EditOp("tests/t.py", "write", "", weakened)),
            )

            # (b) a lying old_text containing a skip marker cannot mask an
            # ADDED skip marker: write screening ignores old_text entirely.
            lying_old = "@unittest.skip('mask')\n" + original
            sneaky = "@unittest.skip('nope')\n" + original
            self.assertIn(
                "SKIP_MARKER_ADDED",
                codes_for(EditOp("tests/t.py", "write", lying_old, sneaky)),
            )

            # (c) a write that preserves the assertion count passes.
            peer = original.replace("self.assertTrue(True)", "self.assertFalse(False)")
            self.assertEqual(codes_for(EditOp("tests/t.py", "write", "", peer)), set())

            # (d) a brand-new test file (absent from the baseline) is allowed.
            new_file = (
                "import unittest\n\n"
                "class N(unittest.TestCase):\n"
                "    def test_new(self):\n"
                "        self.assertEqual(2, 2)\n"
            )
            self.assertEqual(
                codes_for(EditOp("tests/new_test.py", "write", "", new_file)),
                set(),
            )

            # (e) without a baseline_root the write cannot be verified and is
            # rejected fail-closed instead of silently trusted.
            self.assertIn(
                "TEST_WRITE_UNVERIFIABLE",
                codes_for(EditOp("tests/t.py", "write", "", weakened), root=None),
            )


class TestCRSILoop(unittest.TestCase):
    def test_cross_model_loop_held_out_isolation_stop_and_resume(self) -> None:
        seen_proposer_prompts: list[str] = []
        seen_selector_prompts: list[str] = []

        def proposer_fn(msgs: list[LLMMessage], system: str = "", **_kw: object) -> str:
            seen_proposer_prompts.append(system + "\n" + msgs[0].content)
            payload = json.loads(msgs[0].content)
            r = payload["round"]
            if r == 0:
                return json.dumps(
                    {
                        "root_cause": "missing task fixes",
                        "what": "add FIX:e1",
                        "rationale": "addresses e1",
                        "predicted": ["e1", "e2"],  # deliberate miss on e2
                        "edits": [{"path": "harness.txt", "op": "replace", "old_text": "BASE", "new_text": "BASE FIX:e1"}],
                    }
                )
            return json.dumps(
                {
                    "root_cause": "missing task fixes",
                    "what": "add FIX:e2 ALL_POL",
                    "rationale": "addresses e2 for all policies",
                    "predicted": ["e2"],
                    "edits": [{"path": "harness.txt", "op": "replace", "old_text": "FIX:e1", "new_text": "FIX:e1 FIX:e2 ALL_POL"}],
                }
            )

        def selector_fn(msgs: list[LLMMessage], system: str = "", **_kw: object) -> str:
            seen_selector_prompts.append(system + "\n" + msgs[0].content)
            return json.dumps({"accept": True, "chosen_sample": "s0", "reason": "justified evolve gain"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            (ws / "harness.txt").write_text("BASE\n", encoding="utf-8")
            # Seed durable state so the repo-lessons prompt path is exercised
            # end-to-end. The LEDGER row deliberately cites the held-out ID:
            # prompts must carry the lessons block AND scrub the ID.
            (ws / "state").mkdir()
            (ws / "state" / "GUARDS.md").write_text(
                "# GUARDS\n\n- G-E2E-LESSONS [contract]: loop invariant must hold.\n",
                encoding="utf-8",
            )
            (ws / "state" / "LEDGER.jsonl").write_text(
                json.dumps(
                    {
                        "id": "E2E-LESSONS-1",
                        "date": "2026-12-15",
                        "category": "test",
                        "status": "fixed",
                        "fp": "0123456789ab",
                        "root_cause": "ledger cites held-out HO-UNIQUE-77 (scrub probe)",
                        "guard": "scrub held-out IDs before any prompt",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            out = root / "run"

            dom = _ToyDomain(evo_tasks=["e1", "e2"], held_tasks=["HO-UNIQUE-77"])
            cfg = RunConfig(
                arm_name="cross-model-test",
                workspace_dir=ws,
                output_dir=out,
                mode="full_sim",
                rounds=1,
                candidates_per_round=1,
                enforce_cost_rule=True,
                cost_beta0=0.0,
                cost_beta1=1.0,
            )
            opt = CRSIOptimizer(
                domain=dom,
                policy_backend=DeterministicBackend(model="pol-a"),
                extra_policy_backends=[DeterministicBackend(model="pol-b")],
                proposer_backend=CallableBackend(proposer_fn, model="prop-llm"),
                selector_backend=CallableBackend(selector_fn, model="sel-llm"),
                config=cfg,
            )
            res1 = opt.run()
            self.assertEqual(res1.rounds_completed, 1)
            self.assertEqual(res1.start_evolve_score, 0.0)
            self.assertEqual(res1.final_evolve_score, 50.0)
            self.assertEqual(res1.prediction_stats["missed"], 1)
            self.assertTrue((out / "manifests" / "round-000.json").is_file())
            self.assertEqual((ws / "harness.txt").read_text(encoding="utf-8"), "BASE\n")

            # Resume for round 2.
            cfg2 = RunConfig(
                arm_name="cross-model-test",
                workspace_dir=ws,
                output_dir=out,
                mode="full_sim",
                rounds=2,
                candidates_per_round=1,
                resume=True,
            )
            opt2 = CRSIOptimizer(
                domain=dom,
                policy_backend=DeterministicBackend(model="pol-a"),
                extra_policy_backends=[DeterministicBackend(model="pol-b")],
                proposer_backend=CallableBackend(proposer_fn, model="prop-llm"),
                selector_backend=CallableBackend(selector_fn, model="sel-llm"),
                config=cfg2,
            )
            res2 = opt2.run()
            self.assertEqual(res2.rounds_completed, 2)
            self.assertEqual(res2.final_evolve_score, 100.0)
            # Round 2 proposer & selector MUST have seen prior missed prediction in full SIM!
            self.assertIn("Missed (unresolved): ['e2']", seen_proposer_prompts[1])
            self.assertIn("Missed (unresolved): ['e2']", seen_selector_prompts[1])

            # Held-out task IDs MUST NEVER leak into proposer or selector prompts —
            # including via the seeded ledger citation (scrub path, not just the
            # no-state path this test used to exercise).
            for prompt in seen_proposer_prompts + seen_selector_prompts:
                self.assertNotIn("HO-UNIQUE-77", prompt)

            # The repo-lessons block must actually reach BOTH prompts, with the
            # held-out ID replaced by the scrub marker.
            for prompt in seen_proposer_prompts + seen_selector_prompts:
                self.assertIn("Repository lessons", prompt)
                self.assertIn("G-E2E-LESSONS", prompt)
            self.assertIn("<held-out-id>", "\n".join(seen_proposer_prompts + seen_selector_prompts))

            # Verify STOP sentinel halts cleanly before running round 0.
            out_stop = root / "stopped"
            out_stop.mkdir()
            (out_stop / "STOP").write_text("halt\n", encoding="utf-8")
            opt_stop = CRSIOptimizer(
                domain=dom,
                policy_backend=DeterministicBackend(model="pol-a"),
                proposer_backend=CallableBackend(proposer_fn, model="prop-llm"),
                selector_backend=DeterministicBackend(model="sel-llm"),
                config=RunConfig(arm_name="stop-test", workspace_dir=ws, output_dir=out_stop, rounds=3, candidates_per_round=1),
            )
            res_stop = opt_stop.run()
            self.assertEqual(res_stop.rounds_completed, 0)
            self.assertIn("STOP", res_stop.stopped_early_reason)

    def test_win11_hardening_isolated_end_to_end_and_cli_continue(self) -> None:
        if os.environ.get("CRSI_EVAL_NESTED") == "1":
            return
        import shutil

        # 1. Confirm live repo now passes all fixed structural & safety checks.
        live_dom = Win11HardeningDomain(suite="structural")
        live_evo = live_dom.evaluate(REPO_ROOT, live_dom.list_tasks("evolve"), DeterministicBackend(), split="evolve")
        live_ho = live_dom.evaluate(REPO_ROOT, live_dom.list_tasks("held_out"), DeterministicBackend(), split="held_out")
        self.assertEqual(live_evo.score, 100.0, f"live structural evolve failures: {[r.error for r in live_evo.failing_tasks()]}")
        self.assertEqual(live_ho.score, 100.0, f"live structural held-out failures: {[r.error for r in live_ho.failing_tasks()]}")
        # The full suite's held-out split carries documentation pins (e.g. the
        # catalogue row-count consistency task) that the structural split does
        # not; evaluate it too so a stale pin cannot hide behind evolve-only
        # score receipts (observed 2026-12-15: prompt_compliance held-out 80
        # while structural/evolve read 100).
        live_all = Win11HardeningDomain(suite="all")
        live_all_ho = live_all.evaluate(REPO_ROOT, live_all.list_tasks("held_out"), DeterministicBackend(), split="held_out")
        self.assertEqual(live_all_ho.score, 100.0, f"live all-suite held-out failures: {[r.error for r in live_all_ho.failing_tasks()]}")

        # 2. Re-inject historical e3ef3ea regressions into an isolated copy and verify
        #    full cross-dataset CRSI + SIM recovery without touching REPO_ROOT.
        ps_before = (REPO_ROOT / "WIM-Servicer-0.2.0.ps1").read_bytes()
        with tempfile.TemporaryDirectory() as td:
            buggy_ws = Path(td) / "buggy_ws"
            shutil.copytree(
                REPO_ROOT,
                buggy_ws,
                ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "node_modules", ".arena"),
            )

            # Bug A: FirstBootPayload.Tests.ps1 resolves $PSScriptRoot instead of parent.
            fb_path = buggy_ws / "tests/FirstBootPayload.Tests.ps1"
            fb_txt = fb_path.read_text(encoding="utf-8-sig")
            fb_fixed = "if ($PSScriptRoot) { $global:FirstBootTestRepoRoot = Split-Path -Parent $PSScriptRoot }"
            fb_buggy = "if ($PSScriptRoot) { $global:FirstBootTestRepoRoot = $PSScriptRoot }"
            self.assertIn(fb_fixed, fb_txt)
            fb_path.write_bytes(b"\xef\xbb\xbf" + fb_txt.replace(fb_fixed, fb_buggy, 1).encode("utf-8"))

            # Bug B: CI workflow omits FailedContainersCount/FailedBlocksCount/Result gate.
            wf_path = buggy_ws / ".github/workflows/windows-powershell51-parse.yml"
            wf_txt = wf_path.read_text(encoding="utf-8")
            wf_fixed = "if ($result.FailedCount -gt 0 -or $failed.Count -gt 0 -or $result.FailedContainersCount -gt 0 -or $result.FailedBlocksCount -gt 0 -or $result.Result -ne 'Passed') {"
            wf_buggy = "if ($result.FailedCount -gt 0 -or $failed.Count -gt 0) {"
            self.assertIn(wf_fixed, wf_txt)
            wf_path.write_text(wf_txt.replace(wf_fixed, wf_buggy, 1), encoding="utf-8")

            # Bug C/D/E in WIM-Servicer-0.2.0.ps1 ($configText order, PE bounds, ImageRoot trim).
            ps_path = buggy_ws / "WIM-Servicer-0.2.0.ps1"
            ps_txt = ps_path.read_bytes().decode("utf-8-sig")
            cur_bot = (
                "        $configObject['windows']['w3_first_logon'] = $w3Result\n"
                "        # Specialize window (spec section 12): stage or refuse via the validated\n"
                "        # create-or-merge helper; the config and manifest record the real outcome.\n"
                "        $specializeOutcome = New-SpecializeRunSynchronousEntry -WindowsDir $windowsDir -Command $specializeCommand\n"
                "        $preOobeResult = [string]$specializeOutcome.Result\n"
                "        $preOobeReason = [string]$specializeOutcome.Reason\n"
                "        if ($preOobeResult -eq 'StagedSpecialize') { $actions += 'staged-specialize-entry' }\n"
                "        elseif ($preOobeResult -eq 'AlreadyStaged') { $actions += 'specialize-already-staged' }\n"
                "        else { $actions += 'specialize-deferred' }\n"
                "        # Config records a STABLE window state (spec section 12): once staged the\n"
                "        # label stays 'Staged' across re-emissions so the config stays byte-stable;\n"
                "        # the per-run outcome (StagedSpecialize/AlreadyStaged) lives in the manifest.\n"
                "        $specializeConfigStatus = if ($preOobeResult -eq 'StagedSpecialize' -or $preOobeResult -eq 'AlreadyStaged') { 'Staged' } else { $preOobeResult }\n"
                "        $configObject['windows']['specialize_run_synchronous'] = $specializeConfigStatus\n"
                "        $configText = ($configObject | ConvertTo-Json -Depth 8)\n"
                "        $configSha = Get-Sha256StringHex -Text $configText\n"
                "        $configAction = 'Create'\n"
                "        if (Test-Path -LiteralPath $configPath -PathType Leaf) {\n"
                "            $existingConfigSha = Get-Sha256FileHex -Path $configPath\n"
                "            if ($existingConfigSha -eq $configSha) { $configAction = 'AlreadyStaged' }\n"
                "            else { $configAction = 'Update' }\n"
                "        }\n"
                "        if ($configAction -eq 'Update') {"
            )
            bug_bot = (
                "        $configObject['windows']['w3_first_logon'] = $w3Result\n"
                "        $configText = ($configObject | ConvertTo-Json -Depth 8)\n"
                "        if ($configAction -eq 'Update') {"
            )
            anchor_top = "        else { $payloadAction = 'Update' }\n    }\n\n    $setupAction = 'Create'"
            bug_top = (
                "        else { $payloadAction = 'Update' }\n    }\n"
                "    $configBytes = [System.Text.Encoding]::UTF8.GetBytes($configText)\n"
                "    $configSha = Get-Sha256StringHex -Text $configText\n"
                "    $configAction = 'Create'\n"
                "    if (Test-Path -LiteralPath $configPath -PathType Leaf) {\n"
                "        $existingConfigSha = Get-Sha256FileHex -Path $configPath\n"
                "        if ($existingConfigSha -eq $configSha) { $configAction = 'AlreadyStaged' }\n"
                "        else { $configAction = 'Update' }\n"
                "    }\n\n    $setupAction = 'Create'"
            )
            self.assertEqual(ps_txt.count(cur_bot), 1)
            self.assertEqual(ps_txt.count(anchor_top), 1)
            ps_txt = ps_txt.replace(anchor_top, bug_top, 1).replace(cur_bot, bug_bot, 1)

            pe_fixed = (
                "                        if ($archStream.Length -lt 0x40) {\n"
                "                            $archValue = 'pe-header-too-short'\n"
                "                        }\n"
                "                        else {\n"
                "                            $archStream.Position = 0x3C\n"
                "                            $peOffset = $archReader.ReadUInt32()\n"
                "                            if ($peOffset -gt ($archStream.Length - 6)) {\n"
                "                                $archValue = 'pe-offset-out-of-bounds'\n"
                "                            }\n"
                "                            else {\n"
                "                                $archStream.Position = $peOffset"
            )
            pe_buggy = (
                "                        $archStream.Position = 0x3C\n"
                "                        $peOffset = $archReader.ReadUInt32()\n"
                "                        $archStream.Position = $peOffset"
            )
            self.assertIn(pe_fixed, ps_txt)
            # Also unwrap the extra closing braces for the injected PE regression copy.
            ps_txt = ps_txt.replace(pe_fixed, pe_buggy, 1)
            ps_txt = ps_txt.replace(
                "                                $peSignature = $archReader.ReadUInt32()\n"
                "                                if ($peSignature -eq 0x00004550) {\n"
                "                                    $machine = $archReader.ReadUInt16()\n"
                "                                    if ($machine -eq 0x8664) { $archValue = 'x64' }\n"
                "                                    elseif ($machine -eq 0xAA64) { $archValue = 'arm64' }\n"
                "                                    elseif ($machine -eq 0x014c) { $archValue = 'x86' }\n"
                "                                    else { $archValue = 'machine-0x' + ('{0:X4}' -f $machine) }\n"
                "                                }\n"
                "                                else { $archValue = 'pe-signature-unexpected' }\n"
                "                            }\n"
                "                        }",
                "                        $peSignature = $archReader.ReadUInt32()\n"
                "                        if ($peSignature -eq 0x00004550) {\n"
                "                            $machine = $archReader.ReadUInt16()\n"
                "                            if ($machine -eq 0x8664) { $archValue = 'x64' }\n"
                "                            elseif ($machine -eq 0xAA64) { $archValue = 'arm64' }\n"
                "                            elseif ($machine -eq 0x014c) { $archValue = 'x86' }\n"
                "                            else { $archValue = 'machine-0x' + ('{0:X4}' -f $machine) }\n"
                "                        }\n"
                "                        else { $archValue = 'pe-signature-unexpected' }",
                1,
            )

            ir_fixed = "$currentImageRoot = [System.IO.Path]::GetFullPath($ImageRoot).TrimEnd('\\')"
            ir_buggy = "$currentImageRoot = [System.IO.Path]::GetFullPath($ImageRoot)"
            self.assertIn(ir_fixed, ps_txt)
            ps_txt = ps_txt.replace(ir_fixed, ir_buggy, 1)
            ps_path.write_bytes(b"\xef\xbb\xbf" + ps_txt.encode("utf-8"))

            src_out = Path(td) / "src"
            dst_out = Path(td) / "dst"

            rc1 = cli_main(
                [
                    "run",
                    "--workspace",
                    str(buggy_ws),
                    "--arm-name",
                    "src-structural",
                    "--suite",
                    "structural",
                    "--mode",
                    "full_sim",
                    "--rounds",
                    "4",
                    "--candidates",
                    "3",
                    "--allow-test-edits",
                    "--output-dir",
                    str(src_out),
                ]
            )
            self.assertEqual(rc1, 0)
            src_summary = json.loads((src_out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(src_summary["start_evolve_score"], 25.0)
            self.assertEqual(src_summary["final_evolve_score"], 100.0)
            self.assertGreaterEqual(src_summary["accepted_edits"], 3)

            # Confirm promoted PS1 preserved UTF-8 BOM + LF-only endings.
            promoted_ps = (src_out / "incumbent" / "WIM-Servicer-0.2.0.ps1").read_bytes()
            self.assertTrue(promoted_ps.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", promoted_ps)

            # Continue cross-dataset into safety_docs suite inheriting incumbent + SIM.
            rc2 = cli_main(
                [
                    "continue",
                    "--from-run",
                    str(src_out),
                    "--arm-name",
                    "dst-safety-docs",
                    "--suite",
                    "safety_docs",
                    "--mode",
                    "full_sim",
                    "--rounds",
                    "3",
                    "--candidates",
                    "2",
                    "--final-held-out-only",
                    "--output-dir",
                    str(dst_out),
                ]
            )
            self.assertEqual(rc2, 0)
            dst_summary = json.loads((dst_out / "summary.json").read_text(encoding="utf-8"))
            # 2/4 safety_docs evolve tasks pass on the injected-bug copy
            # (repo-validate-state and repo-ledger-contract are state gates the
            # product bugs do not touch); was 1/3 before repo-ledger-contract
            # joined the suite.
            self.assertAlmostEqual(dst_summary["start_evolve_score"], 50.0, places=2)
            self.assertEqual(dst_summary["final_evolve_score"], 100.0)
            # True root-cause fix preserved test_w3_first_logon.py + verify.py inside incumbent/.
            self.assertGreaterEqual(dst_summary["final_held_out_score"], 66.67)

            dst_sim = SIMStore.load(dst_out / "sim.json")
            self.assertEqual(dst_sim.carried_from["arm"], "src-structural")
            self.assertGreaterEqual(len(dst_sim.problems), 5)

            # Verify live repo checkout remained completely untouched!
            self.assertEqual((REPO_ROOT / "WIM-Servicer-0.2.0.ps1").read_bytes(), ps_before)

    def test_win11_splits_strictly_disjoint(self) -> None:
        for suite in ("structural", "safety_docs", "prompt_compliance", "deep_correctness", "all"):
            dom = Win11HardeningDomain(suite=suite)
            evo = {t.id for t in dom.list_tasks("evolve")}
            held = {t.id for t in dom.list_tasks("held_out")}
            self.assertTrue(evo)
            self.assertTrue(held)
            self.assertEqual(evo & held, set())

    def test_workspace_copy_excludes_default_run_output_dir(self) -> None:
        """Default in-workspace output (`.crsi-runs`) must never recurse into incumbents.

        Regression guard: the default ``--output-dir`` resolves to
        ``<workspace>/.crsi-runs/<arm>``; a workspace copy that includes it nests
        each prior run inside the next one until the filesystem rejects the path
        (observed here as ENAMETOOLONG over 914 MB of recursive copies).
        """
        domain = Win11HardeningDomain()
        self.assertIn(".crsi-runs", domain.ignore_copy_names)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            stale = root / ".crsi-runs" / "crsi-run" / "incumbent"
            stale.mkdir(parents=True)
            (stale / "marker.txt").write_text("prior run", encoding="utf-8")
            (root / "README.md").write_text("# ws\n", encoding="utf-8")
            dst = Path(td) / "incumbent"
            _copy_workspace(root, dst, domain.ignore_copy_names)
            self.assertTrue((dst / "README.md").is_file())
            self.assertFalse((dst / ".crsi-runs").exists())
            # Negative control: without the ignore the stale run dir is copied —
            # the exact precondition for recursive nesting.
            dst2 = Path(td) / "incumbent-unignored"
            _copy_workspace(root, dst2, ())
            self.assertTrue(
                (dst2 / ".crsi-runs" / "crsi-run" / "incumbent" / "marker.txt").is_file()
            )


if __name__ == "__main__":
    unittest.main()
