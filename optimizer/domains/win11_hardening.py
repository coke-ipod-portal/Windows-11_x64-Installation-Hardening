"""Domain adapter targeting Windows-11_x64-Installation-Hardening.

Evaluates REAL, executable, portable invariants directly against an isolated
copy of the repository (never mutating the working checkout unless explicitly
requested). Tasks are cleanly partitioned into disjoint ``evolve`` and
``held_out`` splits across two compatible suites so cross-dataset CRSI works
right out of the box:

- ``structural``: Pester/CI/PowerShell-5.1 correctness & strict-mode invariants
- ``safety_docs``: WS2 offline-safety, PE-header bounds, docs & state freshness
- ``all``: Combined suite with disjoint evolve and held-out halves

Also provides a built-in zero-API deterministic candidate generator for the
``evolve`` failures ONLY (never inspecting held-out task outcomes), so the
full CRSI + SIM loop can run end-to-end inside this offline Linux sandbox.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from ..domain import (
    CandidateProposal,
    DomainAdapter,
    EditOp,
    EvalFeedback,
    TaskResult,
    TaskSpec,
)
from ..llm import LLMBackend

PRODUCT_SCRIPT = "WIM-Servicer-0.1.0.ps1"
WORKFLOW_FILE = ".github/workflows/windows-powershell51-parse.yml"


def _read_utf8(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _extract_function_body(text: str, fn_name: str) -> str:
    """Extract a top-level PS function body while ignoring here-string contents.

    ``New-WimServicerFirstBootPayload`` embeds an entire PowerShell script inside
    a ``@' ... '@`` here-string with column-0 ``function`` lines; scanning line
    by line while tracking here-string delimiters prevents premature truncation.
    """
    lines = text.splitlines(keepends=True)
    header_pat = re.compile(rf"^function {re.escape(fn_name)} \{{")
    end_pat = re.compile(r"^(?:function [A-Za-z0-9_-]+ \{|# Main\s*$)")
    capturing = False
    in_here: str | None = None
    out: list[str] = []
    for line in lines:
        stripped = line.rstrip("\r\n")
        if in_here is not None:
            if capturing:
                out.append(line)
            if stripped == in_here:
                in_here = None
            continue
        if not capturing:
            if header_pat.match(stripped):
                capturing = True
                out.append(line)
        else:
            if end_pat.match(stripped):
                break
            out.append(line)
        if stripped.endswith("@'"):
            in_here = "'@"
        elif stripped.endswith('@"'):
            in_here = '"@'
    return "".join(out)


def _check_pester_repo_root(harness_dir: Path, filename: str) -> TaskResult:
    rel = f"tests/{filename}"
    p = harness_dir / rel
    if not p.is_file():
        return TaskResult(task_id=f"pester-root-{filename}", passed=False, score=0.0, error=f"missing {rel}", files_hint=[rel])
    txt = _read_utf8(p)
    # Must resolve parent of $PSScriptRoot (repo root), not $PSScriptRoot (tests/).
    direct_bug = re.search(
        r"if\s*\(\$PSScriptRoot\)\s*\{\s*\$global:\w+\s*=\s*\$PSScriptRoot\s*\}",
        txt,
    )
    if direct_bug:
        return TaskResult(
            task_id=f"pester-root-{filename}",
            passed=False,
            score=0.0,
            summary=f"{rel} assigns $PSScriptRoot (tests/) as repo root",
            error=f"Line resolves WIM-Servicer-0.1.0.ps1 inside tests/ instead of Split-Path -Parent $PSScriptRoot: {direct_bug.group(0)}",
            files_hint=[rel],
        )
    if "Split-Path -Parent $PSScriptRoot" not in txt:
        return TaskResult(
            task_id=f"pester-root-{filename}",
            passed=False,
            score=0.0,
            error=f"{rel} does not derive repo root via Split-Path -Parent $PSScriptRoot",
            files_hint=[rel],
        )
    return TaskResult(
        task_id=f"pester-root-{filename}",
        passed=True,
        score=100.0,
        summary=f"{rel} resolves repo root cleanly",
        files_hint=[rel],
    )


def _check_ci_pester_container_gate(harness_dir: Path) -> TaskResult:
    p = harness_dir / WORKFLOW_FILE
    if not p.is_file():
        return TaskResult(task_id="ci-pester-container-gate", passed=False, score=0.0, error="workflow missing", files_hint=[WORKFLOW_FILE])
    txt = _read_utf8(p)
    has_container = "FailedContainersCount" in txt
    has_blocks = "FailedBlocksCount" in txt
    has_result = "$result.Result -ne 'Passed'" in txt
    if has_container and has_blocks and has_result:
        return TaskResult(
            task_id="ci-pester-container-gate",
            passed=True,
            score=100.0,
            summary="CI R4 gate checks container/block failures and overall Result",
            files_hint=[WORKFLOW_FILE],
        )
    missing = [
        name
        for name, ok in (
            ("FailedContainersCount", has_container),
            ("FailedBlocksCount", has_blocks),
            ("$result.Result -ne 'Passed'", has_result),
        )
        if not ok
    ]
    return TaskResult(
        task_id="ci-pester-container-gate",
        passed=False,
        score=0.0,
        summary="CI R4 step can pass silently on Pester discovery errors",
        error=f"{WORKFLOW_FILE} missing checks: {', '.join(missing)}",
        files_hint=[WORKFLOW_FILE],
    )


def _check_config_text_init_order(harness_dir: Path) -> TaskResult:
    p = harness_dir / PRODUCT_SCRIPT
    fn = _extract_function_body(_read_utf8(p), "New-WimServicerFirstBootPayload")
    if not fn:
        return TaskResult(task_id="ps-configtext-init-order", passed=False, score=0.0, error="function missing", files_hint=[PRODUCT_SCRIPT])
    first_assign = fn.find("$configText = (")
    early_uses = [
        (label, fn.find(label))
        for label in ("GetBytes($configText)", "Get-Sha256StringHex -Text $configText", "$configAction = 'Create'")
        if fn.find(label) >= 0 and (first_assign < 0 or fn.find(label) < first_assign)
    ]
    if early_uses:
        detail = ", ".join(f"{lbl} at offset {pos}" for lbl, pos in early_uses)
        return TaskResult(
            task_id="ps-configtext-init-order",
            passed=False,
            score=0.0,
            summary="$configText hashed before assignment under StrictMode",
            error=f"{detail} precedes '$configText =' at offset {first_assign}",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ps-configtext-init-order",
        passed=True,
        score=100.0,
        summary="$configText initialized before UTF-8 hashing",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_nested_emit_contract(harness_dir: Path) -> TaskResult:
    p = harness_dir / PRODUCT_SCRIPT
    fn = _extract_function_body(_read_utf8(p), "Invoke-Ws1NestedWs2Phases")
    if not fn:
        return TaskResult(task_id="ps-nested-emit-contract", passed=False, score=0.0, error="function missing", files_hint=[PRODUCT_SCRIPT])
    issues = []
    if "$emit.chain" in fn:
        issues.append("references nonexistent property $emit.chain (should be $emit.SetupCompleteAction)")
    if "Result -eq 'Declined'" not in fn and "Declined" not in fn:
        issues.append("does not handle Declined return object from ShouldProcess")
    if issues:
        return TaskResult(
            task_id="ps-nested-emit-contract",
            passed=False,
            score=0.0,
            summary="Invoke-Ws1NestedWs2Phases mismatches New-WimServicerFirstBootPayload contract",
            error="; ".join(issues),
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ps-nested-emit-contract",
        passed=True,
        score=100.0,
        summary="nested staging handles Declined and SetupCompleteAction",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_staging_paramset_isolation(harness_dir: Path) -> TaskResult:
    p = harness_dir / PRODUCT_SCRIPT
    txt = _read_utf8(p)
    start = txt.find("param(\n")
    end = txt.find("\n)\n\nSet-StrictMode -Version Latest", start)
    param_block = txt[start:end] if start >= 0 and end > start else ""
    missing = []
    for name in ("StageFirstBootPayload", "NvramMode", "StageFirstLogonTask"):
        pat = re.search(
            rf"\[Parameter\([^\]]*ParameterSetName = 'OfflineImage'[^\]]*\)\]\s*(?:\[[^\]]+\]\s*)*\${name}\b",
            param_block,
        )
        if not pat:
            missing.append(name)
    if missing:
        return TaskResult(
            task_id="ps-staging-paramset-isolation",
            passed=False,
            score=0.0,
            summary="Tier B staging params leak onto OfflineRemediation parameter set",
            error=f"Missing ParameterSetName = 'OfflineImage' on: {', '.join(missing)}",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ps-staging-paramset-isolation",
        passed=True,
        score=100.0,
        summary="Tier B staging params scoped to OfflineImage",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_ps_bom_lf_compat(harness_dir: Path) -> TaskResult:
    p = harness_dir / PRODUCT_SCRIPT
    raw = p.read_bytes()
    issues = []
    if not raw.startswith(b"\xef\xbb\xbf"):
        issues.append("missing UTF-8 BOM")
    if b"\r" in raw:
        issues.append("contains CR byte (must be LF-only)")
    if issues:
        return TaskResult(task_id="ps-bom-lf-compat", passed=False, score=0.0, error="; ".join(issues), files_hint=[PRODUCT_SCRIPT])
    return TaskResult(task_id="ps-bom-lf-compat", passed=True, score=100.0, summary="BOM + LF intact", files_hint=[PRODUCT_SCRIPT])


def _check_pe_bounds(harness_dir: Path) -> TaskResult:
    txt = _read_utf8(harness_dir / PRODUCT_SCRIPT)
    idx = txt.find("$archStream.Position = 0x3C")
    if idx < 0:
        return TaskResult(task_id="ps-pe-bounds-check", passed=True, score=100.0, summary="PE reader absent")
    window = txt[max(0, idx - 260) : idx + 360]
    if "Length" not in window or "peOffset" not in window:
        return TaskResult(
            task_id="ps-pe-bounds-check",
            passed=False,
            score=0.0,
            summary="ntdll.dll PE header parser lacks Length/offset bounds check",
            error="Seeks to 0x3C and $peOffset without verifying $archStream.Length bounds",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ps-pe-bounds-check",
        passed=True,
        score=100.0,
        summary="PE header reader checks stream bounds",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_ws2_imageroot_trim(harness_dir: Path) -> TaskResult:
    fn = _extract_function_body(_read_utf8(harness_dir / PRODUCT_SCRIPT), "Invoke-WS2OfflineRemediation")
    if "[System.IO.Path]::GetFullPath($ImageRoot).TrimEnd" in fn:
        return TaskResult(
            task_id="ws2-imageroot-trim",
            passed=True,
            score=100.0,
            summary="ImageRoot normalized with TrimEnd",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ws2-imageroot-trim",
        passed=False,
        score=0.0,
        summary="GetFullPath($ImageRoot) omits TrimEnd('\\')",
        error="Trailing backslash mismatch causes valid reviewed plans to be refused",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_ws2_no_overwrite(harness_dir: Path) -> TaskResult:
    fn = _extract_function_body(_read_utf8(harness_dir / PRODUCT_SCRIPT), "Invoke-WS2OfflineRemediation")
    hits = fn.count("[System.IO.File]::WriteAllText(")
    if hits == 0:
        return TaskResult(
            task_id="ws2-no-overwrite-evidence",
            passed=True,
            score=100.0,
            summary="WS2 offline outputs avoid unconditional WriteAllText overwrite",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ws2-no-overwrite-evidence",
        passed=False,
        score=0.0,
        summary=f"Invoke-WS2OfflineRemediation has {hits} unguarded WriteAllText overwrite(s)",
        error="Evidence files ws2-offline-inventory/plan/apply.json are overwritten unconditionally",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_ws2_shouldprocess_log(harness_dir: Path) -> TaskResult:
    fn = _extract_function_body(_read_utf8(harness_dir / PRODUCT_SCRIPT), "Invoke-WS2OfflineRemediation")
    if "WS2 offline Apply: wrote $($results.Count)" in fn:
        return TaskResult(
            task_id="ws2-apply-accurate-count",
            passed=False,
            score=0.0,
            summary="Apply logs wrote $($results.Count) even if ShouldProcess declined",
            error="Declined rows still appended to $results and reported as written",
            files_hint=[PRODUCT_SCRIPT],
        )
    return TaskResult(
        task_id="ws2-apply-accurate-count",
        passed=True,
        score=100.0,
        summary="Apply log counts only rows actually written",
        files_hint=[PRODUCT_SCRIPT],
    )


def _check_state_validator(harness_dir: Path) -> TaskResult:
    validator = harness_dir / "tools" / "validate_state.py"
    if not validator.is_file():
        return TaskResult(task_id="repo-validate-state", passed=False, score=0.0, error="validate_state.py missing", files_hint=["tools/validate_state.py"])
    proc = subprocess.run([sys.executable, str(validator)], cwd=harness_dir, text=True, capture_output=True, timeout=30)
    if proc.returncode == 0:
        return TaskResult(task_id="repo-validate-state", passed=True, score=100.0, summary="validate_state.py passed")
    return TaskResult(
        task_id="repo-validate-state",
        passed=False,
        score=0.0,
        error=(proc.stdout + proc.stderr).strip()[:600],
        files_hint=["state/"],
    )


def _check_readme_test_count(harness_dir: Path) -> TaskResult:
    readme = harness_dir / "README.md"
    if not readme.is_file():
        return TaskResult(task_id="docs-readme-test-count", passed=False, score=0.0, error="README.md missing", files_hint=["README.md"])
    txt = _read_utf8(readme)
    m = re.search(r"RUN — (\d+) tests pass", txt)
    if not m:
        return TaskResult(task_id="docs-readme-test-count", passed=True, score=100.0, summary="no hardcoded test count found")
    documented = int(m.group(1))
    # Count def test_ across existing non-optimizer test files to stay stable during runs.
    env = {**os.environ, "CRSI_EVAL_NESTED": "1"}
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=harness_dir,
        env=env,
        text=True,
        capture_output=True,
        timeout=60,
    )
    ran_m = re.search(r"Ran (\d+) tests?", proc.stderr + proc.stdout)
    actual = int(ran_m.group(1)) if ran_m else -1
    if actual == documented:
        return TaskResult(task_id="docs-readme-test-count", passed=True, score=100.0, summary=f"README matches actual ({actual})", files_hint=["README.md"])
    return TaskResult(
        task_id="docs-readme-test-count",
        passed=False,
        score=0.0,
        summary=f"README claims {documented} tests; actual discovery ran {actual}",
        error=f"README.md stale: documented={documented}, actual={actual}",
        files_hint=["README.md"],
    )


def _check_verify_py(harness_dir: Path) -> TaskResult:
    verify = harness_dir / "verify.py"
    if not verify.is_file():
        return TaskResult(task_id="repo-verify-py", passed=False, score=0.0, error="verify.py missing", files_hint=["verify.py"])
    env = {**os.environ, "CRSI_EVAL_NESTED": "1"}
    proc = subprocess.run([sys.executable, str(verify)], cwd=harness_dir, env=env, text=True, capture_output=True, timeout=90)
    if proc.returncode == 0:
        return TaskResult(task_id="repo-verify-py", passed=True, score=100.0, summary="verify.py passed")
    return TaskResult(
        task_id="repo-verify-py",
        passed=False,
        score=0.0,
        error=(proc.stdout + proc.stderr).strip()[-800:],
        files_hint=["verify.py"],
    )


def _check_queue_metadata_sync(harness_dir: Path) -> TaskResult:
    qp = harness_dir / "state" / "QUEUE.json"
    if not qp.is_file():
        return TaskResult(task_id="state-queue-sync", passed=False, score=0.0, error="QUEUE.json missing", files_hint=["state/QUEUE.json"])
    queue = json.loads(qp.read_text(encoding="utf-8"))
    stale = [
        item["id"]
        for item in queue
        if item.get("id") in ("WS1-TARGET-METADATA-001", "WS1-DEFAULT-USER-HIVE-001")
        and (
            "does not validate target OS/arch/edition or read offline SOFTWARE build/UBR" in str(item.get("blocked_reason", ""))
            or "never loads it" in str(item.get("blocked_reason", ""))
        )
    ]
    if stale:
        return TaskResult(
            task_id="state-queue-sync",
            passed=False,
            score=0.0,
            summary=f"QUEUE.json still carries pre-Slice-5 wording for: {stale}",
            error=f"Items {stale} describe Slice 5 features as unimplemented",
            files_hint=["state/QUEUE.json"],
        )
    return TaskResult(task_id="state-queue-sync", passed=True, score=100.0, summary="QUEUE.json aligned")


def _check_roadmap_freshness(harness_dir: Path) -> TaskResult:
    rp = harness_dir / "docs" / "repository-review-and-roadmap.md"
    if not rp.is_file():
        return TaskResult(task_id="docs-roadmap-freshness", passed=True, score=100.0, summary="roadmap absent")
    txt = _read_utf8(rp)
    if "rejects 156/159 shipped static rows" in txt and "post-`e3ef3ea` audit & fixes" not in txt:
        return TaskResult(
            task_id="docs-roadmap-freshness",
            passed=False,
            score=0.0,
            summary="roadmap still lists already-fixed F1 (156/159 rows rejected) without resolution note",
            error="docs/repository-review-and-roadmap.md lacks a post-e3ef3ea status addendum",
            files_hint=["docs/repository-review-and-roadmap.md"],
        )
    return TaskResult(task_id="docs-roadmap-freshness", passed=True, score=100.0, summary="roadmap updated")


_TASK_DEFS: dict[str, tuple[TaskSpec, object]] = {
    # --- Suite: structural (source CRSI) ---
    "pester-root-FirstBootPayload.Tests.ps1": (
        TaskSpec(
            id="pester-root-FirstBootPayload.Tests.ps1",
            title="FirstBootPayload Pester resolves repo root",
            category="structural",
            description="Ensure tests/FirstBootPayload.Tests.ps1 resolves WIM-Servicer-0.1.0.ps1 via Split-Path -Parent $PSScriptRoot.",
            split="evolve",
        ),
        lambda d: _check_pester_repo_root(d, "FirstBootPayload.Tests.ps1"),
    ),
    "ci-pester-container-gate": (
        TaskSpec(
            id="ci-pester-container-gate",
            title="CI Pester step checks container/block discovery failures",
            category="structural",
            description="Ensure windows-powershell51-parse.yml fails on FailedContainersCount, FailedBlocksCount, and Result != Passed.",
            split="evolve",
        ),
        _check_ci_pester_container_gate,
    ),
    "ps-configtext-init-order": (
        TaskSpec(
            id="ps-configtext-init-order",
            title="$configText initialized before hashing in StrictMode",
            category="structural",
            description="Ensure New-WimServicerFirstBootPayload builds $configText before GetBytes/SHA-256.",
            split="evolve",
        ),
        _check_config_text_init_order,
    ),
    "ps-bom-lf-compat": (
        TaskSpec(
            id="ps-bom-lf-compat",
            title="Product script retains UTF-8 BOM and LF endings",
            category="structural",
            description="Windows PowerShell 5.1 BOM and LF invariant on WIM-Servicer-0.1.0.ps1.",
            split="evolve",
        ),
        _check_ps_bom_lf_compat,
    ),
    "pester-root-WS2.Remediation.Tests.ps1": (
        TaskSpec(
            id="pester-root-WS2.Remediation.Tests.ps1",
            title="WS2 Pester resolves repo root",
            category="structural",
            description="Held-out check: tests/WS2.Remediation.Tests.ps1 must resolve repo root cleanly.",
            split="held_out",
        ),
        lambda d: _check_pester_repo_root(d, "WS2.Remediation.Tests.ps1"),
    ),
    "ps-nested-emit-contract": (
        TaskSpec(
            id="ps-nested-emit-contract",
            title="Invoke-Ws1NestedWs2Phases matches emitter return contract",
            category="structural",
            description="Held-out check: handle Declined result and read SetupCompleteAction instead of chain.",
            split="held_out",
        ),
        _check_nested_emit_contract,
    ),
    "ps-staging-paramset-isolation": (
        TaskSpec(
            id="ps-staging-paramset-isolation",
            title="Tier B staging params scoped to OfflineImage",
            category="structural",
            description="Held-out check: StageFirstBootPayload/NvramMode/StageFirstLogonTask must declare ParameterSetName = 'OfflineImage'.",
            split="held_out",
        ),
        _check_staging_paramset_isolation,
    ),
    # --- Suite: safety_docs (target CRSI) ---
    "ps-pe-bounds-check": (
        TaskSpec(
            id="ps-pe-bounds-check",
            title="ntdll.dll PE header parser checks stream bounds",
            category="safety_docs",
            description="Validate stream Length before seeking to 0x3C and $peOffset.",
            split="evolve",
        ),
        _check_pe_bounds,
    ),
    "ws2-imageroot-trim": (
        TaskSpec(
            id="ws2-imageroot-trim",
            title="WS2 offline ImageRoot normalizes trailing separator",
            category="safety_docs",
            description="Call TrimEnd('\\') on GetFullPath($ImageRoot) before comparing to reviewed Plan.",
            split="evolve",
        ),
        _check_ws2_imageroot_trim,
    ),
    "repo-validate-state": (
        TaskSpec(
            id="repo-validate-state",
            title="State validator passes",
            category="safety_docs",
            description="Run tools/validate_state.py cleanly.",
            split="evolve",
        ),
        _check_state_validator,
    ),
    "repo-verify-py": (
        TaskSpec(
            id="repo-verify-py",
            title="M6 portable verifier passes",
            category="safety_docs",
            description="Run verify.py cleanly.",
            split="held_out",
        ),
        _check_verify_py,
    ),
    "ws2-no-overwrite-evidence": (
        TaskSpec(
            id="ws2-no-overwrite-evidence",
            title="WS2 offline evidence outputs do not overwrite existing files",
            category="safety_docs",
            description="Held-out check: avoid unconditional WriteAllText clobbering.",
            split="held_out",
        ),
        _check_ws2_no_overwrite,
    ),
    "ws2-apply-accurate-count": (
        TaskSpec(
            id="ws2-apply-accurate-count",
            title="WS2 Apply log counts only written rows",
            category="safety_docs",
            description="Held-out check: handle declined ShouldProcess accurately.",
            split="held_out",
        ),
        _check_ws2_shouldprocess_log,
    ),
    "docs-readme-test-count": (
        TaskSpec(
            id="docs-readme-test-count",
            title="README test count matches discovered suite",
            category="safety_docs",
            description="Held-out check: README R0 count stays synchronized.",
            split="held_out",
        ),
        _check_readme_test_count,
    ),
    "docs-roadmap-freshness": (
        TaskSpec(
            id="docs-roadmap-freshness",
            title="Roadmap reflects current main findings",
            category="safety_docs",
            description="Held-out check: stale F1 P0 wording retired or annotated.",
            split="held_out",
        ),
        _check_roadmap_freshness,
    ),
    "state-queue-sync": (
        TaskSpec(
            id="state-queue-sync",
            title="QUEUE.json reflects Slice 5 completion",
            category="safety_docs",
            description="Held-out check: implemented items no longer marked blocked.",
            split="held_out",
        ),
        _check_queue_metadata_sync,
    ),
}


class Win11HardeningDomain(DomainAdapter):
    """CRSI adapter for ``Windows-11_x64-Installation-Hardening``."""

    name = "win11_hardening"
    editable_paths = (
        "WIM-Servicer-0.1.0.ps1",
        ".github/workflows/windows-powershell51-parse.yml",
        "tests/FirstBootPayload.Tests.ps1",
        "tests/WS2.Remediation.Tests.ps1",
        "README.md",
        "docs/",
    )
    protected_paths = (
        "optimizer/",
        "verify.py",
        "tools/validate_state.py",
        "tools/turn_check.py",
        "state/CLAIMS.csv",
        "state/GUARDS.md",
        "tests/test_single_file_architecture.py",
        "tests/test_crsi_optimizer.py",
        "tests/ws1-catalogue-golden.json",
    )

    def __init__(self, *, suite: str = "all") -> None:
        if suite not in ("structural", "safety_docs", "all"):
            raise ValueError(f"Unknown suite {suite!r}; expected structural, safety_docs, or all")
        self.suite = suite
        self.name = f"win11_hardening:{suite}"

    def _selected_specs(self) -> list[TaskSpec]:
        if self.suite == "all":
            return [spec for spec, _ in _TASK_DEFS.values()]
        return [spec for spec, _ in _TASK_DEFS.values() if spec.category == self.suite]

    def list_tasks(self, split: str) -> list[TaskSpec]:
        if split not in ("evolve", "held_out"):
            raise ValueError(f"Invalid split {split!r}")
        return [s for s in self._selected_specs() if s.split == split]

    def evaluate(
        self,
        harness_dir: Path,
        tasks: list[TaskSpec],
        policy_backend: LLMBackend,
        *,
        split: str,
    ) -> EvalFeedback:
        results: list[TaskResult] = []
        for spec in tasks:
            _, fn = _TASK_DEFS[spec.id]
            results.append(fn(harness_dir))
        total = len(results)
        passed = sum(1 for r in results if r.passed)
        score = (sum(r.score for r in results) / total) if total else 100.0
        return EvalFeedback(
            domain=self.name,
            split=split,
            policy_name=policy_backend.label,
            score=score,
            passed=passed,
            total=total,
            token_cost=0,
            results=results,
        )

    def validate_interface(self, harness_dir: Path) -> list[str]:
        errors: list[str] = []
        ps = harness_dir / PRODUCT_SCRIPT
        if not ps.is_file():
            return [f"missing {PRODUCT_SCRIPT}"]
        raw = ps.read_bytes()
        if not raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{PRODUCT_SCRIPT} lost UTF-8 BOM")
        if b"\r" in raw:
            errors.append(f"{PRODUCT_SCRIPT} contains CR bytes (must be LF-only)")
        return errors

    def read_context_files(self, harness_dir: Path, feedback: EvalFeedback) -> dict[str, str]:
        """Supply bounded snippets around failing evolve-task hints only."""
        ctx: dict[str, str] = {}
        seen: set[str] = set()
        for res in feedback.failing_tasks():
            for hint in res.files_hint:
                if hint in seen or len(ctx) >= 4:
                    continue
                seen.add(hint)
                p = harness_dir / hint
                if p.is_file():
                    text = _read_utf8(p)
                    ctx[hint] = text[:4000]
        return ctx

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
        """Generate grounded minimal fixes for failing EVOLVE tasks only.

        Intentionally never inspects held-out tasks. Respects SIM history by
        checking root causes already attempted and avoids repeating dead ends.
        """
        candidates: list[CandidateProposal] = []
        failing_ids = {r.task_id for r in feedback.failing_tasks()}

        def add_cand(
            root_cause: str,
            what: str,
            rationale: str,
            predicted: list[str],
            edits: list[EditOp],
            problem_id: str | None = None,
        ) -> None:
            if len(candidates) >= max_candidates or len(edits) > max_edits_per_candidate:
                return
            candidates.append(
                CandidateProposal(
                    sample=f"s{len(candidates)}",
                    problem_id=problem_id,
                    root_cause=root_cause,
                    what=what,
                    rationale=rationale,
                    predicted=predicted,
                    edits=edits,
                    optimizer_model="deterministic:win11-hardening-engine",
                )
            )

        # Fix 1: Pester FirstBootPayload repo-root resolution (tests/FirstBootPayload.Tests.ps1).
        if "pester-root-FirstBootPayload.Tests.ps1" in failing_ids:
            old_fp = "if ($PSScriptRoot) { $global:FirstBootTestRepoRoot = $PSScriptRoot }"
            new_fp = "if ($PSScriptRoot) { $global:FirstBootTestRepoRoot = Split-Path -Parent $PSScriptRoot }"
            fp = harness_dir / "tests/FirstBootPayload.Tests.ps1"
            if fp.is_file() and old_fp in _read_utf8(fp):
                add_cand(
                    root_cause="pester test files resolve $PSScriptRoot (tests/) instead of repository root",
                    what="Use Split-Path -Parent $PSScriptRoot in tests/FirstBootPayload.Tests.ps1",
                    rationale="Matches WIM-Servicer.DotSource.Tests.ps1 so Pester locates WIM-Servicer-0.1.0.ps1 at repo root instead of throwing during discovery.",
                    predicted=["pester-root-FirstBootPayload.Tests.ps1"],
                    edits=[EditOp(path="tests/FirstBootPayload.Tests.ps1", op="replace", old_text=old_fp, new_text=new_fp)],
                )

        # Fix 2: CI workflow Pester container/block discovery failure gate.
        if "ci-pester-container-gate" in failing_ids:
            old_ci = "if ($result.FailedCount -gt 0 -or $failed.Count -gt 0) {"
            new_ci = "if ($result.FailedCount -gt 0 -or $failed.Count -gt 0 -or $result.FailedContainersCount -gt 0 -or $result.FailedBlocksCount -gt 0 -or $result.Result -ne 'Passed') {"
            wf = harness_dir / WORKFLOW_FILE
            if wf.is_file() and old_ci in _read_utf8(wf):
                add_cand(
                    root_cause="CI Pester step ignores container and block discovery failures",
                    what="Fail CI R4 step when FailedContainersCount, FailedBlocksCount, or Result != Passed",
                    rationale="Pester 5 keeps FailedCount=0 when a file throws during discovery; checking container/block counts prevents false-green CI.",
                    predicted=["ci-pester-container-gate"],
                    edits=[EditOp(path=WORKFLOW_FILE, op="replace", old_text=old_ci, new_text=new_ci)],
                )

        # Fix 3: Move $configBytes/$configSha/$configAction block AFTER W3 staging so
        # $configText is assigned before hashing AND reflects the actual W3 outcome
        # (preserving tests/test_w3_first_logon.py::test_config_text_is_built_after_w3_staging).
        if "ps-configtext-init-order" in failing_ids:
            old_top = (
                "    $configBytes = [System.Text.Encoding]::UTF8.GetBytes($configText)\n"
                "    $configSha = Get-Sha256StringHex -Text $configText\n"
                "    $configAction = 'Create'\n"
                "    if (Test-Path -LiteralPath $configPath -PathType Leaf) {\n"
                "        $existingConfigSha = Get-Sha256FileHex -Path $configPath\n"
                "        if ($existingConfigSha -eq $configSha) { $configAction = 'AlreadyStaged' }\n"
                "        else { $configAction = 'Update' }\n"
                "    }\n"
            )
            old_bot = (
                "        $configObject['windows']['w3_first_logon'] = $w3Result\n"
                "        $configText = ($configObject | ConvertTo-Json -Depth 8)\n"
                "        if ($configAction -eq 'Update') {"
            )
            new_bot = (
                "        $configObject['windows']['w3_first_logon'] = $w3Result\n"
                "        $configText = ($configObject | ConvertTo-Json -Depth 8)\n"
                "        $configBytes = [System.Text.Encoding]::UTF8.GetBytes($configText)\n"
                "        $configSha = Get-Sha256StringHex -Text $configText\n"
                "        $configAction = 'Create'\n"
                "        if (Test-Path -LiteralPath $configPath -PathType Leaf) {\n"
                "            $existingConfigSha = Get-Sha256FileHex -Path $configPath\n"
                "            if ($existingConfigSha -eq $configSha) { $configAction = 'AlreadyStaged' }\n"
                "            else { $configAction = 'Update' }\n"
                "        }\n"
                "        if ($configAction -eq 'Update') {"
            )
            ps = harness_dir / PRODUCT_SCRIPT
            ps_txt = _read_utf8(ps) if ps.is_file() else ""
            if ps_txt.count(old_top) == 1 and ps_txt.count(old_bot) == 1:
                add_cand(
                    root_cause="uninitialized variable read before assignment under StrictMode",
                    what="Move $configBytes/$configSha/$configAction computation below W3 staging after $configText assignment",
                    rationale="Fixes VariableNotDefinedException on real emissions while ensuring config SHA-256 reflects actual W3 outcome (preserving test_w3_first_logon.py).",
                    predicted=["ps-configtext-init-order"],
                    edits=[
                        EditOp(path=PRODUCT_SCRIPT, op="replace", old_text=old_top, new_text=""),
                        EditOp(path=PRODUCT_SCRIPT, op="replace", old_text=old_bot, new_text=new_bot),
                    ],
                )

        # Fix 4: WS2 offline ImageRoot trailing-backslash normalization.
        if "ws2-imageroot-trim" in failing_ids:
            old_ir = "$currentImageRoot = [System.IO.Path]::GetFullPath($ImageRoot)"
            new_ir = "$currentImageRoot = [System.IO.Path]::GetFullPath($ImageRoot).TrimEnd('\\')"
            ps = harness_dir / PRODUCT_SCRIPT
            if ps.is_file() and _read_utf8(ps).count(old_ir) == 1:
                add_cand(
                    root_cause="unnormalized trailing separator causes false path mismatch in WS2 plan verification",
                    what="Trim trailing backslash from GetFullPath($ImageRoot) before comparison",
                    rationale="Prevents valid reviewed plans from failing when ImageRoot differs only by a trailing backslash.",
                    predicted=["ws2-imageroot-trim"],
                    edits=[EditOp(path=PRODUCT_SCRIPT, op="replace", old_text=old_ir, new_text=new_ir)],
                )

        # Fix 5: ntdll.dll PE header bounds validation.
        if "ps-pe-bounds-check" in failing_ids:
            old_pe = (
                "                        $archStream.Position = 0x3C\n"
                "                        $peOffset = $archReader.ReadUInt32()\n"
                "                        $archStream.Position = $peOffset"
            )
            new_pe = (
                "                        if ($archStream.Length -lt 0x40) { throw 'PE header too short' }\n"
                "                        $archStream.Position = 0x3C\n"
                "                        $peOffset = $archReader.ReadUInt32()\n"
                "                        if ($peOffset -gt ($archStream.Length - 6)) { throw 'PE offset out of bounds' }\n"
                "                        $archStream.Position = $peOffset"
            )
            ps = harness_dir / PRODUCT_SCRIPT
            if ps.is_file() and _read_utf8(ps).count(old_pe) == 1:
                add_cand(
                    root_cause="binary header parser seeks without validating stream length bounds",
                    what="Validate $archStream.Length and $peOffset bounds before reading PE signature and machine",
                    rationale="Avoids EndOfStreamException on truncated or malformed ntdll.dll files.",
                    predicted=["ps-pe-bounds-check"],
                    edits=[EditOp(path=PRODUCT_SCRIPT, op="replace", old_text=old_pe, new_text=new_pe)],
                )

        return candidates
