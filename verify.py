#!/usr/bin/env python3
"""M6 repository verifier for the Windows 11 installation-hardening workspace.

This verifier is intentionally portable: it runs the Python contract suite, the
state validator, the mutation negative controls, and source-level encoding /
PowerShell 5.1 compatibility checks.  It does not claim Windows runtime proof.
When no PowerShell interpreter is installed, the parser/analyzer/Pester rungs are
reported as SKIP rather than silently treated as passed.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tests"))

import test_ws2_source_contract as ws2_contract  # noqa: E402
import ws1_catalogue_schema as catalogue_schema  # noqa: E402

REQUIRED_FILES = [
    "WIM-Servicer-0.9.0.ps1",
    "SPEC_WS1.md",
    "SPEC_WS2.md",
    "SPEC_STANDARDS.md",
    "WIM-Servicer-Catalogue.json",
    "README.md",
    "Windows_PowerShell_5.1_SKILL.md",
    "PSScriptAnalyzerSettings.psd1",
    "tests/WS2.Remediation.Tests.ps1",
    "tests/WIM-Servicer.DotSource.Tests.ps1",
    "tests/parse-powershell51.ps1",
    "tests/parse-ws2-powershell51.ps1",
    "tests/preview-powershell51.ps1",
    "state/CLAIMS.csv",
    "state/LEDGER.jsonl",
    "catalog/classes.json",
    "state/COVERAGE.json",
    "state/PROBLEMS.jsonl",
    "tests/test_class_registry.py",
    "tools/regen_surfaces.py",
    "docs/human-validation-checklist.md",
    "docs/CHECKLIST.md",
    "catalog/surfaces.psd1",
    "state/SURFACES.json",
    "state/MARKERS.json",
    "state/DELTA.jsonl",
    "tests/test_propagation_stage0.py",
    "docs/ws2-artifact-matrix.md",
    "docs/research-and-coverage-matrix.md",
    "docs/operator-runbook.md",
    "docs/offline-inventory-coverage.md",
    "docs/antimdm-scope.md",
    "docs/live-lab-validation-plan.md",
    "docs/residual-risk.md",
    # Resume protocol entry points (thread-/LLM-agnostic intake): deleting any
    # of these silently breaks "resume per AGENTS.md" while verify stays green.
    "AGENTS.md",
    "tools/resume_brief.py",
    "tools/export_context.py",
    "state/HANDOFF.md",
    "state/GUARDS.md",
]

failures: list[str] = []
passes: list[str] = []
skips: list[str] = []


def ok(condition: bool, message: str) -> None:
    if condition:
        passes.append(message)
    else:
        failures.append(message)


def run(command: list[str], label: str) -> int:
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    if result.returncode == 0:
        ok(True, label)
    else:
        failures.append(label)
        tail = (result.stdout + result.stderr).strip().splitlines()[-8:]
        print(f"[FAIL] {label}")
        for line in tail:
            print("       " + line)
    return result.returncode


def missing_required_files(required=None):
    """Return (missing, empty) for a required-deliverable list."""
    if required is None:
        required = REQUIRED_FILES
    missing = []
    empty = []
    for relative in required:
        path = ROOT / relative
        if not path.exists():
            missing.append(relative)
        elif path.stat().st_size == 0:
            empty.append(relative)
    return missing, empty


def check_required_files() -> None:
    missing, empty = missing_required_files()
    ok(not missing and not empty, "required deliverables exist and are non-empty")
    if missing:
        print("[FAIL] missing deliverables: " + ", ".join(missing))
    if empty:
        print("[FAIL] empty deliverables: " + ", ".join(empty))


def check_encoding() -> None:
    bad_bom = []
    double_bom = []
    crlf = []
    undecodable = []
    for path in [ROOT / "WIM-Servicer-0.9.0.ps1"]:
        raw = path.read_bytes()
        if not raw.startswith(b"\xef\xbb\xbf"):
            bad_bom.append(str(path.relative_to(ROOT)))
        if raw.count(b"\xef\xbb\xbf") != 1:
            double_bom.append(str(path.relative_to(ROOT)))
        if b"\r" in raw:
            crlf.append(str(path.relative_to(ROOT)))
        try:
            raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            undecodable.append(str(path.relative_to(ROOT)))
    ok(not bad_bom, "PowerShell source files retain UTF-8 BOM")
    ok(not double_bom, "PowerShell source files have exactly one UTF-8 BOM (no double-BOM)")
    ok(not crlf, "PowerShell source files use LF-only line endings")
    ok(not undecodable, "PowerShell source files decode as UTF-8")

    claims = (ROOT / "state" / "CLAIMS.csv").read_bytes()
    ok(b"\r" not in claims, "CLAIMS.csv uses LF-only line endings")

    try:
        json.loads((ROOT / "WIM-Servicer-Catalogue.json").read_text(encoding="utf-8-sig"))
        ok(True, "WIM-Servicer-Catalogue.json is valid JSON")
    except Exception as exc:  # noqa: BLE001
        ok(False, f"WIM-Servicer-Catalogue.json is valid JSON ({exc})")

    psd1 = (ROOT / "PSScriptAnalyzerSettings.psd1").read_text(encoding="utf-8-sig")
    ok("PSUseCompatibleSyntax" in psd1 and "PSUseCompatibleCommands" in psd1,
       "PSScriptAnalyzerSettings.psd1 keeps the two narrow compatibility rules")


def _extract_payload_template(source_text: str) -> str:
    """Extract the emitted first-boot here-string ($payloadTemplate = @' ... '@)."""
    marker = "$payloadTemplate = @'\n"
    start = source_text.find(marker)
    if start < 0:
        return ""
    start += len(marker)
    end = source_text.find("\n'@", start)
    if end < 0:
        return ""
    return source_text[start:end]


def check_banned_syntax() -> None:
    files = [
        ROOT / "WIM-Servicer-0.9.0.ps1",
    ]
    hits = []
    payload_text = ""
    for path in files:
        text = ws2_contract.read_text(path)
        if path.name == "WIM-Servicer-0.9.0.ps1":
            payload_text = _extract_payload_template(text)
        for label, offset in ws2_contract.find_banned(text):
            hits.append(f"{path.name}:{offset}:{label}")
    ok(not hits, "no banned PowerShell 7-only constructs in product sources")
    if hits:
        print("[FAIL] banned constructs: " + "; ".join(hits[:10]))

    ok(bool(payload_text), "extracted emitted payloadTemplate here-string is non-empty")
    payload_hits = [
        f"payloadTemplate:{offset}:{label}"
        for label, offset in ws2_contract.find_banned(payload_text)
    ]
    ok(not payload_hits, "no banned PowerShell 7-only constructs in emitted payload")
    if payload_hits:
        print("[FAIL] banned payload constructs: " + "; ".join(payload_hits[:10]))

    negative = ws2_contract.find_banned("if ($null -eq $x) { $x ?? 'fallback' }")
    ok(bool(negative), "banned-syntax detector negative control fires")
    payload_negative = ws2_contract.find_banned(
        payload_text + "\n$probe = ($a) ? 'yes' : 'no'\n"
    )
    ok(bool(payload_negative), "emitted payload banned-syntax negative control fires")


def check_catalogue() -> None:
    claims = catalogue_schema.load_claims()
    try:
        rows = catalogue_schema.load_catalogue(claims_ids=claims)
        ok(len(rows) == catalogue_schema.EXPECTED_STATIC_ROWS,
           f"catalogue validates with {catalogue_schema.EXPECTED_STATIC_ROWS} static rows")
    except Exception as exc:  # noqa: BLE001
        ok(False, f"catalogue validates ({exc})")


def broken_relative_links(text, source_path):
    """Return relative Markdown links in *text* that do not resolve from *source_path*."""
    broken = []
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
        target = match.group(1)
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        resolved = (source_path.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists():
            broken.append(f"{source_path.name} -> {target}")
    return broken


def check_docs() -> None:
    # docs/ plus ROOT and state/ markdown: AGENTS.md, README, CONTRIBUTING and
    # SPEC files are entry points too — a broken link there strands readers.
    broken = []
    targets = (
        sorted((ROOT / "docs").glob("*.md"))
        + sorted(ROOT.glob("*.md"))
        + sorted((ROOT / "state").glob("*.md"))
    )
    for path in targets:
        if path.name == "CONTEXT_PACK.md":
            continue  # generated, gitignored; regenerated at intake
        if path.name == "repository-review-and-roadmap.md":
            # Historical record the operator forbids rewriting (18th qualifier):
            # its links point at the pre-0.3.0 script name and stay as-shipped.
            continue
        text = path.read_text(encoding="utf-8")
        broken.extend(broken_relative_links(text, path))
    ok(not broken, "relative Markdown links in docs, root, and state resolve")
    if broken:
        print("[FAIL] broken docs links: " + "; ".join(broken[:10]))


def main() -> int:
    print("M6 verifier — WIM-Servicer / WS2 workspace")
    print("=" * 62)
    check_required_files()
    check_encoding()
    check_banned_syntax()
    check_catalogue()
    check_docs()
    missing, _ = missing_required_files(["README.md", "__negative_control_missing__.txt"])
    ok(bool(missing), "required-deliverable check detects a missing file")
    with tempfile.TemporaryDirectory() as temporary:
        sample = Path(temporary) / "sample.md"
        sample.write_text("[broken](does-not-exist.md)\n", encoding="utf-8")
        ok(bool(broken_relative_links(sample.read_text(encoding="utf-8"), sample)),
           "docs-link check detects a broken relative link")
    run([sys.executable, "tools/validate_state.py"], "state JSON and CLAIMS.csv validation")
    run([sys.executable, "tools/turn_check.py", "--fast"], "portable contract suite (turn_check --fast)")
    run([sys.executable, "tools/turn_check.py", "--mutate"], "state mutation negative controls")

    powershell = next((name for name in ("powershell", "pwsh") if shutil.which(name)), None)
    if powershell is None:
        skips.append("R1 parser / R2 PSScriptAnalyzer / R4 Pester — no PowerShell runtime installed")
    else:
        skips.append(f"R1/R2/R4 could use {powershell}; not run by this portable verifier")

    for message in passes:
        print("[PASS] " + message)
    for message in skips:
        print("[SKIP] " + message)
    for message in failures:
        print("[FAIL] " + message)
    print("=" * 62)
    if failures:
        print(f"RESULT: FAIL ({len(failures)} failure(s), {len(passes)} pass, {len(skips)} skip)")
        return 1
    print(f"RESULT: PASS ({len(passes)} checks passed, {len(skips)} explicitly skipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
