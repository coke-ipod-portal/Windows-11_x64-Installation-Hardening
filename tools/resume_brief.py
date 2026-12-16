#!/usr/bin/env python3
"""Executable intake for resuming this repository from ANY thread or LLM.

Run this FIRST in a new session (see AGENTS.md). It prints a structured brief
(branch, HEAD, state counts, queue, PR/CI best-effort) and hard-fails when
durable state is inconsistent, so a fresh agent never starts from a broken or
stale base. Deliberately stdlib-only, offline-safe: GitHub checks are skipped
(not failed) when `gh` or git is unavailable.

Exit codes: 0 = all hard checks passed; 1 = a hard check failed.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.validate_state import non_blank_line_count, validate  # noqa: E402

README_COUNT_RE = re.compile(r"RUN — (\d+) tests pass")


def _git(*args: str) -> str | None:
    if not shutil.which("git"):
        return None
    try:
        out = subprocess.run(
            ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
        )
    except OSError:
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip()


def _gh_json(*args: str) -> dict | None:
    if not shutil.which("gh"):
        return None
    try:
        out = subprocess.run(
            ["gh", *args], cwd=ROOT, capture_output=True, text=True, check=False
        )
    except OSError:
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout)
    except json.JSONDecodeError:
        return None


def _count_rows(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def run_brief(*, full: bool, use_gh: bool) -> tuple[int, list[str]]:
    """Return (exit_code, report_lines); exit_code 1 means a hard check failed."""
    lines: list[str] = ["# Resume brief (tools/resume_brief.py)"]
    hard_fail = False

    def hard(name: str, ok: bool, detail: str) -> None:
        nonlocal hard_fail
        mark = "ok" if ok else "FAIL"
        if not ok:
            hard_fail = True
        lines.append(f"[{mark}] {name}: {detail}")

    def soft(name: str, detail: str) -> None:
        lines.append(f"[info] {name}: {detail}")

    # --- identity -----------------------------------------------------------
    branch = _git("branch", "--show-current")
    head = _git("rev-parse", "--short", "HEAD")
    if branch is None or head is None:
        hard("git", False, "git unavailable or not a repository")
    else:
        soft("branch", branch)
        soft("head", head)
        status = _git("status", "--porcelain")
        if status is not None:
            soft("worktree", "clean" if not status else f"{len(status.splitlines())} uncommitted path(s)")

    # --- durable state (hard) ---------------------------------------------
    state_dir = ROOT / "state"
    for required in ("HANDOFF.md", "INTENT.json", "GUARDS.md", "QUEUE.json",
                     "LEDGER.jsonl", "CLAIMS.csv", "BLOCKERS.md"):
        hard(f"state/{required}", (state_dir / required).is_file(), "present" if (state_dir / required).is_file() else "MISSING")

    try:
        validate(ROOT)
        hard("validate_state", True, "queue/intent/limits/ledger/claims valid")
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        hard("validate_state", False, f"{type(exc).__name__}: {exc}")

    handoff = state_dir / "HANDOFF.md"
    if handoff.is_file():
        n = non_blank_line_count(handoff)
        soft("handoff", f"{n} non-blank lines (limit 25)")
        first = next((l for l in handoff.read_text(encoding="utf-8").splitlines() if l.strip()), "")
        soft("handoff-head", first[:110])

    if (state_dir / "LEDGER.jsonl").is_file():
        soft("ledger", f"{_count_rows(state_dir / 'LEDGER.jsonl')} rows (append-only)")
    if (state_dir / "CLAIMS.csv").is_file():
        soft("claims", f"{max(0, _count_rows(state_dir / 'CLAIMS.csv') - 1)} rows")
    if (state_dir / "GUARDS.md").is_file():
        soft("guards", f"{non_blank_line_count(state_dir / 'GUARDS.md')} non-blank lines (limit 20)")

    # --- queue --------------------------------------------------------------
    try:
        queue = json.loads((state_dir / "QUEUE.json").read_text(encoding="utf-8"))
        open_items = [i for i in queue if i.get("status") != "done"]
        blocked = [i for i in open_items if i.get("status") == "blocked"]
        in_progress = [i for i in queue if i.get("status") == "in_progress"]
        soft("queue", f"{len(open_items)} unresolved ({len(blocked)} blocked, "
                      f"{len(in_progress)} in_progress)")
        for item in in_progress:
            soft("queue-active", f"{item['id']}: {item.get('title', '')[:80]}")
    except (ValueError, OSError) as exc:
        hard("queue", False, f"unreadable: {exc}")

    # --- README test-count pin --------------------------------------------
    readme = ROOT / "README.md"
    if readme.is_file():
        m = README_COUNT_RE.search(readme.read_text(encoding="utf-8"))
        if not m:
            hard("readme-pin", False, "no 'RUN — N tests pass' pin found")
        else:
            pin = int(m.group(1))
            if full:
                try:
                    proc = subprocess.run(
                        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                        cwd=ROOT, capture_output=True, text=True, check=False,
                    )
                    ran = re.search(r"Ran (\d+) tests", proc.stderr or "")
                    actual = int(ran.group(1)) if ran else -1
                    ok = proc.returncode == 0 and actual == pin
                    hard("suite+pin", ok, f"discovery ran {actual} tests, README pins {pin}"
                         + ("" if ok else " (MISMATCH or failure — move pins with test count)"))
                except OSError as exc:
                    hard("suite+pin", False, str(exc))
            else:
                soft("readme-pin", f"{pin} tests (run with --full to verify discovery)")

    # --- GitHub (best-effort; skipped offline) -----------------------------
    if use_gh:
        # Discover the PR by HEAD BRANCH (never hardcode a PR number: another
        # branch or a reopened PR must not be reported as #19). A detached
        # checkout (CI merge ref, bisect, tag) has no branch — match open PRs
        # by head SHA instead so intake still reports the PR there.
        prs = None
        if branch:
            prs = _gh_json("pr", "list", "--head", branch, "--state", "open",
                           "--json", "number,state,headRefOid,mergeable,mergeStateStatus")
        elif head:
            prs = _gh_json("pr", "list", "--state", "open",
                           "--json", "number,state,headRefOid,mergeable,mergeStateStatus")
            if isinstance(prs, list):
                prs = [p for p in prs if str(p.get("headRefOid", "")).startswith(head)]
        if not isinstance(prs, list):
            soft("pr", "gh unavailable or PR lookup failed (skipped)")
        elif not prs:
            soft("pr", f"no OPEN PR for {branch or 'head ' + str(head)} (open one before closeout)")
        else:
            pr = prs[0]
            soft("pr", f"#{pr.get('number')} {pr.get('state')} head {str(pr.get('headRefOid', ''))[:7]} "
                       f"{pr.get('mergeable')} {pr.get('mergeStateStatus')}")
        if head:
            full_head = _git("rev-parse", "HEAD")
            if branch:
                run_args = ["run", "list", "--branch", branch, "--limit", "6"]
            elif full_head:
                # Detached: pull_request runs are filed under the PR head, and
                # the merge ref itself never has runs — best-effort either way.
                run_args = ["run", "list", "--commit", full_head, "--limit", "6"]
            else:
                run_args = None
            runs = _gh_json(*run_args, "--json", "databaseId,status,conclusion,headSha") if run_args else None
            if isinstance(runs, list):
                matched = [r for r in runs if str(r.get("headSha", "")).startswith(head)]
                for r in matched[:2]:
                    soft("ci", f"{r.get('databaseId')} {r.get('status')} {r.get('conclusion')}")
                if not matched:
                    soft("ci", f"no runs listed for head {head} (verify with gh run list)")
    else:
        soft("pr/ci", "skipped (--no-gh)")

    lines.append("")
    lines.append("RESULT: " + ("FAIL — fix hard checks before acting" if hard_fail else "PASS"))
    return (1 if hard_fail else 0), lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true",
                        help="also run the portable suite and verify the README count pin")
    parser.add_argument("--no-gh", action="store_true",
                        help="skip GitHub PR/CI lookups (offline)")
    args = parser.parse_args(argv)
    code, lines = run_brief(full=args.full, use_gh=not args.no_gh)
    print("\n".join(lines))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
