#!/usr/bin/env python3
"""Atomic crosswalk screen: historical source revisions -> merged engineering spec.

Scope (spec Part III, requirement-import rules CONSERVE-02 / section 29.2):
  * Every normative line in the ten historical revisions is split into atomic clauses.
  * Each clause is screened lexically against every window of 1-3 consecutive lines of the
    merged spec (content tokens, containment score).
  * Output: state/CROSSWALK.csv (one row per clause) and the summary in docs/crosswalk-round10.md.

What this is NOT: a semantic reconciliation. A LEXICAL-MATCH row means the clause's words
appear in the merged spec; it does not prove the requirement is equivalent or preserved.
Every row keeps disposition REVIEW-REQUIRED until a human reconciles it.

Sources are read from SOURCE_DIR (the uploaded attachments), which is outside the repository.
The source file SHA-256 values are recorded in the summary so a rerun can be checked.

Usage: python3 tools/crosswalk.py [--source-dir DIR] [--check]
  --check  exit 1 if the regenerated CSV differs from state/CROSSWALK.csv.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MERGED_NAME = "merged-windows-engineering-prompt.md"
OUT_CSV = ROOT / "state" / "CROSSWALK.csv"
OUT_DOC = ROOT / "docs" / "crosswalk-round10.md"
DEFAULT_SOURCE_DIR = Path("/tmp/arena-coding-uploads")

SOURCES = (
    ("V6", "agentv6-astrav1.md"),
    ("V7", "Defensive-Windows-Engineering-Agent.v7.0.0.md"),
    ("V8", "Defensive-Windows-Engineering-Agent v8.0.0.md"),
    ("V9", "Defensive-Windows-Engineering-Agent-v9.0.0.md"),
    ("W2D", "agentw2 -deepseek4.1-flash-uncensored.md"),
    ("W2G", "agentw2-glm5.3max.md"),
    ("W3", "agentw3.md"),
    ("W4", "agentw4.md"),
    ("W4.5", "agendw4.5(extended).md"),
    ("W5", "agentw5-fromGoogleHydrogenHigh.md"),
)

NORMATIVE = re.compile(
    r"\b(must|shall|never|prohibit\w*|forbidden|required|requires?|refuse[sd]?|mandatory|"
    r"always|cannot|do not|don't|may not|only|not permitted|must not)\b", re.I)
PROHIBITION = re.compile(
    r"\b(never|prohibit\w*|forbidden|refuse[sd]?|cannot|do not|don't|may not|must not|not permitted)\b", re.I)
STOP = frozenset("""
the and for with that this from into onto over under when then than your their they them
were was are been being have has had will would should could only also each any all not
but its it's there here what which who whom whose where while about after before during
within without upon such like more most other some such via per")
""".split())
TOKEN = re.compile(r"[a-z][a-z0-9_]{2,}")
WINDOW = 3
MATCH, PARTIAL = 0.75, 0.45


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def content_tokens(text: str) -> frozenset[str]:
    return frozenset(t for t in TOKEN.findall(text.lower()) if t not in STOP)


def clauses(line: str) -> list[str]:
    """Split one normative line into atomic clauses on sentence boundaries and semicolons."""
    body = re.sub(r"^\s*(?:[-*+]|\d+[.)]|\|)\s*", "", line.strip()).strip(" |")
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z(\[`*])|;\s+", body)
    return [p.strip() for p in parts if p and len(content_tokens(p)) >= 3]


def index_merged(lines: list[str]):
    """Inverted index over 1..WINDOW-line windows of the merged spec."""
    windows: list[tuple[int, int, frozenset[str]]] = []
    for start in range(len(lines)):
        for size in range(1, WINDOW + 1):
            end = start + size
            if end > len(lines):
                break
            toks = content_tokens(" ".join(lines[start:end]))
            if toks:
                windows.append((start + 1, end, toks))
    inv: dict[str, list[int]] = defaultdict(list)
    for wid, (_, _, toks) in enumerate(windows):
        for t in toks:
            inv[t].append(wid)
    return windows, inv


def screen(clause: str, windows, inv) -> tuple[float, int, int]:
    toks = content_tokens(clause)
    hits: dict[int, int] = defaultdict(int)
    for t in toks:
        for wid in inv.get(t, ()):
            hits[wid] += 1
    if not hits:
        return 0.0, 0, 0
    best_wid = max(hits, key=lambda w: (hits[w], -windows[w][0]))
    score = hits[best_wid] / len(toks)
    start, end, _ = windows[best_wid]
    return round(score, 3), start, end


def status_for(score: float, clause: str) -> str:
    if score >= MATCH:
        return "LEXICAL-MATCH"
    if score >= PARTIAL:
        return "LEXICAL-PARTIAL"
    return "NO-LEXICAL-MATCH"


def build_rows(source_dir: Path):
    merged_lines = (source_dir / MERGED_NAME).read_text(encoding="utf-8").splitlines()
    windows, inv = index_merged(merged_lines)
    rows = []
    for key, fname in SOURCES:
        path = source_dir / fname
        src_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for lineno, line in enumerate(src_lines, start=1):
            if line.lstrip().startswith("#") or not NORMATIVE.search(line):
                continue
            for n, clause in enumerate(clauses(line), start=1):
                if not NORMATIVE.search(clause):
                    continue
                score, mstart, mend = screen(clause, windows, inv)
                status = status_for(score, clause)
                rows.append({
                    "id": f"{key}:L{lineno}.{n}",
                    "source": key,
                    "source_line": lineno,
                    "prohibition": "yes" if PROHIBITION.search(clause) else "no",
                    "status": status,
                    "score": f"{score:.3f}",
                    "merged_lines": f"{mstart}-{mend}" if score else "",
                    "disposition": "REVIEW-REQUIRED",
                    "text": re.sub(r"\s+", " ", clause)[:220],
                })
    return rows


def render_csv(rows) -> str:
    buf = io.StringIO()
    fields = ["id", "source", "source_line", "prohibition", "status", "score",
              "merged_lines", "disposition", "text"]
    w = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def render_summary(rows, source_dir: Path) -> str:
    out = ["# Round 10 — atomic crosswalk screen (lexical, not semantic)", "",
           "Generated by `tools/crosswalk.py`. Row detail: `state/CROSSWALK.csv`.", "",
           "**Status meaning.** LEXICAL-MATCH and LEXICAL-PARTIAL are word-overlap screens against the merged",
           "spec. They are not proof that a requirement is preserved. Every row is `REVIEW-REQUIRED`.",
           "NO-LEXICAL-MATCH rows are the first candidates for omission. Prohibitions come first.",
           "", "## Source identity (SHA-256 of the attachment as read)", ""]
    for key, fname in SOURCES:
        out.append(f"- {key}: `{fname}` — `{sha256(source_dir / fname)}`")
    out += ["", f"Merged spec: `{MERGED_NAME}` — `{sha256(source_dir / MERGED_NAME)}`", ""]
    out += ["## Counts by source", "",
            "| Source | Clauses | LEXICAL-MATCH | LEXICAL-PARTIAL | NO-LEXICAL-MATCH | Prohibitions with no match |",
            "|---|---:|---:|---:|---:|---:|"]
    totals = defaultdict(int)
    for key, _ in SOURCES:
        sub = [r for r in rows if r["source"] == key]
        c = {s: sum(1 for r in sub if r["status"] == s)
             for s in ("LEXICAL-MATCH", "LEXICAL-PARTIAL", "NO-LEXICAL-MATCH")}
        pn = sum(1 for r in sub if r["status"] == "NO-LEXICAL-MATCH" and r["prohibition"] == "yes")
        out.append(f"| {key} | {len(sub)} | {c['LEXICAL-MATCH']} | {c['LEXICAL-PARTIAL']} | "
                   f"{c['NO-LEXICAL-MATCH']} | {pn} |")
        for s, v in c.items():
            totals[s] += v
        totals["all"] += len(sub)
        totals["prohibit_nomatch"] += pn
    out.append(f"| **Total** | **{totals['all']}** | **{totals['LEXICAL-MATCH']}** | "
               f"**{totals['LEXICAL-PARTIAL']}** | **{totals['NO-LEXICAL-MATCH']}** | "
               f"**{totals['prohibit_nomatch']}** |")
    out += ["", "## Prohibitions with no lexical match (review first)", ""]
    pn_rows = [r for r in rows if r["status"] == "NO-LEXICAL-MATCH" and r["prohibition"] == "yes"]
    for r in pn_rows[:60]:
        out.append(f"- `{r['id']}` — {r['text']}")
    if len(pn_rows) > 60:
        out.append(f"- … {len(pn_rows) - 60} more in `state/CROSSWALK.csv` (filter `status=NO-LEXICAL-MATCH`, `prohibition=yes`).")
    out += ["", "## Not done in this round", "",
            "- No semantic reconciliation of any row. Each row needs a human disposition: preserved, "
            "equivalent (with evidence), reduced, removed, or superseded with authority (spec 29.4).",
            "- Clauses that use the spec's own vocabulary can match the spec well without the same meaning.",
            "- Clauses without content tokens (fewer than three meaningful words) are not extracted.",
            "- Markdown headings and tables are read only as normative text, not as structure.",
            ""]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-dir", type=Path, default=DEFAULT_SOURCE_DIR)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    rows = build_rows(args.source_dir)
    csv_text = render_csv(rows)
    if args.check:
        same = OUT_CSV.exists() and OUT_CSV.read_text(encoding="utf-8") == csv_text
        print("crosswalk CSV current" if same else "crosswalk CSV STALE; run tools/crosswalk.py")
        return 0 if same else 1
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    OUT_CSV.write_text(csv_text, encoding="utf-8", newline="\n")
    OUT_DOC.write_text(render_summary(rows, args.source_dir), encoding="utf-8", newline="\n")
    print(f"rows={len(rows)} csv={OUT_CSV.relative_to(ROOT)} doc={OUT_DOC.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
