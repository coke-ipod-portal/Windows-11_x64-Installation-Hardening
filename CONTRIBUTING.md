# Contributing

## Architecture & Editing Rules

- **Single production file**: all WS1 and mounted-image-only WS2 logic lives in
  `WIM-Servicer-0.7.0.ps1`. The first-boot payload is emitted from its in-file
  single-quoted here-string (`@' ... '@`) and never imports the servicer.
- **Encodings**:
  - `.ps1` files must keep a **UTF-8 BOM** and **LF-only** line endings.
  - `state/CLAIMS.csv` and generated JSON/JSONL evidence files use **UTF-8 without BOM** and **LF-only** endings.
- **PowerShell 5.1 only**: never introduce PS 7-only constructs (`??`, `??=`, `?.`,
  ternary `? :`, `ForEach-Object -Parallel`).
- **Evidence hygiene**: never overstate runtime behavior from static or mocked checks;
  label Windows/image/firmware/tenant items as `UNEXECUTED` or `gate:human` unless
  observed directly.

## New session? Resume first

Every session starts from the repository, never from chat memory:

```bash
python3 tools/resume_brief.py --full   # intake brief; exit 1 = fix before acting
python3 tools/export_context.py        # compile state/CONTEXT_PACK.md (gitignored)
```

Then read `AGENTS.md` (entry point for any agent) and `state/HANDOFF.md`.

## Local Portable Checks (R0 / R3)

Run these on Linux, macOS, or Windows before pushing:

```bash
python3 verify.py
python3 -m unittest discover -s tests -q
python3 tools/validate_state.py
python3 tools/turn_check.py --fast    # state gate + full suite (run before closeout)
python3 tools/turn_check.py --mutate  # malformed-state negative controls
git diff --check
```

`turn_check.py --mutate` proves the state guards actually reject corrupted
input (bad CSV row, dangling ledger supersedes, expired claim dates, multiple
active queue items); a guard without a demonstrated rejection is a suggestion.

`verify.py` reports Windows PowerShell 5.1 checks (R1 parser, R2 PSScriptAnalyzer,
R4 Pester) as `SKIP` when no PowerShell runtime is installed.

## Windows CI & Human Gates (R1 / R2 / R4 / R5 / R5b / R7)

- `.github/workflows/windows-powershell51-parse.yml` runs R1, R2, R4 Pester
  (`tests/WS2.Remediation.Tests.ps1`, `tests/WIM-Servicer.DotSource.Tests.ps1`,
  `tests/FirstBootPayload.Tests.ps1`), R5 synthetic preview/discard, and R5b
  `regipy` hive verification on `windows-latest`.
- Real WIM servicing, boot/OOBE, firmware/NVRAM behavior, and mounted-image
  `Apply`/`Verify`/`Rollback` remain manual **R7** gates; follow
  [docs/human-validation-checklist.md](docs/human-validation-checklist.md).

## Autonomous CRSI + SIM Optimizer

`optimizer/` is a zero-dependency (Python 3.11 stdlib only) LLM-agnostic
recursive optimizer; no `pyproject.toml` or third-party install step is needed.
See [docs/crsi-sim-optimizer.md](docs/crsi-sim-optimizer.md).
