# HANDOFF (<=25 lines) — current slice
Branch: arena/d8681be2-windows-11-x64-installation-ha; PR #14 open against `main`.
Scope: WS2 is mounted-image-only; live endpoint remediation is retired.

Code head `ac84538bbcc85e6798d5f7320f60796ae87902d0` passed run 49537740759. Current branch head
`476cb6a1c620e70c54c9750ca1b1400b27e925e3` also passed run 49538530069: state, portable tests,
Windows parser/PSScriptAnalyzer/Pester/preview, and R5b. The PR body was updated and verified via REST.
Intermediate R4 failures, fixes, and the resolved PR-body tooling issue are in `state/LEDGER.jsonl`.

Local checks: `python3 -m unittest discover -s tests` = 305 passed;
`python3 verify.py` = 16 passed / 1 explicit Windows-runtime skip; state validation and
`git diff --check` passed. CI uses synthetic fixtures, not a real WIM.

Offline Apply is hash-bound to reviewed plan bytes, normalized mounted-image path and current
inventory; only three allowlisted local Policies rows can be written. Authorization, recovery
acknowledgment and ShouldProcess remain required; generic artifact deletion is prohibited.

Next safe action: authorized Windows validation on a disposable real image/VM using
`docs/human-validation-checklist.md`; no licensed image/host is available here.
