# GUARDS (compiled, <=20 lines; read before acting)

- G-STATE-STALE [active]: Before acting, confirm `git branch --show-current` and HEAD match INTENT/HANDOFF; correct stale fields first (never act on stale branch/head). (source: T56 intake)
- G-STATE-CSV [STATE-CSV-FIELDCOUNT-001]: CLAIMS.csv is 6-column LF-only; never hand-compose unquoted commas; run `python3 tools/turn_check.py --fast`.
- G-STATE-LF [STATE-CSV-LINEENDINGS-001]: Keep repo text LF; no CRLF in CLAIMS.csv; `git diff --check` before closeout.
- G-MUTATION-FIXTURE [STATE-MUTATION-LF-FIXTURE-001]: Mutation fixtures must use LF and isolate the intended fault.
- G-PS-CHILD-STDERR [PS51-CHILD-STDERR-001]: When capturing intentionally-failing PS child processes, set ErrorActionPreference Continue around the call and assert exit code/diagnostic explicitly.
- G-CI-DIAG [CI-TEST-DIAGNOSTICS-001/002,resolved]: Keep Windows CI failure diagnostics as error annotation + step summary; do not weaken assertions to get green.
- G-NO-DIRECT-MDM [T56]: Do NOT add/write `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM\AutoEnrollMDM` (non-Policies) without a new authoritative Microsoft contract for path+value+applicability. Evidence exhausted (3 classes). GPO/Policies mapping only.
- G-NO-THRASH [A4.1]: Max 2 attempts per evidence question; 3rd changes source class; 3 failed classes = blocked(evidence-exhausted). No repeated ADMX/search loops.
- G-INVENTORY-PRIVACY [A0/B4]: Inventory is read-only. Never emit tenant/device/user IDs, secrets, enrollment entry names/values, or raw cert blobs in logs.
- G-PREVIEW-NO-WRITE [contract]: `-WhatIf`/preview performs no log/backup/mount/dir/registry write; keep contract tests green.
- G-SAFETY [contract]: No `-Force` overwrite; copy+hash before apply; discard/rollback path preserved; never delete assertions to reach green.
- G-BOM [TOOL-BOM-STRIP-001,b69a800c19e7]: After editing `WIM-Servicer-0.1.0.ps1`, verify UTF-8 BOM is preserved (`python3 -c "assert open('WIM-Servicer-0.1.0.ps1','rb').read().startswith(b'\\xef\\xbb\\xbf')"`) ; portable test guards this.
- G-PS-HARNESS-QUOTE [PS-HARNESS-MARKER-QUOTE-001,b74bb9433611]: PS harness marker literals containing `$` must use single-quoted strings (no interpolation); double internal single quotes if needed and avoid raw-cross-check of escaped forms. Python test enforces.
