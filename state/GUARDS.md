# GUARDS (compiled, <=20 lines; read before acting)

- G-STATE-STALE [active]: Confirm `git branch --show-current` + HEAD match INTENT/HANDOFF before acting; correct stale fields first.
- G-STATE-CSV [STATE-CSV-FIELDCOUNT-001]: CLAIMS.csv is 6-col, LF-only; `git diff --check` + `python3 tools/turn_check.py --fast` before closeout.
- G-SAFETY [contract]: No `-Force`; copy+hash before apply; discard/rollback preserved; never delete or weaken an assertion for green.
- G-BOM [TOOL-BOM-STRIP-001,b69a800c19e7]: After editing any *.ps1, verify the UTF-8 BOM survived (edit_file strips it); `.gitattributes` keeps checkout LF/BOM-safe.
- G-ASSERT-REAL [T111,d0f4a6c11337]: an assertion must not compare a value with itself or echo a pre-state hash into a post-state slot; anchor module-level inserts on a module boundary, never a class header; re-run the suite in the same command.
- G-PS-HARNESS [PS-HARNESS-MARKER-QUOTE-001,b74bb9433611,PS51-CHILD-STDERR-001]: harness `$` literals use single quotes; capture failing PS child stderr with ErrorAction Continue and assert exit+diagnostic.
- G-PESTER-SCOPE [PESTER-SCRIPT-SCOPE-001,649174a5c4db]: resolve module paths inside BeforeAll; never hide install failures with -ErrorAction SilentlyContinue.
- G-INVENTORY-PRIVACY [A0/B4,T111]: inventory is read-only and never emits tenant/device/user IDs, secrets, enrollment names/values, or cert blobs; identifiers are `<redacted …>#<hash>` unless `-IncludeIncidentIdentifiers`.
- G-PREVIEW-NO-WRITE [contract]: `-WhatIf`/preview performs no log/backup/mount/dir/registry write; keep those tests green.
- G-NO-DIRECT-MDM [T56]: no direct non-Policies `AutoEnrollMDM` write without a new authoritative Microsoft contract; GPO/Policies only.
- G-NO-THRASH [A4.1]: max 2 attempts per source class; 3 failed classes = blocked(evidence-exhausted).
- G-CATALOGUE-EQUIV [WS1-CATALOGUE-001/PAINT-001]: WIM-Servicer-Catalogue.json is the single source of truth for static rows (never inline-duplicate them); re-run turn_check after editing; never silently normalize data.
- G-WS2-REFUSE [T71]: WS2 rejects WS1 params (-ImageFile/-Index/...) and any mounted-image/image-file path; assert via Assert-NotWs1Parameters / Assert-NotMountedImagePath.
- G-WS2-GATES [T71]: Apply needs -PlanPath + -PlanHash (mismatch -> 13, no writes); Apply/Verify/Rollback need the prior-phase artifact (missing -> 12).
- G-WS2-NO-TENANT [T71]: WS2 never contacts, authenticates to, probes, or modifies tenant infra; no counter-actions.
- G-WS2-RETENTION [T71,T111]: `unknown` stays retained+reported; only positively `linked` attribution auto-plans; never delete MS-Organization-Access; unrelated artifacts untouched.
- G-DOTSOURCE [T111]: WS2 dot-sourced must never run the main flow (no banner, elevation check, dispatch, or fs write); guard is `$MyInvocation.InvocationName -eq '.'` + `return`, never `exit`.
- G-R5B-CI [WS1-R5B-001/002]: GitHub rejects a name-only step; the guard scans `steps:` bodies only - never re-broaden it to every `- ` line (paths-ignore/matrix arrays false-positive). PS 5.1 ConvertTo-Json unrolls single-element arrays: use `-InputObject`.
