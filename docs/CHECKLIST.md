# Consolidated human-validation checklist (propagation skeleton)

> **STAGE 9 IN PROGRESS — 7 of 84 markers filled (Area 1), 77 open.** This document is
> the fixed-area completion contract for repository-wide propagation (spec section 23).
> Each remaining `<!-- propagate:CHK-NN:slot -->` marker is filled by exactly one
> `change_id` from `state/DELTA.jsonl` during stage 9, or resolved `not-applicable` with
> predicate evidence; a filled slot is written as its content line ending in
> `(change: <change_id>)`. No readiness is claimed while any marker is open. The detailed
> R7 execution record remains `docs/human-validation-checklist.md`; this skeleton is the
> normative area list and is registered in `catalog/surfaces.psd1` (surface `S10`).

**Purpose.** Executable by someone who cannot ask questions. Every step states one command or action,
one expected observation, explicit pass and fail criteria, a timeout, an abort condition,
the evidence to retain, and a recovery procedure.

**Prerequisites.** A disposable UEFI Gen2 VM, an authorized lab tenant, a verified working copy, the
delivered artifacts, and the evidence directory.

**How to use.** Run areas in order. Stop at the first failed step, apply that step's recovery, and
record the failure. Retain all evidence before any recovery that overwrites state.

### Area 1 — Servicer verification on Windows PowerShell 5.1
- **command:** From an interactive Windows PowerShell 5.1 prompt at the repository root, with the pinned tools installed (`Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Force -SkipPublisherCheck`; `Install-Module Pester -RequiredVersion 5.6.1 -Force -SkipPublisherCheck`), run in order: `.\tests\parse-powershell51.ps1`; `.\tests\parse-ws2-powershell51.ps1`; `.\tests\ps-analyzer-check.ps1`; `Invoke-Pester -Path @('tests/WS2.Remediation.Tests.ps1', 'tests/WIM-Servicer.DotSource.Tests.ps1', 'tests/FirstBootPayload.Tests.ps1') -Output Detailed -PassThru`. (change: CHG-0006)
- **observation:** Each parse script prints its pass header and returns to the prompt without an error record; the analyzer script completes with zero findings; Pester prints a summary line `Pester: <N> passed, 0 failed, ... result=Passed` with `FailedCount`, `FailedContainersCount` and `FailedBlocksCount` all 0. (change: CHG-0006)
- **passfail:** PASS = all four commands complete without an error record, the analyzer reports zero findings, and the Pester result object has `FailedCount = 0`, `FailedContainersCount = 0`, `FailedBlocksCount = 0`, `Result = Passed`. FAIL = any error record from a parse script, any analyzer finding, or any Pester failed/container/block count above 0. (change: CHG-0006)
- **timeout:** 30 minutes for the whole area (the CI job budget for these gates); each individual command is expected to finish within 10 minutes. (change: CHG-0006)
- **abort:** Stop at the first failing command; do not start Area 2; keep the failing console output verbatim for the record. (change: CHG-0006)
- **evidence:** Retain each command's full console transcript and the Pester summary line (plus the CI check-run links when the same commands ran on `windows-latest`) in the operator evidence directory, file names prefixed with the UTC date-time. (change: CHG-0006)
- **recovery:** 1) Read the first failing diagnostic verbatim. 2) If a pinned module install failed, repair that install and rerun the failed command. 3) If a parse, analyzer or Pester assertion failed, fix the source following `AGENTS.md`/`CONTRIBUTING.md` and rerun the whole four-command sequence from the top. 4) Continue to Area 2 only when all four commands are green; otherwise record the failure and stop. (change: CHG-0006)

### Area 2 — Servicing a working copy on a disposable VM
<!-- propagate:CHK-02:command -->
<!-- propagate:CHK-02:observation -->
<!-- propagate:CHK-02:passfail -->
<!-- propagate:CHK-02:timeout -->
<!-- propagate:CHK-02:abort -->
<!-- propagate:CHK-02:evidence -->
<!-- propagate:CHK-02:recovery -->

### Area 3 — Payload audit before deployment
<!-- propagate:CHK-03:command -->
<!-- propagate:CHK-03:observation -->
<!-- propagate:CHK-03:passfail -->
<!-- propagate:CHK-03:timeout -->
<!-- propagate:CHK-03:abort -->
<!-- propagate:CHK-03:evidence -->
<!-- propagate:CHK-03:recovery -->

### Area 4 — Boot the serviced image and confirm runtime state
<!-- propagate:CHK-04:command -->
<!-- propagate:CHK-04:observation -->
<!-- propagate:CHK-04:passfail -->
<!-- propagate:CHK-04:timeout -->
<!-- propagate:CHK-04:abort -->
<!-- propagate:CHK-04:evidence -->
<!-- propagate:CHK-04:recovery -->

### Area 5 — NVRAM dump, deletion, survival, restore
<!-- propagate:CHK-05:command -->
<!-- propagate:CHK-05:observation -->
<!-- propagate:CHK-05:passfail -->
<!-- propagate:CHK-05:timeout -->
<!-- propagate:CHK-05:abort -->
<!-- propagate:CHK-05:evidence -->
<!-- propagate:CHK-05:recovery -->

### Area 6 — Enrollment-path testing against a lab tenant
<!-- propagate:CHK-06:command -->
<!-- propagate:CHK-06:observation -->
<!-- propagate:CHK-06:passfail -->
<!-- propagate:CHK-06:timeout -->
<!-- propagate:CHK-06:abort -->
<!-- propagate:CHK-06:evidence -->
<!-- propagate:CHK-06:recovery -->

### Area 7 — WPBT limits and authorized-hardware test
<!-- propagate:CHK-07:command -->
<!-- propagate:CHK-07:observation -->
<!-- propagate:CHK-07:passfail -->
<!-- propagate:CHK-07:timeout -->
<!-- propagate:CHK-07:abort -->
<!-- propagate:CHK-07:evidence -->
<!-- propagate:CHK-07:recovery -->

### Area 8 — Package and hook regression
<!-- propagate:CHK-08:command -->
<!-- propagate:CHK-08:observation -->
<!-- propagate:CHK-08:passfail -->
<!-- propagate:CHK-08:timeout -->
<!-- propagate:CHK-08:abort -->
<!-- propagate:CHK-08:evidence -->
<!-- propagate:CHK-08:recovery -->

### Area 9 — Functionality regression
<!-- propagate:CHK-09:command -->
<!-- propagate:CHK-09:observation -->
<!-- propagate:CHK-09:passfail -->
<!-- propagate:CHK-09:timeout -->
<!-- propagate:CHK-09:abort -->
<!-- propagate:CHK-09:evidence -->
<!-- propagate:CHK-09:recovery -->

### Area 10 — Captured-image full-cycle run
<!-- propagate:CHK-10:command -->
<!-- propagate:CHK-10:observation -->
<!-- propagate:CHK-10:passfail -->
<!-- propagate:CHK-10:timeout -->
<!-- propagate:CHK-10:abort -->
<!-- propagate:CHK-10:evidence -->
<!-- propagate:CHK-10:recovery -->

### Area 11 — Recovery validation
<!-- propagate:CHK-11:command -->
<!-- propagate:CHK-11:observation -->
<!-- propagate:CHK-11:passfail -->
<!-- propagate:CHK-11:timeout -->
<!-- propagate:CHK-11:abort -->
<!-- propagate:CHK-11:evidence -->
<!-- propagate:CHK-11:recovery -->

### Area 12 — Delivered-tree consistency
<!-- propagate:CHK-12:command -->
<!-- propagate:CHK-12:observation -->
<!-- propagate:CHK-12:passfail -->
<!-- propagate:CHK-12:timeout -->
<!-- propagate:CHK-12:abort -->
<!-- propagate:CHK-12:evidence -->
<!-- propagate:CHK-12:recovery -->

**Abort of last resort.** Stop the area, snapshot the VM, retain evidence, and do not continue until
the failing step's recovery completes.

**Sign-off.** Areas completed, areas resolved `not-applicable` with predicates, failures and their
recoveries, evidence location, operator, UTC date.
