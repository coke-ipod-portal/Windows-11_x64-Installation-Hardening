# Windows-11_x64-Installation-Hardening

Defensive, research-backed hardening for Windows 11 x64, in two strictly separated
workstreams:

- **WS1 — OfflineImage** (`WIM-Servicer-0.1.0.ps1`): service one index of a Windows 11 x64
  install image on a trusted host before first boot — WPBT execution control, MDM / Entra /
  Workplace-Join enrollment controls, and a justified privacy/hardening catalogue. See
  `docs/operator-runbook.md`.
- **WS2 — LiveRemediation** (`Invoke-EnrollmentRemediation.ps1` + `src/HardeningHelpers.psm1`):
  on an endpoint enrolled to attacker-controlled tenant infrastructure, inventory first, preserve
  evidence, then remove only the local artifacts attributable to that enrollment. See
  `docs/ws2-artifact-matrix.md` and `docs/human-validation-checklist.md`.

> **IR WARNING (WS2):** This is **not** a complete APT response. Real incident response must run
> under an authorized plan with forensic preservation (memory/disk acquisition) BEFORE cleanup,
> out-of-band communications, and credential/secret rotation. The endpoint OS may be untrustworthy,
> so local inventory can be incomplete or deceived. For suspected nation-state compromise, the
> default recommendation is professional IR escalation and reimaging from trusted media (e.g. a
> WS1-serviced image). WS2 **never** contacts, authenticates to, probes, or modifies tenant /
> attacker infrastructure.

## Repository layout

```
WIM-Servicer-0.1.0.ps1        WS1 offline image servicer (Windows PowerShell 5.1, Desktop x64)
Invoke-EnrollmentRemediation.ps1  WS2 live enrollment remediation (Windows PowerShell 5.1)
src/HardeningHelpers.psm1     Shared pure helpers (logging, hashing, evidence manifest, catalogue loader)
tests/                        Portable Python contract tests + Windows PowerShell parse/Pester harnesses
docs/                         Scope, coverage matrix, WS2 artifact matrix, runbook, validation checklist
state/                       Durable engineering ledger (HANDOFF, QUEUE, CLAIMS, LEDGER, GUARDS, ...)
```

## Prerequisites

- Windows PowerShell 5.1, Desktop edition, **elevated** (Run as Administrator).
- WS1: DISM present; a legitimate Windows 11 x64 ISO you are authorized to service.
- WS2: a live Windows endpoint; do **not** point it at a mounted WIM.
- Python 3 for the portable tests. Pester 5 (Windows) for the WS2 unit tests.

## Quick start

WS1 (servicing a copy, then discard to rehearse):
```powershell
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -Backup -Discard
.\WIM-Servicer-0.1.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WhatIf   # preview, no writes
```

WS2 (inventory first, always read-only):
```powershell
.\Invoke-EnrollmentRemediation.ps1 -Phase Inventory -WhatIf
.\Invoke-EnrollmentRemediation.ps1 -Phase Inventory -OutputDirectory C:\evidence
.\Invoke-EnrollmentRemediation.ps1 -Phase Plan    -OutputDirectory C:\evidence
.\Invoke-EnrollmentRemediation.ps1 -Phase Apply   -PlanPath C:\evidence\plan.json -PlanHash <sha256> -Confirm
```

## Safety contracts (both workstreams)

- `-WhatIf` performs **no** log, backup, mount, directory, or registry writes; only a plan to stdout.
- `-Force` is **rejected** (backups are never overwritten).
- Every destructive change is backed up first and is idempotent where feasible.
- WS1 refuses to write the live `HKLM/HKCU`; it writes only under uniquely named offline mount points.
- WS2 refuses WS1 parameters (`-ImageFile`, `-Index`, ...) and refuses mounted-image/image-file paths.
- Apply is gated by an explicit plan **and** its SHA-256 (`-PlanHash`); only artifacts linked to a
  selected enrollment are removed. `unknown` attribution is retained and reported.

## Exit codes (WS2)

| Code | Meaning |
|------|---------|
| 0 | Success |
| 10 | Parameter error |
| 11 | Not elevated |
| 12 | Phase gate (missing prior-phase artifact) |
| 13 | Plan hash mismatch |
| 14 | Inventory failure |
| 15 | Apply failure |
| 16 | Verify unresolved items |
| 17 | Rollback failure |

(WS1 exit codes are documented in `WIM-Servicer-0.1.0.ps1` notes.)

## Tests and verification status

Run locally (R0):
```bash
python3 -m unittest discover -s tests -v
python3 tools/turn_check.py --fast
```
Run on Windows PowerShell 5.1 (R1/R6):
```powershell
.\tests\parse-powershell51.ps1
.\tests\parse-ws2-powershell51.ps1
Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1 -CI   # green in CI (windows-latest); UNEXECUTED locally (no pwsh)
.\tests\ps-analyzer-check.ps1                             # R2, see rung table below
```

| Rung | What it is | Status this session |
|------|------------|---------------------|
| R0 | Local invariants (Python): BOM, banned PS-7 syntax, guard markers, state schema | **RUN — 96 tests pass** |
| R1 | Windows PowerShell 5.1 parser | **CI (windows-latest)** — harness added for WS2 |
| R2 | PSScriptAnalyzer (pinned 1.25.0) | **RUN - green in CI (windows-latest, run 48927627394)** - settings + negative controls + fail-on-any-finding gate over product files and tests/ harnesses (`tests/ps-analyzer-check.ps1`); zero findings; syntax rule is a no-op under PS 5.1 (net462 build cannot parse PS 7 syntax) - syntax compatibility is enforced by R1 + banned-construct detector; command-compatibility gate is live; Pester `Should` assertion cmdlets documented as IgnoreCommands (external Pester 5.6.1, not a platform command) |
| R3 | Catalogue cross-checks | Partial (source-contract markers); data-driven catalogue deferred (queue) |
| R4 | Pester (mocked) | **RUN — green in CI (windows-latest, run 48918421881)**; UNEXECUTED locally (no pwsh) |
| R5 | WhatIf/preview/idempotence/failure-injection | WS1 covered by preview harness; WS2 by parse markers |
| R5b | Byte-level hive verification | Not run (no hive parser dependency installed) |
| R6 | CI green on this branch/commit | **RUN - green (run 48927627394, head baeb9ea)** |
| R7 | Real Windows host / VM / firmware / tenant | **HUMAN GATE** — see `docs/human-validation-checklist.md` |

## Honest residual risk

- **WPBT `DisableWpbtExecution` is UNVERIFIED** as OS behavior (community-consistent). Registry
  readback proves bytes only; it does not prove WPBT suppression, and cannot remove firmware/ESP/SPI
  payloads.
- **MDM enrollment control is local and partial.** Only the documented GPO/Policies
  `AutoEnrollMDM=0` + `DisableRegistration=1` path is SOURCED. The direct non-`Policies`
  `AutoEnrollMDM` path is **blocked (evidence-exhausted)**. Offline/WS2 edits cannot guarantee a
  device will not later enroll via tenant, user, provisioning package, domain GPO, firmware, or
  online workflow.
- **WS2 Apply is destructive and UNVERIFIED at runtime** (no Windows host in this sandbox). It is
  gated, backed-up, and idempotent by design, but full validation is a human/Windows gate (R7).
- **No automatic network blocks.** Per Part 13, attacker-tenant traffic may share Microsoft
  endpoints; blocking them would break Windows Update / Entra / M365. Network containment is
  deferred to an operator decision with tenant-owned infrastructure.

## Deliverables index

- `docs/research-and-coverage-matrix.md` — G1-G9 + WS2 coverage map with sources.
- `docs/ws2-artifact-matrix.md` — WS2 artifact categories, linkage, actions, limits.
- `docs/operator-runbook.md` — WS1 runbook.
- `docs/human-validation-checklist.md` — consolidated human gate (Part 15).
- `state/` — engineering ledger, claims, guards, queue, handoff.
