# Mission

## Repository classification (reconciled 2026-12-10)
`mature`: this repository has the PowerShell 5.1 servicing script and skill, Python state/test tooling, portable tests, Windows PowerShell CI with fixture-based checks, durable state files, and operator/lab documentation. Evidence was observed in the current checkout (`WIM-Servicer-2.0.0.ps1`, `Windows_PowerShell_5.1_SKILL.md`, `tools/`, `tests/`, `.github/workflows/`, `docs/`, and `state/`). A root `AGENTS.md` is present (added by the resume-toolchain slice) and documents the full session protocol; start from it via `state/HANDOFF.md`. The branch has local uncommitted documentation/state changes that must be preserved.

## Objective
Develop a defensible, evidence-backed offline servicing proof of concept for Windows installation WIMs. Preserve ordinary functionality where feasible, make no claims beyond evidence, and distinguish software verification from firmware, boot, and real tenant behavior. Intended target: Windows 11 IoT Enterprise LTSC 2024 x64 image build 26100.1742; target-image applicability still requires validation.

## Operator-confirmed evidence
The operator confirms that the supplied 236 ADMX text files are the official and verified Microsoft Administrative Templates for the Windows 11 September 2026 Update. Treat that provenance as `CONFIRMED` for this work (claim `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`). This does not itself establish applicability to the target image or a direct registry path absent from the templates.

## Binding scope and safety boundaries
- Service one index of an installation `.wim`; `.esd`, `.vhd`, `.vhdx`, `.ffu`, split media, `boot.wim`, all-index servicing, direct `Registry.pol` editing, firmware, installed endpoints, and tenant operations remain out of scope unless explicitly changed by the operator.
- Normal apply operates on a copy with independent backup/hash verification. Preserve preview, discard, rollback, failure cleanup, and `-Force` rejection contracts.
- Keep persistence inventories read-only. No generic automatic cleanup or automatic network blocks.
- `DisableWpbtExecution` remains undocumented/unverified as an OS behavior contract; registry readback demonstrates bytes only. DFCI is a distinct device/tenant-managed control.
- Do not describe offline registry work as universal enrollment prevention, tenant-side deregistration, or remediation of firmware or below-OS persistence.

## Acceptance model
Prioritize source-backed policy catalogue correctness, safe offline hive selection and servicing, bounded read-only inventories, preview/discard/backup/hash/failure-cleanup evidence, auditable results, accurate operator documentation, and a usable live-lab plan. G1–G9 are coverage questions, not authorization to invent behavior. Human hardware/firmware, boot, and actual tenant validation remain separate gates.

## Current verification and residual work
- Current branch at turn-29 intake: `arena/5f76d922-windows-11-x64-installation-ha`; HEAD `c9e140c`. `python3 tools/turn_check.py --fast` passed 10 tests. Latest observed branch CI run `48640788220` succeeded on `c9e140c`; no run after the current uncommitted documentation/state changes was observed.
- Windows CI has previously exercised PowerShell 5.1 parsing and synthetic fixture cases for preview/no-write, unsupported `-Force`, and missing-hive discard/backup/hash cleanup. These are fixture-scoped proofs, not general apply/rollback proof. Local sandbox has no `pwsh`, `powershell`, `dotnet`, or `mono`; target runtime tests require Windows CI.
- `SEC-MDM-AUTOENROLL-DIRECTPATH-004` remains open: no authoritative evidence for the proposed direct non-`Policies` `AutoEnrollMDM` path and exact numeric mapping; do not add its write. The GPO policy workbook evidence applies to policy metadata under `Policies`, not that direct path.
- Offline `DisableWpbtExecution` behavior/applicability remains unverified; DFCI WPBT applicability varies by device, and Microsoft documents a Surface-specific limitation. Firmware, first-boot behavior, and effectiveness require authorized human lab validation.
- G3 inventories are finite/bounded and not exhaustive; see `docs/offline-inventory-coverage.md`. Remaining G4 network semantic verification, G5 functionality-impact assessment, broader apply/rollback proof, and hardware/tenant gates must remain explicit until completed.
- `docs/live-lab-validation-plan.md` specifies human validation gates; it does not mean live tests have run.
