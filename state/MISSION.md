# Mission

## Repository classification (2026-12-10)
`partial`: checkout contains a substantial PowerShell 5.1 script and a skill document, but no tests, CI, docs directory, or prior state framework. Evidence: repository file listing; README describes offline Windows 11 x64 WIM hardening. The script declares one-index WIM servicing and supports preview/discard/backup/rollback-related behavior; inspect implementation before changing those contracts.

## Objective
Develop a defensible, evidence-backed offline servicing proof of concept for Windows installation WIMs. Preserve normal functionality where feasible, make no claims beyond evidence, and distinguish software verification from firmware, boot, and real tenant behavior.

## Boundaries to confirm from implementation
- Current script is scoped to `.wim`; it rejects `.esd` and non-WIM inputs.
- Current scope is one index; verify exact index behavior before changing.
- No firmware, installed endpoint, or tenant operations.
- Preview, discard, backup, and failure cleanup are safety-critical; do not weaken them.
- The script's WPBT registry value is experimental and registry readback is not proof of behavior.
- Persistence discovery must remain read-only; no generic automatic cleanup or network blocking.

## Acceptance model
Prioritize source-backed policy catalogue, safe offline hive selection and servicing, useful read-only inventories, tests for preview/no-write and transaction recovery, operator documentation, and an explicit live-lab plan. G1-G9 are coverage questions, not authorization to expand scope. Human hardware/firmware and tenant validation remain separate gates.

## Unresolved
A parse-only Windows PowerShell 5.1 GitHub Actions workflow and malformed-syntax negative control have been added, but no current-branch run exists and the local sandbox lacks Windows PowerShell 5.1. The broader safety harness remains incomplete: preview/no-write, discard, backup/hash, and failure-cleanup contract tests are still todo. Microsoft Learn pages opened on 2026-12-10 document the GPO auto-enrollment policy name/location, and separately document Disable MDM Enrollment via `Policies\\...\\MDM\\DisableRegistration`; they do not establish the `AutoEnrollMDM` registry value mapping or the proposed direct non-Policies path. No direct-path write was added. Retrieve and inspect the Microsoft-published MDM ADMX or equivalent authoritative definition before changing the catalogue. `docs/live-lab-validation-plan.md` lays out human validation gates; it does not mean any live test has run.