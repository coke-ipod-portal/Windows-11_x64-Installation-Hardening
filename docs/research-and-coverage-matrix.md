# Research-and-coverage matrix (G1-G9 + WS2)

**Scope:** Windows 11 x64 offline image servicing (WS1) and live enrollment remediation
(WS2) for an endpoint enrolled to attacker-controlled tenant infrastructure. All claims are
labeled per the evidence-label rules. This document is a coverage map, not a claim of
completeness or guaranteed prevention.

Legend: SOURCED = opened primary source this session; SOURCED-THIRD-PARTY = reputable
non-vendor research; UNVERIFIED (community-consistent) = community source, not a primary
Microsoft contract; UNVERIFIED (prior-knowledge) = not established; VERIFIED-LOCAL =
observed in this sandbox; INFERRED = reasoned from cited facts.

| ID | Goal | Implementation (file / function) | Tests | Label | Residual gap |
|----|------|----------------------------------|-------|-------|--------------|
| G1 | WPBT execution control (offline) | `WIM-Servicer-0.1.0.ps1` `DisableWpbtExecution` DWORD 1 under `SYSTEM\ControlSet00N\Control\Session Manager` | parse + preview harness; byte readback | UNVERIFIED (community-consistent) | Microsoft has not documented OS-side `DisableWpbtExecution` behavior for this build; readback proves bytes only, not suppression. Firmware/ESP/SPI payloads untouched. |
| G2 | MDM / Entra / Workplace Join enrollment control (offline) | `WIM-Servicer-0.1.0.ps1` `AutoEnrollMDM=0` + `DisableRegistration=1` under `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM` | parse + source-contract + preview harness | SOURCED (GPO/Policies path) | Direct non-`Policies` `AutoEnrollMDM` path is evidence-exhausted (blocked). Offline edit cannot guarantee non-enrollment (tenant/GPO/provisioning/firmware can re-enable). |
| G3 | Persistence inventory (offline, read-only) | `WIM-Servicer-0.1.0.ps1` `Get-Offline*Inventory` (16 surfaces) | source-contract ordering + negative controls | VERIFIED-LOCAL (code presence) | Finite, not exhaustive; offline hive only. |
| G4 | Network containment | not implemented | n/a | UNVERIFIED | Part 13 limits: shared Microsoft endpoints cannot be cleanly separated; no automatic blocks. Deferred to operator decision. |
| G5 | Functionality-impact matrix | `WIM-Servicer-0.1.0.ps1` skip switches (`-SkipEdge`, `-SkipWindowsAI`, `-SkipPrivacy`, `-SkipAntiMDM`, `-SkipHardening`, `-SkipWindowsUpdate`, `-SkipStoreAutoUpdate`) | parse harness | VERIFIED-LOCAL (code presence) | Per-category runtime regression still needs a Windows host (R7). |
| G6 | Preview / discard / backup / rollback demonstrated | `WIM-Servicer-0.1.0.ps1` `-WhatIf`, `-Discard`, backup-before-mount, unload-before-commit, doCommit gate | preview-powershell51.ps1 + negative controls | VERIFIED-LOCAL (fixture) | Apply/rollback on a real image still R7. |
| G7 | Evidence manifest | `WIM-Servicer-0.1.0.ps1` JSON Lines log + hashes; `HardeningHelpers.psm1` `Export-EvidenceManifest` | Python contract test (WS2) | VERIFIED-LOCAL (code presence) | Cross-artifact manifest correlation needs operator review. |
| G8 | WPBT vs DFCI vs firmware distinction | `WIM-Servicer-0.1.0.ps1` comments; `docs/antimdm-scope.md` | n/a | INFERRED from MS DFCI docs | DFCI is tenant/device-managed; out of scope for offline WIM. |
| G9 | Runbook | `docs/operator-runbook.md` | n/a | VERIFIED-LOCAL (doc) | Human-gated items remain. |
| WS2-INV | Read-only local inventory | `Invoke-EnrollmentRemediation.ps1` `Invoke-Inventory` (10 categories) | Python contract + parse harness | SOURCED (locations) / UNVERIFIED (community-consistent) for some | Live OS may deceive; per-user requires user context; R7 for runtime. |
| WS2-PLAN | Plan from inventory + selection | `Invoke-EnrollmentRemediation.ps1` `Invoke-Plan` | parse harness | INFERRED | Only linked/selected artifacts are planned; `unknown` retained. |
| WS2-RISK | Risk gate (break-glass, lockout) | `Invoke-EnrollmentRemediation.ps1` (documented in README; `-Force` rejected, break-glass required) | parse harness | INFERRED | Enforcement of break-glass presence is operator-acknowledged, not enforced by code by default (see README). |
| WS2-APPLY | Remove selected, linked artifacts (gated, backed up) | `Invoke-EnrollmentRemediation.ps1` `Invoke-Apply` | parse harness + Pester (UNEXECUTED) | UNVERIFIED (runtime) | Destructive; R7 only. Server-side enrollment cannot be recreated locally. |
| WS2-VERIFY | Idempotence / post-checks | `Invoke-EnrollmentRemediation.ps1` `Invoke-Verify` | parse harness | INFERRED | R7. |
| WS2-ROLLBACK | Re-import backups | `Invoke-EnrollmentRemediation.ps1` `Invoke-Rollback` | parse harness | INFERRED | Server-side state not restorable. |
| WS2-REENROLL | Re-enrollment reduction (local policy) | `Invoke-EnrollmentRemediation.ps1` re-applies `AutoEnrollMDM=0` + `DisableRegistration=1` + `BlockAADWorkplaceJoin=1` on the live host | parse harness | SOURCED (same as G2 + WS2-WPJ-004) | Same limits as G2; local trigger reduction only. |
| WS2-NET | Network containment (live) | not implemented (per Part 13) | n/a | UNVERIFIED | Deferred; see G4. |

## Primary sources consulted (this session)

- Microsoft, *Troubleshoot devices by using the dsregcmd command*, Microsoft Entra ID / Microsoft Learn. (WS2-DSREGCMD-001)
- Microsoft, *Troubleshoot Windows 10 Group Policy auto-enrollment in Microsoft Intune*, Intune / Microsoft Learn. (WS2-MDM-ENT-002; confirms `EnterpriseMgmt` auto-enrollment task + Event 75/76 + TaskScheduler Operational 107/102.)
- Microsoft, *Microsoft Entra device management FAQ*, Microsoft Entra ID / Microsoft Learn. (WS2-WPJ-004; `BlockAADWorkplaceJoin` DWORD 1 under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin`; MS-Organization-Access must not be deleted; `dsregcmd.exe /debug /leave` noted.)
- Microsoft, *24H2 Group Policy Settings Reference* + operator-confirmed Sep 2026 ADMX corpus (236 files). (G2 GPO/Policies mapping; direct non-`Policies` path absent from corpus -> blocked.)
- Community write-ups (Maxime Rastello; Mert Ali Yilmaz) documenting the MDM/Intune enrollment registry tree and `Microsoft Intune MDM Device CA` / `SC_Online_Issuing` certificate. (WS2-MDM-REG-002, WS2-MDM-CERT-003; community-consistent, not primary Microsoft contracts.)

Access date for all: 2026-12-11. URLs are recorded in `state/CLAIMS.csv`.
