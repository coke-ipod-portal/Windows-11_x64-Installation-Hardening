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
| G1 | WPBT execution control (offline) | `WIM-Servicer-0.1.0.ps1` `-EnableUnverifiedWpbtValue` opt-in writes `DisableWpbtExecution` DWORD 1 under `SYSTEM\ControlSet00N\Control\Session Manager`; default off | source contract + preview harness; byte readback when explicitly requested | UNVERIFIED (community-consistent) | Microsoft has not documented OS-side `DisableWpbtExecution` behavior for this build; default run leaves it unchanged and readback proves bytes only, not suppression. Firmware/ESP/SPI payloads untouched. |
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
| WS2-RISK | Risk gate (break-glass, lockout) | `Invoke-EnrollmentRemediation.ps1` `Get-ApplyRiskGateSummary` (before output/log creation) | `tests/test_ws2_source_contract.py` | VERIFIED-LOCAL (source contract only) | Operator acknowledgments are Boolean claims, not independent proof; Windows runtime unverified. |
| WS2-APPLY | Remove selected, linked artifacts (gated, backed up) | `Invoke-EnrollmentRemediation.ps1` `Invoke-Apply` | parse harness + Pester (UNEXECUTED) | UNVERIFIED (runtime) | Destructive; R7 only. Server-side enrollment cannot be recreated locally. |
| WS2-VERIFY | Idempotence / post-checks | `Invoke-EnrollmentRemediation.ps1` `Invoke-Verify` | parse harness | INFERRED | R7. |
| WS2-ROLLBACK | Re-import backups | `Invoke-EnrollmentRemediation.ps1` `Invoke-Rollback` | parse harness | INFERRED | Server-side state not restorable. |
| WS2-REENROLL | Re-enrollment reduction (local policy) | Not implemented in current WS2 Apply code; WS1 catalogue has the offline policy rows | No WS2 setter or rollback action found in `Invoke-EnrollmentRemediation.ps1` | SOURCED policy mappings; VERIFIED-LOCAL code audit | Gap: adding writes safely requires plan representation, preservation of prior absent/present values, restore semantics, and mocked Windows tests. Do not claim WS2 re-applies the WS1 controls. |
| WS2-NET | Network containment (live) | not implemented (per Part 13) | n/a | UNVERIFIED | Deferred; see G4. |

## Nested WS1/WS2 applicability crosswalk (code audit, 2026-12-12)

WS2 remains the inner remediation workflow, and WS1 can carry forward only controls that are
meaningful and supportable in a generalized offline image. This repository currently has two
separate entry points by design: `WIM-Servicer-0.1.0.ps1` handles offline image hives and
`Invoke-EnrollmentRemediation.ps1` handles a running endpoint. The offline script does include
read-only enrollment-artifact inventory and applies its own researched/local policy catalogue;
it does not run WS2 Apply against an arbitrary image. Combining those phases would not make the
image equivalent to a remediated incident endpoint because enrollment linkage, live join state,
user context, runtime policy, and server-side state cannot be established from a generic WIM.

| WS2 step/category | Offline-image path in this repo | Live endpoint path | Convergence / limit |
|---|---|---|---|
| Enrollment and persistence inventory | WIM script's `Get-OfflineEnrollmentInventory` plus finite offline registry/certificate/task/persistence readers; metadata/read-only only | WS2 Inventory discovers runtime state, exports evidence, and may inspect live task/certificate/policy metadata | Both preserve evidence before action; offline image does not identify a specific incident tenant enrollment. |
| Plan and attribution | No automated destructive plan from offline inventory | WS2 Plan selects only artifacts linked to the locally selected enrollment; unknown retained | Cannot infer incident-specific linkage from generic image contents; no offline deletion plan is implemented. |
| Risk gate | `Get-OfflineNestedWs2PhaseResults` reports `Planned` only after source-hash, working-copy hash, hive/mount cleanup, verification, disposition, and recovery-source checks; otherwise `Blocked`. WS1 host/image preflight remains separate. | WS2 Apply risk gate requires availability acknowledgments or categorized override | Different risk surfaces; offline checks do not establish endpoint break-glass, BitLocker recovery access, sign-in, network, or EDR safety. |
| Artifact removal / supported leave | Not performed by WIM servicing; no endpoint identity or supported live leave operation is invoked | WS2 Apply is gated, backed up, and local-only under its plan | Live-only operations; must not be simulated against offline registry hives as though equivalent. Server-side state remains outside scope. |
| Enrollment-reduction policy | WS1 applies its catalogue policy rows during offline servicing | WS2 has no current code path that reapplies these values on the live host | The policy values are a potential convergence point, but live parity is not implemented; local trigger reduction is not comprehensive enrollment prevention. |
| Verification and rollback | WS1 verifies offline value readback and can discard/restore image servicing; no boot/OOBE effect proven | WS2 post-checks live artifacts and restores available local backups | Artifacts and recovery differ; offline byte presence does not establish live behavior. |
| Tenant registration, Autopilot, cloud policies, live EDR/IME behavior, WAM/token state | Cannot be acted on by this offline WIM workflow; some image-resident metadata may be inventoried, not resolved | Some local metadata can be inventoried; tenant-side actions remain prohibited here | Not offline-capable or not safely inferable; no tenant contact or token-content access. |

**Scope decision:** do not put WS2 live destructive operations inside the WS1 WIM script. The user
request to have the WIM script encompass both streams is not implemented literally because that
would conflate two different state targets and could treat generic image artifacts as attributable
to an incident enrollment. WS1 continues to carry forward its own local policy controls and
read-only image inventory. Full WS2 removal/verification/rollback remains the live tool's distinct
path. This is a documented safety boundary, not a claim that offline and live end states are
identical. No image or endpoint was modified during this audit.

## Primary sources consulted (this session)

- Microsoft, *Troubleshoot devices by using the dsregcmd command*, Microsoft Entra ID / Microsoft Learn. (WS2-DSREGCMD-001)
- Microsoft, *Troubleshoot Windows 10 Group Policy auto-enrollment in Microsoft Intune*, Intune / Microsoft Learn. (WS2-MDM-ENT-002; confirms `EnterpriseMgmt` auto-enrollment task + Event 75/76 + TaskScheduler Operational 107/102.)
- Microsoft, *Microsoft Entra device management FAQ*, Microsoft Entra ID / Microsoft Learn. (WS2-WPJ-004; `BlockAADWorkplaceJoin` DWORD 1 under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin`; MS-Organization-Access must not be deleted; `dsregcmd.exe /debug /leave` noted.)
- Microsoft, *24H2 Group Policy Settings Reference* + operator-confirmed Sep 2026 ADMX corpus (236 files). (G2 GPO/Policies mapping; direct non-`Policies` path absent from corpus -> blocked.)
- Community write-ups (Maxime Rastello; Mert Ali Yilmaz) documenting the MDM/Intune enrollment registry tree and `Microsoft Intune MDM Device CA` / `SC_Online_Issuing` certificate. (WS2-MDM-REG-002, WS2-MDM-CERT-003; community-consistent, not primary Microsoft contracts.)

Access date for all: 2026-12-11. URLs are recorded in `state/CLAIMS.csv`.
