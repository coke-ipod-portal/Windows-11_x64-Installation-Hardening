# Research-and-coverage matrix (G1-G9 + mounted-image WS2)

**Scope:** Windows 11 x64 offline image servicing (WS1) and nested WS2 against the Windows image
already mounted by WS1. The user clarified that remediation must target a mounted WIM, not a live
endpoint. The `LiveRemediation` parameter set, dispatcher, orchestrator, live inventory/apply helpers,
and live-compatible forwarding route were removed. This document does not claim live endpoint
remediation capability. All technical claims retain the evidence labels recorded in `state/CLAIMS.csv`.

Legend: SOURCED = opened primary source this session; SOURCED-THIRD-PARTY = reputable non-vendor
research; UNVERIFIED = not established; VERIFIED-LOCAL = observed in this sandbox; INFERRED = reasoned
from cited facts. Static code presence is not runtime behavior.

| ID | Goal | Implementation (file / function) | Tests | Label | Residual gap |
|----|------|----------------------------------|-------|-------|--------------|
| G1 | WPBT execution control (offline) | `WIM-Servicer-0.1.0.ps1` `-EnableUnverifiedWpbtValue` opt-in writes `DisableWpbtExecution` DWORD 1 under active offline SYSTEM control set; default off | source contract + preview harness; byte readback when explicitly requested | UNVERIFIED (community-consistent) | Microsoft has not documented OS-side behavior for this build; readback proves bytes only, not suppression. Firmware/ESP/SPI payloads untouched. WPBT remains an intentional catalogue exception because schema is SOFTWARE-only. |
| G2 | MDM / Entra / Workplace Join enrollment controls | Three sourced values: `AutoEnrollMDM=0`, `DisableRegistration=1` under MDM Policies; `BlockAADWorkplaceJoin=1` under WorkplaceJoin Policies | catalogue/convergence tests + source contract + preview harness | SOURCED mappings | Offline edit cannot guarantee non-enrollment; tenant/user/GPO/provisioning/firmware/online workflows may enable it. |
| G3 | Persistence inventory (offline, read-only) | `Get-Offline*Inventory` finite file/hive surfaces including bounded provisioning-package metadata | source-contract ordering + negative controls; provisioning fixture authored, Windows execution gated | VERIFIED-LOCAL code presence; INFERRED conventional package path | Not exhaustive; offline hive/files only. Package names redacted; content, attribution, and deletion out of scope. |
| G4 | Network containment | deliberate non-goal; no firewall/DNS/IP write | n/a | UNVERIFIED/deferred | Shared Microsoft endpoints and bypasses prevent a safe generic block list; no offline firewall-writing mechanism is implemented. |
| G5 | Functionality-impact matrix | WS1 catalogue and skip switches (`-SkipEdge`, `-SkipWindowsAI`, `-SkipPrivacy`, `-SkipAntiMDM`, `-SkipHardening`, `-SkipWindowsUpdate`, `-SkipStoreAutoUpdate`) | parse/static tests | VERIFIED-LOCAL code presence | Runtime regression testing requires a Windows host (R7). |
| G6 | Preview / discard / backup / rollback | WS1 `-WhatIf`, `-Discard`, backup-before-mount, unload-before-commit, commit gate | preview harness + native-DISM source contracts + negative controls | VERIFIED-LOCAL source/portable | Real image servicing and recovery remain Windows human gates. |
| G7 | Evidence manifest | Canonical JSON Lines log, hashes, and optional catalogue snapshot | Python contracts; Windows Pester authored, not run here | VERIFIED-LOCAL source/portable | Manifest correlation and native file behavior require Windows review. |
| G8 | WPBT vs DFCI vs firmware distinction | implementation comments, `docs/antimdm-scope.md` | documentation/source checks | INFERRED from Microsoft DFCI sources | DFCI is device/tenant managed and out of WIM scope. |
| G9 | Runbook | `docs/operator-runbook.md` | documentation checks | VERIFIED-LOCAL | Human-gated items remain. |
| WS2-INV | Mounted-image inventory | `Invoke-WS2OfflineRemediation` calls bounded `Get-Offline*Inventory` against mounted files and loaded offline hives | `test_single_file_architecture`, portable source contracts; Pester Windows gate | VERIFIED-LOCAL (static) | Does not establish live join, tenant, token, running-service, current-user, or event-log state. No incident identifiers. |
| WS2-PLAN | Image-applicable plan | `Invoke-WS2OfflineRemediation` plan binds policy rows to normalized mounted-image path and inventory hash, then writes `ws2-offline-plan.json` | plan/hash source contracts + negative controls | VERIFIED-LOCAL (static) | Not an incident enrollment plan; no live artifact linkage or selected enrollment. |
| WS2-RISK | Offline recovery gate | `Get-WS2OfflineRiskGateSummary` requires recovery-source acknowledgment or categorized override | source contract + negative controls | VERIFIED-LOCAL (static) | Mount/hive/working-copy checks are not a live risk assessment; sign-in, network, tenant, and EDR risks are unassessable offline. |
| WS2-APPLY | Apply local configuration only | Requires reviewed Plan path/hash, matching current inventory, exact allowlisted rows, offline authorization, recovery acknowledgment, and `ShouldProcess`; `Add-OfflinePolicyValue` writes only three sourced values | static guards + authored Pester parameter/dot-source tests; Windows runtime gate | SOURCED mappings; VERIFIED-LOCAL static code | No artifact removal, unenrollment, or tenant action. Actual hive behavior requires Windows. |
| WS2-VERIFY | Offline readback | `Test-OfflinePolicyValue` rereads mounted SOFTWARE rows; hives dismounted in `finally` | source-contract and cleanup guard tests | VERIFIED-LOCAL static | Does not prove OOBE, runtime policy processing, or server-side state. |
| WS2-ROLLBACK | Image-level recovery | Discard mount or restore verified WS1 working copy; no local live-artifact restore | source-contract tests | VERIFIED-LOCAL static | No server-side enrollment recreation or endpoint rollback. |
| WS2-REENROLL | Re-enrollment reduction | `Get-WS2ReEnrollmentPolicyRows` drives three sourced rows also in WS1 catalogue | `test_offline_ws2_reduction_converges_with_ws1_antimdm_catalogue` + negative control | SOURCED mappings; VERIFIED-LOCAL catalogue subset | Only local policy state converges; no guaranteed prevention or runtime claim. |
| WS2-WARN | IR warning and tenant boundary | `Show-IrWarning`; README warning and mounted-image-only clarification | portable exact-warning/source checks; Pester authored, Windows gate | VERIFIED-LOCAL source | Warning is not an APT response, authorization, or live incident action. |
| WS2-NET | Network containment | Not implemented | n/a | UNVERIFIED/deferred | No offline firewall mechanism or live network action. |

## Nested WS1/WS2 applicability crosswalk

WS2 is now an **offline mounted-image configuration/inventory adapter**, not a live response workflow.
The canonical file has distinct `OfflineImage` (WS1) and `OfflineRemediation` (mounted-image WS2)
parameter sets. The legacy `Invoke-EnrollmentRemediation.ps1` compatibility shim was retired on
2026-12-15; the `-Phase` / `-ImageRoot` parameter set on `WIM-Servicer-0.1.0.ps1` is the only WS2
entry point. Generic artifact removal remains `Blocked`; an image cannot
establish incident-enrollment linkage or live state.

| WS2 phase | WS1 / mounted-image implementation | Live endpoint path | Shared functions / convergence | Cannot be done offline |
|---|---|---|---|---|
| Inventory | Finite offline file/hive readers; metadata-only package inventory; no deletion. | Not implemented by explicit scope decision. | `Get-Offline*Inventory` and offline hive readers. | Current join state, tenant registration, tokens/WAM, current-user context, running services, event channels. |
| Plan | Image-applicable policy plan bound to the current offline inventory digest; no enrollment selection. | Not implemented. | `Get-WS2ReEnrollmentPolicyRows`, evidence labels, hash validation. | Link artifacts to a selected incident enrollment. |
| Risk gate | `Get-WS2OfflineRiskGateSummary`; operator acknowledgment for independent image recovery or categorized override. | Not implemented. | Shared fail-closed validation patterns only. | Sign-in/lockout, management loss, BitLocker escrow access, networking/VPN, EDR. |
| Apply | Explicitly authorized write of three sourced local policy rows into mounted SOFTWARE; no artifact deletion. | Not implemented. | `Add-OfflinePolicyValue`, `Test-OfflinePolicyValue`, same rows as WS1. | Leave/un-enroll, certificate/task/service/package removal, tenant-side changes. |
| Re-enrollment reduction | Same three machine Policies values in both WS1 catalogue and WS2 curated reduction. | Not implemented. | Shared row mapping and claims. | Guaranteed enrollment prevention; user, domain, provisioning, firmware, or online paths. |
| Verify | Offline registry readback, unload hives, report; defer runtime claims. | Not implemented. | Offline value type/data validation. | OOBE, runtime policy processing, active join state, tenant state. |
| Rollback | Discard mount or restore verified working copy. | Not implemented. | WS1 image recovery. | Recreate enrollment or rollback live endpoint artifacts. |

## Sources and research provenance

Research backing the three local policy rows is recorded in `state/CLAIMS.csv` (C-0014, C-0015,
C-0017, WS2-WPJ-005) and in the ADMX crosswalk in this repository. The exact MDM and Workplace Join
mappings were inspected in `vendor/admx/staging_MDM.admx.txt` and
`vendor/admx/staging_WorkplaceJoin.admx.txt` on 2026-12-14 (`VERIFIED-LOCAL`, not a claim about runtime
behavior or the corpus's vendor authenticity). Microsoft Learn sources opened this session support
the exact policy names/paths and their documented scope; the limits above are retained. Network
containment remains a deliberate non-goal because shared endpoints and bypasses make generic blocking
unsafe. URLs and supporting excerpts live in `state/CLAIMS.csv`.

## Tier B first-boot payload and UEFI NVRAM sources (added 2026-12-15)

Research backing the first-boot emission (`New-WimServicerFirstBootPayload` in
`WIM-Servicer-0.1.0.ps1`) and the payload's NVRAM step. Claim IDs live in `state/CLAIMS.csv`.

| Source title | Publisher | URL | Published / accessed | Exact claim used | Implementation location | Tests | Evidence label | Residual gaps |
|---|---|---|---|---|---|---|---|---|
| Is it possible to get a list of UEFI variables in Windows? (+ UEFIv2 module, phnt headers) | Stack Overflow / PowerShell Gallery / winsiderss phnt (third-party) | https://stackoverflow.com/questions/79524250/is-it-possible-to-get-a-list-of-uefi-variables-in-windows | accessed 2026-12-15 | Undocumented `NtEnumerateSystemEnvironmentValuesEx(InformationClass, Buffer, BufferLength)` (plural `ValuesEx`; prompt text names singular `NtEnumerateSystemEnvironmentValueEx`), InformationClass=1, VARIABLE_NAME_AND_VALUE records; null-buffer sizing call; SeSystemEnvironmentPrivilege required (claim NVRAM-ENUM-NT-001) | payload `Get-NvramEnumeration` (primary path) | `test_first_boot_payload.py` (marker), `FirstBootPayload.Tests.ps1` (green on Windows CI synthetic fixture) | SOURCED-THIRD-PARTY | Undocumented API; runtime semantics UNEXECUTED against real UEFI firmware; fallback to curated probes + `bcdedit /enum firmware` always available; absence claimed only when enumeration or per-name probe resolves |
| Remove a Windows Autopilot device association | Microsoft Learn | https://learn.microsoft.com/en-us/autopilot/device-preparation/device-association/remove-association | 2026-09-11 / 2026-12-15 | UEFI namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` holds `DeviceLinkId`, `DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc`; clearing all four removes local tenant affinity; server-side records unchanged (claim NVRAM-DEVICELINK-002) | payload `Get-NvramClassification` / `Invoke-NvramCleanupStep` | `test_first_boot_payload.py` classification markers | SOURCED | Endpoint-resident (never in image bytes); Tier B W2 only; MDM may re-associate while enrolled; deletion only after dump + readback proof |
| mu_feature_dfci discussion #125 + DfciPkg `DfciPkg.dec` + PlatformIntegrationOverview | Microsoft GitHub (Project Mu) | https://github.com/microsoft/mu_feature_dfci/blob/main/DfciPkg/DfciPkg.dec | accessed 2026-12-15 | DFCI namespace GUIDs verified directly from `DfciPkg.dec` (lines 115/120/125/170): `{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01} UEFISettingsCurrent/DfciSettingsCurrent`, `{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B} DfciPermissionCurrent` (fixes prior 13-hex-digit typo `...9994B`), `{DE6A8726-05DF-43CE-B600-92BD5D286CFD} DfciIdentityCurrent`, `{4123A1A9-6F50-4B58-9C3D-56FC24C6C89E} DfciDeviceIdentifier` (claims `NVRAM-DFCI-VARS-003`, superseded by `NVRAM-DFCI-VARS-006`) | payload `Get-NvramClassification` & curated probe list | `test_first_boot_payload.py` classification & GUID `[8,4,4,4,12]` validator | SOURCED | Per-vendor GUID sets beyond these four exact namespaces stay `'unknown'` (no wildcard `DFCI_*` deletion); firmware may lock DFCI writes (`Blocked` with exact error) |
| Add a Custom Script to Windows Setup | Microsoft Learn | https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup | 2021-10-05 / 2026-12-15 | `SetupComplete.cmd` runs as SYSTEM after setup and before the logon screen; exit codes are not verified; disabled on OEM-keyed images except Enterprise/Server; must not reboot from within (claim SETUPCOMPLETE-RUNTIME-004) | emission chain builder + payload report `limitations` | FirstBootPayload.Tests.ps1 chain tests (UNEXECUTED locally); `test_first_boot_payload.py` `exit /b 0` contract | SOURCED | Target edition applicability is gate:human; chain ends in unconditional `exit /b 0`; W3/specialize staging recorded DeferredBlocked |
| Zero-length `SetFirmwareEnvironmentVariableEx` delete convention | Community (Stack Overflow corroboration; no primary Microsoft doc located) | https://stackoverflow.com/questions/43672933/how-to-delete-uefi-variable | accessed 2026-12-15 | Zero-length set with null buffer deletes a variable (claim NVRAM-DELETE-ZERO-005) | payload `Remove-NvramVariableEntry` | `test_first_boot_payload.py` `deleted-verified` + ERROR_* name contracts | UNVERIFIED (community-consistent) | Ships only because the governing operator prompt §13 mandates this mechanism; success reported only after readback returns ERROR_ENVVAR_NOT_FOUND; failures recorded verbatim; dump-before-delete mandatory; recheck_by 2027-03-15 |
