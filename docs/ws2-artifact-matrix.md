# WS2 artifact-category matrix (mounted-image-only; live path retired)

> **STATUS: CODE-AUDITED, NOT RUNTIME-VERIFIED.** WS2 is restricted to an already-mounted
> Windows image (`-ImageRoot`). The former live-endpoint parameter set, dispatcher, orchestrator,
> and live inventory/apply helpers have been removed from the canonical script. This matrix documents
> bounded offline surfaces only; it does not claim runtime coverage.

Offline Inventory is read-only. Artifacts are image observations, not linked to an active incident
enrollment. No enrollment selection, incident-identifier input, live endpoint write, or artifact
deletion is supported. WS1 persistence inventory remains finite and read-only.

| # | Category / locator of interest | Mounted-image handling | Live endpoint handling | Limits / action boundary |
|---|---|---|---|---|
| 1 | Entra join / registration (`dsregcmd /status`) | No `dsregcmd`; offline SOFTWARE metadata is not interpreted as current join state. | Not implemented. | Cannot establish current join state, tenant registration, or device association. |
| 2 | MDM enrollment (`SOFTWARE\Microsoft\Enrollments\{GUID}`) | `Get-OfflineEnrollmentInventory` reports bounded presence/count metadata only; no deletion. | Not implemented. | No active enrollment linkage or incident selection can be inferred offline. |
| 3 | OMADM accounts (`...\Provisioning\OMADM\Accounts\{GUID}`) | No separately attributed cleanup; generic offline registry surfaces remain read-only. | Not implemented. | No account removal; unknown state retained. |
| 4 | Enrollment scheduled tasks (`EnterpriseMgmt`) | `Get-OfflineScheduledTaskInventory` inspects task files read-only. | Not implemented. | Does not establish task registration or safely unregister/re-register tasks. |
| 5 | MDM device certificates (`LocalMachine\My`) | `Get-OfflineCertificateInventory` reports bounded offline store metadata only. | Not implemented. | No trust/linkage assessment, private-key export, or certificate removal. |
| 6 | Root/intermediate CAs (`Root`, `CA`) | Limited offline certificate-store metadata only. | Not implemented. | Cannot prove a CA is malicious/enrollment-delivered; no trust removal. |
| 7 | Management agent / IME (services and files) | Generic offline service/file metadata only; no verified IME-specific attribution. | Not implemented. | No service stop, disable, or agent removal. |
| 8 | Pushed policies (`PolicyManager\Providers\{GUID}`) | Offline registry metadata may be observed; no provider-attributed cleanup. | Not implemented. | Cannot prove which tenant delivered a value or remove tattooed policy state. |
| 9 | Per-user WAM / Workplace Join and token-broker caches | `Get-OfflineTokenBrokerInventory` reports presence/count metadata only for `TokenBroker\Cache\*.tbres`, `OneAuth`, `IdentityCache` and `Microsoft.AAD.BrokerPlugin_*` package folders plus the machine `systemprofile\...\CloudAPCache` (profile IDs redacted; claim `TOKENBROKER-PATH-001`); token files are never opened, read, hashed or copied. | Not implemented. | Cannot select an incident user or inspect token contents; presence does not prove token validity, recency or account linkage; missing/limit is not clean. |
| 10 | Provisioning packages (`Windows\Provisioning\Packages\*.ppkg` and `ProgramData\Microsoft\Provisioning`) | `Get-OfflineProvisioningPackageInventory` reports immediate metadata-only package entries with redacted names; `Get-OfflineProgramDataProvisioningInventory` extends the same metadata-only contract to the conventional ProgramData root (INFERRED path) with one bounded subdirectory level; no content read; no deletion; attribution unknown. | Not implemented. | Package presence does not prove enrollment linkage or behavior; the ProgramData path is conventional, not a target-build contract; missing/limit is not clean. |
| 11 | Device-management / AAD / provisioning / device-preparation event logs | `Get-OfflineEventLogInventory` reports file presence/size/mtime for five documented `winevt\Logs` channels (Learn ESP troubleshooting names; claim `EVENTLOG-PATH-001`); channels are never opened, parsed, exported or copied. | Not implemented. | Event-channel names beyond the researched five and runtime event contents cannot be validated offline; an absent file is not proof a channel is disabled or empty. |
| 12 | Re-enrollment policy values | Three researched machine-policy values may be applied to mounted SOFTWARE after plan/hash/authorization/recovery gates. | Not implemented. | Local policy presence does not guarantee enrollment prevention; user/domain/provisioning/online paths remain. |

**Interpretation:** this matrix is a source-scope inventory, not a claim that image metadata is
complete or behaviorally equivalent to a live endpoint. The only WS2 writes are the three sourced
local Policies values also used by WS1; generic artifact removal remains prohibited. See the phase
mapping below for shared helpers and offline limitations.

## IR boundaries (mandatory)

- This is **not** a complete APT response. Preserve evidence first; suspected nation-state compromise
  defaults to professional IR escalation and reimaging from trusted media.
- Never contact, authenticate to, probe, or modify tenant/attacker infrastructure.
- Offline inventory is bounded and cannot establish current endpoint state or prove a finding.
- Never delete `MS-Organization-Access` certificates or unrelated accounts/configuration.

## WS2 mounted-image-only (WHIM) remediation model, live path retired

The correction point for WS2 is the **Windows image already mounted by WS1**, not a live endpoint.
The `LiveRemediation` parameter set, dispatcher, orchestrator, and compatibility wrapper route have
been retired. `Invoke-WS2OfflineRemediation` is the only supported WS2 adapter. It performs bounded
file/hive inventory and image-applicable configuration work; it does not fabricate live state.

### Phase mapping and limits

| WS2 phase | Live-machine path | Mounted-image path | Shared logic / convergence | What cannot be done offline |
|---|---|---|---|---|
| Inventory | Not implemented; live endpoint execution retired. | Read-only `Get-Offline*Inventory` of the mounted file tree and loaded SYSTEM/SOFTWARE hives; optional JSON report plus digest. | Reuses WS1's offline inventory and hive readers; no incident-selection semantics. | Current join/tenant state, tokens/WAM, current user, running services, event logs, or live policy state. |
| Plan | Not implemented. | Hash-bound, image-root-bound configuration plan containing only curated policy rows; no incident identifiers or enrollment selection. | Same `Get-WS2ReEnrollmentPolicyRows` catalogue, evidence labels, and offline inventory hash. | Linkage of artifacts to an active live enrollment or plan of local endpoint removal. |
| Risk gate | Not implemented. | `Get-WS2OfflineRiskGateSummary` checks/records an operator acknowledgment of an independent image recovery source, mount/hive cleanup, and commit/discard recovery. | Shared general refusal mechanics only; live sign-in risk is not reused. | Sign-in, account lockout, management, BitLocker escrow, network/VPN, and EDR risk. |
| Apply | Not implemented. | Requires reviewed `-PlanPath` + matching `-PlanHash`, matching current offline inventory, explicit offline policy authorizations, recovery-source gate, `ShouldProcess`, and writes only the three allowlisted values. Artifact deletion is refused/not implemented. | Same policy row helper and offline add/readback validators as WS1. | Unenrollment, join leave, tenant-side changes, incident-specific artifact removal, runtime behaviors. |
| Re-enrollment reduction | Not implemented. | Writes `AutoEnrollMDM=0`, `DisableRegistration=1`, and `BlockAADWorkplaceJoin=1` only to the mounted SOFTWARE hive. | Same three sourced Policies rows as WS1; subset of WS1 AntiMDM catalogue. | Guaranteed enrollment prevention or control over user, domain, provisioning, firmware, or online tenant workflows. |
| Verify | Not implemented. | Rereads the three values from the mounted SOFTWARE hive and reports pass/fail; hives are unloaded in `finally`. | `Test-OfflinePolicyValue` and same row definitions as Apply. | Runtime effectiveness, boot/OOBE behavior, or server-side state. |
| Rollback | Not implemented. | Discard the mount or restore the verified WS1 working copy; no live artifact rollback is claimed. | WS1 image recovery path. | Recreating server-side enrollment or undoing runtime actions that have not occurred. |

### The three sourced Policies values (the only offline writes)

All three are real Microsoft **machine** policy values (`class="Machine"` in the Windows ADMX),
written under `HKLM\SOFTWARE\Policies\...` in the mounted hive, identical path/type/data to the live
reduction, so the image receives the same researched local baseline that is valid before first boot.

| Value | Path | Data | Evidence |
|---|---|---|---|
| `AutoEnrollMDM` | `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM` | `REG_DWORD 0` | ADMX `MDM.admx` policy `MDM_JoinMDM_DisplayName` (valueName `AutoEnrollMDM`); Microsoft Learn "Enroll a Windows 10 device automatically using Group Policy" (GPO = automatic MDM enrollment using default Entra credentials). `SOURCED` (C-0014). |
| `DisableRegistration` | `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM` | `REG_DWORD 1` | ADMX `MDM.admx` policy `MDM_MDM_DisplayName` (valueName `DisableRegistration`); Microsoft Learn "Mobile device enrollment": "Corresponding registry key: HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM\DisableRegistration (REG_DWORD)." `SOURCED` (C-0015, WS1-ADMX-EXACT-MAPPING-001). |
| `BlockAADWorkplaceJoin` | `SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin` | `REG_DWORD 1` | Microsoft Learn "Device identity and desktop virtualization": set `HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin: "BlockAADWorkplaceJoin"=dword:00000001` (Windows 10 1803+); Microsoft Entra FAQ (WS2-WPJ-005, C-0017). `SOURCED`. |

ADMX contract verified locally by inspecting `vendor/admx/staging_MDM.admx.txt` (defines
`AutoEnrollMDM`, `DisableRegistration`) and `vendor/admx/staging_WorkplaceJoin.admx.txt` (defines
`autoWorkplaceJoin` only) on 2026-12-14 (`VERIFIED-LOCAL`; package authenticity is operator-asserted
per WS1-ADMX-EXACT-MAPPING-001). Re-inspection on 2026-12-15 confirmed `BlockAADWorkplaceJoin`
appears in none of the 236 vendored files; its evidence is the Entra FAQ claims, recorded as
`WS2-OFFLINE-ADMX-001-CORR`. Full corpus inventory: `docs/vendor-admx-inventory.md`.

### What the mounted-image path cannot do (must not be simulated)

- Establish or read current join state, tenant registration, or Entra/Workplace Join status (no `dsregcmd`, no live token/WAM content).
- Enroll, unenroll, leave, or contact any tenant/attacker infrastructure.
- Remove provisioning packages, enrollment leftovers, certificates, tasks, services, or persistence findings (always `Blocked`; rollback is image-level only).
- Guarantee future non-enrollment: a tenant, user, provisioning package, domain GPO, firmware, or online workflow can still enable registration later.
- Prove runtime/OOBE behavior from offline byte presence.

### Honesty boundaries

The image receives the same researched *local policy baseline* as WS1 before first boot. This is **not**
identical runtime state, **not** server-side enrollment removal, and **not** guaranteed future-enrollment
prevention. Every claim is labeled; Windows runtime (R7) remains a human gate.

## UEFI NVRAM enrollment artifacts (Tier B, window W2, added 2026-12-15)

NVRAM lives on the endpoint, not in the image bytes; only the removal action is baked into the
image as first-boot payload (`WimServicer-FirstBoot.ps1`, emitted from the in-file here-string).
Absence is provable only when enumeration succeeds or a per-name probe resolves; otherwise it is
`blocked(unfalsifiable-by-available-artifacts)`.

| # | Category / locator | Tier / window | Offline (mounted-image) handling | First-boot handling | Provability of absence | Action boundary |
|---|---|---|---|---|---|---|
| 13 | Autopilot device-association tenant affinity: UEFI `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` → `DeviceLinkId`, `DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc` (SOURCED NVRAM-DEVICELINK-002) | B / W2 (SetupComplete) | Not present in image bytes; inventoried only via payload at first boot | Dump-before-delete to `ProgramData\WimServicer\Nvram\<runid>.json` + `.bin`, then delete under default `EnrollmentOnly` mode; success only after readback returns `ERROR_ENVVAR_NOT_FOUND`; restore via `-RestoreNvram` | Provable per variable when enumeration/probe resolves at runtime | Never touches TPM, server-side association records, or Intune device lists; firmware-locked variables recorded Blocked with exact error; classification default is `keep` for everything else |
| 14 | DFCI management variables (`UEFISettingsCurrent`, `DfciSettingsCurrent`, `DfciPermissionCurrent`, `DfciIdentityCurrent`, `DfciDeviceIdentifier`, SOURCED-THIRD-PARTY NVRAM-DFCI-VARS-003) | B / W2 (SetupComplete) | Not present in image bytes | Same dump-before-delete flow; classified `enrollment-candidate`; deleted only in `EnrollmentOnly`/`Aggressive` modes after dump | Provable per variable when enumeration/probe resolves | Per-vendor GUID sets beyond the researched table stay `unknown` (retained); `Aggressive` also covers secure-boot-class variables only with operator ack at emission; boot-critical variables (`BootOrder`, `Boot####`, …) are never deleted by default |
| 15 | First-boot staging surface: `\Windows\Setup\Scripts\SetupComplete.cmd` + `\Windows\Setup\Scripts\WimServicer\*` | B / W2 | Written into the mounted image by `New-WimServicerFirstBootPayload` (ShouldProcess-gated; `-WhatIf` writes nothing) | Chain preserves any pre-existing script as `SetupComplete.cmd.oem.<sha256-12>` and ends in unconditional `exit /b 0`; payload is idempotent via `ProgramData\WimServicer\state.json` | Emission-time: byte-stability + PS 5.1 parse (`FirstBootPayload.Tests.ps1`, green on Windows CI synthetic fixture; real boot is R7) | W3 first-logon task is opt-in (`-StageFirstLogonTask`, `OFFLINE-TASK-REGISTRATION-UNVERIFIED`); specialize `RunSynchronous` is staged via validated create-or-merge of `\Windows\Panther\unattend.xml` (`StagedSpecialize`/`AlreadyStaged`, `DeferredBlocked` with no write when the existing answer file cannot be validated; claim `RUNSYNC-ADK-001`); payload never embeds device IDs, UPNs or enrollment IDs |

> **API name note (Section 5):** Prompt text names `NtEnumerateSystemEnvironmentValueEx` (singular); the researched undocumented `ntdll.dll` export implemented in the payload is **`NtEnumerateSystemEnvironmentValuesEx`** (plural `ValuesEx`, `SOURCED-THIRD-PARTY` claim `NVRAM-ENUM-NT-001`), gated behind a curated candidate-list + `bcdedit /enum firmware` fallback.

## Target end-state matrix (Section 10)

Every row covers **local state / local triggers only** across **Tier A** (direct offline
mutation/inspection, window W1), **Tier B** (deferred first-boot payload, windows W2/W3), and
**Tier C** (not possible safely offline or requires tenant/firmware action; guarded refusal).
Server-side enrollment records, tenant
device objects, and hardware-attested state are never modified or claimed. Offline servicing
may disable specific local triggers and inspect bounded local residue; it cannot guarantee that
a device will never register, join, or enroll when a tenant, user, provisioning package, domain
policy, firmware, or online workflow later enables it.

| Residual class | Offline locator(s) | Tier | Window | Provability of absence | Covered / uncovered & resulting claim |
|---|---|---|---|---|---|
| Device join identity | `SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD\*` (`TenantId`, `DeviceId`, `IdpDomain`, `JoinType`), `WorkplaceJoin\*`, `SYSTEM\<CS>\Control\CloudDomainJoin\JoinInfo\*` | A (inspect/shape signal) / B (live leave) / C (tenant object) | W1 / W2 | Offline key presence/count provable when hive readable; live join/token state unprovable offline | **Partially covered:** shape classifier checks key presence without reading/emitting identifiers; no deletion without reviewed linkage/authorization; tenant-side object **uncovered**. |
| MDM state | `SOFTWARE\Microsoft\Enrollments\*` (`EnrollmentState`, `ProviderID`, `UPN`, `EnrollmentType`), `Enrollments\Overridden`, `Enrollments\Status`, `Provisioning\OMADM\Accounts\*`, `PolicyManager\current\device\*`, `Windows\CurrentVersion\MDM` | A (policy & metadata) / C (server-side record) | W1 | `Enrollments` subkey presence/count provable when readable (names redacted); provider linkage **not** proven offline | **Partially covered:** `Get-OfflineEnrollmentInventory` reads presence/count; `AutoEnrollMDM=0` and `DisableRegistration=1` written under `Policies`; cleanup/deletion **uncovered** (`Blocked`). |
| Autopilot (classic + device preparation local state) | `SOFTWARE\Microsoft\Provisioning\AutopilotSettings\*` (`CloudAssignedTenantId`, `CloudAssignedDomainName`, `CloudAssignedOobeConfig`, `CloudAssignedDeviceName`, `CloudAssignedMdmId`; APv2 marker value `AutopilotDevicePrepHint`), `SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking\*` (Device, ESPTrackingInfo, user SID, DevicePreparation, Setup), `SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot\*`, `Windows\Provisioning\Autopilot`, `ProgramData\Microsoft\Provisioning` | A (inspect/presence) / C (tenant assignment & registration) | W1 | Key/file presence provable on readable mounted image; subkey names and value data deliberately not emitted (user-SID / tenant-identifier risk); tenant Autopilot assignment and service-side registration **unprovable** offline | **Covered for inventory:** `Get-OfflineAutopilotInventory` records presence/count for the three researched keys plus APv2 hint value-name presence, and all four feed the shape classifier (`autopilot-settings-subkeys-present`, `autopilot-esp-tracking-present`, `autopilot-diagnostics-present`, `autopilot-tsm-present`); classic/v2/device-preparation service-side records and tenant assignment remain **uncovered** (Tier C, claims APDP-LOCAL-ARTIFACTS-010, APDP-LOCAL-THIRD-PARTY-011). |
| Autopilot device preparation device association (UEFI Device Link) | endpoint UEFI namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}`: `DeviceLinkId`, `DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc` | B (endpoint NVRAM; never present in image bytes) | W2 | Presence/absence provable only by endpoint enumeration at runtime (undocumented `NtEnumerateSystemEnvironmentValuesEx` class 2 or curated per-name probes); otherwise `blocked(unfalsifiable-by-available-artifacts)` | **Covered for action:** all four classified `enrollment-candidate`, contents dumped to per-variable `.bin` + hashed JSON before any delete, removed at `EnrollmentOnly` with readback proof, restorable via `-RestoreNvram` (claims NVRAM-DEVICELINK-002, APDP-ASSOC-PERSIST-009); affinity persists across reset/reinstall; Intune record deletion and MDM unenrollment are Tier C; a still-enrolled MDM provider can re-associate. |
| Enterprise resource tracking | `SOFTWARE\Microsoft\EnterpriseResourceManager\Tracked` | A (inspect) / C (server-side) | W1 | Only when hive readable; linkage requires authorized review | **Uncovered for mutation:** retained; documented here for completeness. |
| Tasks & TaskCache | `Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt\*`, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`, `Schedule\TaskCache\Tasks\{GUID}`, plus the built-in `Automatic-Device-Join` task file under `Workplace Join` | A (XML read/edit; W3 opt-in XML placement) / B (runtime registration) | W1 / W3 | XML presence provable offline; `TaskCache` effective registration unprovable until boot | **Partially covered:** `EnterpriseMgmt` XML inventoried read-only (feeds shape classifier), still no task deletion; `Automatic-Device-Join` gets the built-in disable (`Settings/Enabled=false`, backup beside evidence, default-on behind `-SkipAntiMDM`, claims C-0019/C-0020) with runtime non-execution deferred to R7; W3 task placement labeled `OFFLINE-TASK-REGISTRATION-UNVERIFIED`. |
| Certificates & machine keys | Offline `SystemCertificates` (`MY`/`ROOT`/`CA`/`TrustedPeople`), `ProgramData\Microsoft\Crypto\RSA\MachineKeys` and `...\Keys` | A (store metadata) / C (CA trust proof & private-key rotation) | W1 | Store subkey count provable when readable; key-container ACL linkage not automated | **Partially covered:** metadata-only store inventory; enrollment-delivered roots flagged as TLS-interception risk for human review; no private-key export, no certificate or `MachineKeys` deletion; untrusted-root removal remains `Blocked`/human-reviewed. |
| Management agents | IME binaries/data, tenant EDR/onboarding artifacts | A (read-only metadata) / B (service state) / C (server-side) | W1 / W2 | Bounded file/service metadata only | **Uncovered for mutation:** no agent/service removal or disablement (`Blocked` without reviewed linkage). |
| Network residue (Wi-Fi/VPN/proxy/firewall) | `ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\*\*.xml`, `NetworkList\Profiles`, `ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk`, `Ras` keys, machine WinINet/WinHTTP proxy values, `SYSTEM\<CS>\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` | A (offline read/firewall registry path exists; no auto block list) / B (BFE reload at boot) | W1 / W2 | Offline file/key presence provable when readable; effective runtime rule precedence requires running OS | **Inventory / deliberate non-goal for blocking:** read-only `Get-OfflineFirewallRuleInventory` exists; no generic multi-tenant block list written; any future firewall write requires export/backup and semantic diff. |
| Policy tattoo & security baselines | `PolicyManager\current\device\*`, Defender exclusions/ASR, update rings, LAPS, WHfB, BitLocker escrow state, WDAC/AppLocker | A (catalogue policy writes only) / C (escrow rotation & server-side policy) | W1 | Presence of inspected hive values provable; runtime precedence/enforcement unprovable offline | **Partially covered:** 159-row catalogue writes researched defaults; BitLocker recovery escrow rotation, WDAC/AppLocker, Defender exclusions, LAPS, and WHfB tattooing **uncovered** (never silently cleared). |
| WMI repository | `Windows\System32\wbem\Repository\*` | A (opt-in destructive offline delete, NOT enabled) / B (first-boot rebuild) | W1 / W2 | File presence provable offline; rebuild completeness unprovable until boot | **Deliberately not modified:** deleting `wbem\Repository\*` drops third-party registrations; never executed by default. |
| Services | `SYSTEM\<CS>\Services\<name>\Start` | A (read-only inventory; non-boot-critical write requires explicit plan) | W1 | Start value readable offline; runtime state unprovable offline | **Read-only:** `Get-OfflineServiceInventory` inspects metadata; no service Start mutation or stop/disable performed. |
| Token metadata (WAM) | Per-user WAM/token-broker cache locations (build-dependent) | B / C | W2 / W3 | Unprovable without user profile hive/build research | **Uncovered:** token contents are never read, exported, or parsed. |
| Accounts & provisioning packages | Local admin/groups, work/school accounts, `Windows\Provisioning\Packages\*.ppkg`, `ProgramData\Microsoft\Provisioning` | A (bounded metadata) / C (user/domain authority) | W1 | Immediate `.ppkg` presence provable (redacted); contents/attribution unprovable | **Read-only:** `.ppkg` names redacted, contents never read, never deleted; account changes require explicit human authorization. |
| Event logs | DeviceManagement and AAD operational channels (names must be verified on exact target build) | B / C (runtime only) | W3 | Unprovable offline (no EVTX parser) | **Uncovered offline:** deferred to R7 build-specific channel enumeration. |

**Required conclusion:** offline servicing disables specific researched local triggers (`AutoEnrollMDM=0`, `DisableRegistration=1`, `BlockAADWorkplaceJoin=1`, plus opt-in unverified WPBT value) and classifies `golden` vs `captured` image indicators read-only. It does **not** guarantee future non-enrollment, remove server-side enrollment, or replace professional IR escalation and reimaging from trusted media.

## Network containment (Section 16)

Offline servicing does **not** emit or apply a generic endpoint block list for shared Microsoft multi-tenant endpoints (`login.microsoftonline.com`, Graph, WNS, Windows Update, CRL/OCSP, or equivalent). Those endpoints serve tenant-agnostic authentication, revocation, patching, and core OS functions; blocking them broadly causes breakages without guaranteeing containment.

| Mechanism / surface | Tier | Window | Status & limits |
|---|---|---|---|
| Offline Windows Firewall registry (`SYSTEM\<CS>\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` using `v2.30\|` rule strings; profiles `StandardProfile`, `DomainProfile`, `PublicProfile`) | A (inspect and opt-in write) / B (BFE reload) | W1 / W2 | Read-only inventory by default (`Get-OfflineFirewallRuleInventory`); with `-EgressBlockListPath` the validated plan writes run-tagged outbound `Block` values (`Add-OfflineEgressBlockRule`) after a full pre-write snapshot (`egress-firewall-prestate-<runid>.json`), then rereads each value. No default rules, no hostname or CIDR targets, no generic or multi-tenant block list. Windows Filtering Platform / Base Filtering Engine (`BFE`) reloads registry rules at boot; string parsing and explicit-block precedence must be validated on the exact target build (R7, claims C-0021/C-0022). |
| Per-program / per-service scoping | A / B | W1 / W2 | Preferred over shared-endpoint FQDN/IP blocks when containment is explicitly authorized on a dedicated IR image; requires confirmed binary path/service identity on the target build (not assumed). |
| Machine proxy layers (`WinHTTP` vs `WinINet` vs per-user proxy) | A (inspect) / C (effective routing) | W1 / W3 | Proxy settings are separate across `WinHTTP`, `WinINet`, and per-user contexts; offline proxy values never provide complete network containment and are **never** mutated silently. |
| Bypass channels | C (uncontained) | W2 / W3 | **DoH** (DNS-over-HTTPS), **hardcoded-IP** connections, non-HTTP/TLS sockets, QUIC, and alternate DNS resolvers bypass HTTP-proxy or hostname-based containment. |
| Required backup / rollback contract before any firewall write | A | W1 | Now implemented for the opt-in path: the whole `FirewallRules` key is snapshotted to `egress-firewall-prestate-<runid>.json` (or into `ws2-offline-apply.json` under `egress_prestate`) before the first write, the added value names are recorded for semantic diff and deletion, and rollback is those deletions plus the mount discard / working-copy restore. Unrelated existing values are never modified. |
