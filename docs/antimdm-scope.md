# Anti-MDM policy scope and evidence

**Reviewed:** 2026-12-14<br>
**Target context:** offline Windows 11 IoT Enterprise LTSC 2024 image servicing; the script does not validate exact image build, edition, or policy applicability.

## Microsoft-documented Group Policy paths

Microsoft's official Windows 11 24H2 Group Policy Settings Reference workbook lists the machine policy **Enable automatic MDM enrollment using default Azure AD credentials** under **Computer Configuration > Administrative Templates > Windows Components > MDM**. Its registry-information column lists:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!AutoEnrollMDM`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!UseAADCredentialType`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM!MDMApplicationId`

The workbook says enabling the policy creates a task to initiate enrollment, disabling the policy means MDM will be unenrolled, and leaving it unconfigured does not initiate automatic enrollment. This documents the GPO policy and its policy metadata. It does **not** document a direct non-`Policies` registry path.

Microsoft separately documents **Disable MDM Enrollment** at the same MDM GPO location, using `DisableRegistration`; the article says this policy disables enrollment for domain-joined PCs and does not unenroll existing MDM enrollments. This is a distinct setting from `AutoEnrollMDM`.

## Workplace Join and live-policy boundary

The Microsoft Entra FAQ documents `BlockAADWorkplaceJoin=1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin` to prevent additional corporate work accounts on corporate joined devices. The catalogue W1-0146 is `SOURCED` (`C-0017`/`WS2-WPJ-005`) and is default-on; it is not a universal enrollment block. W1-0157 (`autoWorkplaceJoin=0`) is a separate `UNVERIFIED` opt-in: the supplied template establishes an exact legacy mapping but not current behavior or target applicability. The mounted-image `OfflineRemediation` path (and the guarded live reduction helper) writes the three sourced local Policies values with explicit authorization, snapshots and readback; it does not leave a tenant or delete `MS-Organization-Access`.

## Built-in task and Settings-page provisions (added 2026-12-15)

Two further local provisions ship beside those policy rows.

**Automatic-Device-Join task disable (default-on, `-SkipAntiMDM` skips it).** Microsoft Learn documents that the scheduled task under `Task Scheduler Library > Microsoft > Windows > Workplace Join > Automatic-Device-Join` is what reinitiates device registration after a leave (`C-0019`), and the schtasks documentation states that a disabled task cannot run (`C-0020`, corroborated by `SCHED_S_TASK_DISABLED`). The servicer flips exactly the first `Settings/Enabled` element to `false` in the mounted task XML, after copying the original bytes to `Automatic-Device-Join.xml.bak-<hash12>` beside the evidence manifest or log. Readback proves `Enabled=false` bytes plus a reparse; runtime non-execution on the target build is an R7 observation. A missing file is `NotApplicable`, an XML without a `Settings/Enabled` element is `Blocked` rather than a guess, and no evidence directory means `Blocked` with the reason recorded. Community reports of disabled tasks still running exist; the traced Microsoft Q&A case was a re-enablement, so the doubt is noted here rather than buried.

**Settings page hide (opt-in, `-EnableWorkplacePageHide`).** Community answers on Microsoft Q&A list `hide:ms-settings:workplace` for the Access work or school page through the `Settings Page Visibility` policy string under `Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer` (`C-0023`, `SOURCED-THIRD-PARTY`). The token is not first-party documented, so the write happens only when no `SettingsPageVisibility` value exists at all; existing content is never merged or overwritten, and a conflict is recorded as `Conflict` without a write. This is UI-only: it hides the page, it does not disable any enrollment mechanism, and the underlying paths stay covered by the policy rows above.


## Numeric mapping and non-GPO path limits

The 24H2 reference workbook identifies registry value names and policy semantics, but its MDM rows do not state numeric enabled/disabled DWORD data. The operator has explicitly confirmed that all 236 supplied `.admx.txt` files are the official and verified Microsoft Administrative Templates for the Windows 11 September 2026 Update; this corpus provenance is recorded as `CONFIRMED` in claim `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`. We inspected all 236 files. The `staging_MDM.admx.txt` definition declares the machine `AutoEnrollMDM` policy at `Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\MDM`, enabled decimal `1` and disabled decimal `0`; `DisableRegistration` at that key is also enabled `1`/disabled `0`. The source file retains a 2016 Microsoft copyright header. The templates establish these GPO mappings; they do not establish the separate direct non-`Policies` path or target-image applicability. See `LOCAL-MDM-SEP2026-ADMX-SCAN-026` and `LOCAL-MDM-ADMX-COVERAGE-051`.

The exact direct path `Software\\Microsoft\\Windows\\CurrentVersion\\MDM` does not appear in any of the 236 supplied, operator-confirmed official ADMX files. This is a bounded template-corpus finding, not proof that the direct path is unsupported or absent from other Windows components or sources. Do not add it to the servicing catalogue without authoritative exact path/value semantics and target applicability evidence.

The project requirement also names `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM\AutoEnrollMDM = DWORD 0` as a separate direct path. That path is **operator-confirmed scope only**; the Microsoft references opened so far do not establish its supported status, behavior, or applicability. Do not add this path to the servicing catalogue based only on search snippets or third-party mirrors. Round-2 re-verification (2026-12-15, after the operator reset the queue block): the Microsoft Learn pages *Diagnose MDM enrollment failures* and *Troubleshooting Windows 10 Group Policy-based auto-enrollment in Intune* were opened in full and neither names an `AutoEnrollMDM` registry path of any kind; the full `MDM.admx` XML was opened via the `mxk/windows-secure-group-policy` mirror and contains only the two Policies-key policies with `clientExtension {7909AD9E-09EE-4247-BAB9-7029D5F0A278}` on `MDM_JoinMDM_DisplayName`; Settings Catalog and value-semantics searches surfaced no direct-path contract. The direct path therefore remains operator-confirmed scope only, unimplementable until exact path/value/applicability evidence exists (claims `MS-MDM-DIRECTPATH-R2-056` through `MS-MDM-SETTINGS-CATALOG-R2-060`).

The official 24H2 ADMX MSI was listed by Microsoft Download Center but could not be opened through the page-fetch tool (HTTP 500). The official workbook itself was fetched and inspected. See `state/CLAIMS.csv` for URLs and claim limits.

## Four-value-name detection and element-write reconciliation (added 2026-12-15)

The QuickNote endpoint-scope pass extended the MDM path from two written values to four *detected*
value names. `Get-OfflineMdmPolicyValueInventory` reads the machine `Policies\Microsoft\Windows\CurrentVersion\MDM` key once and emits a 0/1 `Present` flag for each of `AutoEnrollMDM`, `DisableRegistration`, `UseAADCredentialType`, and `MDMApplicationId` (WS1 status-log block and the WS2 inventory bundle surface the records; claim `QN-MDM-ELEMENTS-075`, VERIFIED-LOCAL against the vendored `staging_MDM.admx.txt` bytes).

Recorded reconciliation: the two element names are **detection-only, never written**. The vendored JoinMDM definition shows `UseAADCredentialType` (enum 1/2) and `MDMApplicationId` (optional text) as elements that exist only in the policy's *enabled* state; there is no documented independent disable value, so the disable state remains `AutoEnrollMDM=0` (W1-0080) with `DisableRegistration=1` (W1-0081). Writing element values alongside a disabled policy would fabricate a GPO state the templates do not define, and no default-on or opt-in data value can be sourced for them. The probe reads names only: element data - including any `MDMApplicationId` text - never enters the record, and nothing under this path is written or removed by the probe.

## Enrollment diagnostics and stale enrollment metadata

Microsoft's MDM enrollment troubleshooting guide says Group Policy auto-enrollment creates a scheduled task under `Microsoft > Windows > EnterpriseMgmt` and identifies stale entries under `HKLM\Software\Microsoft\Enrollments` as a possible reason the task does not start. It notes that enrollment entries are normally removed on unenrollment but may remain, and describes manual key removal as a troubleshooting action. This is endpoint troubleshooting guidance, not evidence for the separate `AutoEnrollMDM` direct path or a supported offline-WIM control. Re-opened in full on 2026-12-15 (round-2): the page still describes only the GPO-policy-to-task flow and Enrollments leftovers, with no registry path for `AutoEnrollMDM` named anywhere in the text (claim `MS-MDM-LEARN-DIAGNOSE-R2-058`). The servicing inventory must remain read-only; do not turn the troubleshooting procedure into automatic cleanup. The 2026-12-15 endpoint-scope pass added `Get-OfflineEnrollmentStateInventory`: it reads `EnrollmentState`/`ProviderID` per entry only to compute aggregate counts (`EnrollmentState1Count`, `MsDmServerCount` for `MS DM Server`, `OtherProviderCount`, `DetectionStatus` Complete/Partial/Unavailable) and emits no entry names, identity values, or provider text (claim `QN-ENROLLMENT-DETECT-071`). Detection is not cleanup: manual key removal stays an operator/endpoint procedure, and partial detection is never reported as clean.

## Windows Autopilot and device preparation boundary

Microsoft documents classic Windows Autopilot as requiring service-side registration: a device hardware identity is uploaded and associated with the tenant, and registration creates a Microsoft Entra object used to identify the device before sign-in. Microsoft distinguishes Windows Autopilot device preparation: it does not require Windows Autopilot device registration, supports Microsoft Entra join (not hybrid join), and depends on tenant-side policy/configuration and internet-based services. Device preparation also permits tenant association before enrollment. These are distinct provisioning paths; absence of classic Autopilot registration alone does not establish that device preparation or other enrollment methods are unavailable.

An offline WIM registry edit cannot be treated as deregistration, deletion of a tenant/device object, removal of a tenant association, or a universal enrollment block. The opened Microsoft sources do not identify an offline registry control that disables either service-side Autopilot registration or device preparation. Do not add such a write or claim those effects without a supported, authoritative contract. See `state/CLAIMS.csv` claims `MS-AUTOPILOT-REG-018` and `MS-AUTOPILOT-PREP-019` for source scope and limits.

Terminology note: the operator directive's "Autopilot v2" is treated as Windows Autopilot
device preparation and its device-association feature (INFERRED mapping; community and IME
research call this mode APv2). Device association stores tenant affinity in the Device Link
UEFI namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` — exactly `DeviceLinkId`,
`DeviceLinkJwtCompressed`, `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc` — and
Microsoft documents that the affinity persists across a Windows reset, OS reinstallation,
and removal of enrollment; an associated device then runs device preparation in preference
to classic Autopilot registration; clearing the four variables removes only the local
association (no TPM reset, no unenrollment, no Entra/Intune record deletion), and a device
that remains MDM-enrolled can be re-associated on the provider's next check-in (claim
`APDP-ASSOC-PERSIST-009`). Under **1.0.0 / v8.0.0 `SAFE-03`**, the payload classifies
all four read-only (`DeviceLinkJwtCompressed` is `AuthenticationMaterial` /
`DoNotCollect` and never read as raw bytes) and performs **no** automated NVRAM dump
or deletion; authorized administrative release and Intune device-record deletion stay
Tier C, verified afterwards via `-NvramMode VerifyLifecycle`. Locally, device preparation
records state under `SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking`
(claim `APDP-LOCAL-ARTIFACTS-010`) and under `SOFTWARE\Microsoft\Provisioning\AutopilotSettings`
including the third-party-observed APv2 marker value `AutopilotDevicePrepHint` (claim
`APDP-LOCAL-THIRD-PARTY-011`); `Get-OfflineAutopilotInventory` reads all of these
presence/count only and never emits subkey names or value data.

## Operational boundary

Offline registry writes do not establish that every MDM enrollment route is blocked, that an already enrolled device is unenrolled, or that tenant-side Autopilot or enrollment configuration is changed. The `AutoEnrollMDM` setting is scoped to the documented Group Policy auto-enrollment mechanism. Do not describe it as universal enrollment prevention.

## WPBT evidence boundary (R3 exception)

`DisableWpbtExecution` (under `SYSTEM\ControlSet00N\Control\Session Manager`) is written inline as an opt-in UNVERIFIED value (claim `C-0012`); it is intentionally NOT a catalogue row. The servicing catalogue is a SOFTWARE-hive-only data set (`EXPECTED_HIVE = "SOFTWARE"` in `tests/ws1_catalogue_schema.py`), so a SYSTEM-hive WPBT entry cannot satisfy the rule that every registry setting in code has a matrix row. This is the documented **R3 exception**: the WPBT control is handled separately in code (behind `-EnableUnverifiedWpbtValue`), readback proves only the DWORD's presence, and no firmware/ESP/SPI persistence or previously run payload is remediated. Do not add a WPBT row to the catalogue; document it here instead.

## Remote-management services (opt-in, added 2026-12-15)

`-DisableRemoteManagementServices` (OfflineImage set, default off, included by

## 21st increment: gap-closure additions

- **OOBE unattend answers (`-SetOobeUnattendAnswers`, claim `C-0028`).** Writes the
  documented `oobeSystem` `Microsoft-Windows-Shell-Setup\OOBE` children
  (`HideEULAPage`, `HideOEMRegistrationScreen`, `HideOnlineAccountScreens`,
  `HideWirelessSetupInOOBE` = true, `ProtectYourPC` = 3) into
  `Windows\Panther\unattend.xml`; create-or-merge with backup, validation and hash
  readback; existing values are never overwritten; `HideLocalAccountScreen` is
  Server-only and never written. Local-account creation remains an operator
  `UserAccounts` step; on 25H2+ images where `oobe\bypassnro` is gone the unattend
  answers are the offline path (runtime screens are an R7 observation).
- **EnterpriseMgmt enrollment-task disable (`-DisableEnrollmentTasks`, claim `C-0030`).**
  Presence-guarded per-file `Settings/Enabled=false` under
  `Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt`; per-file backup +
  readback; any `Blocked` file refuses the commit. Learn documents the auto-enroll
  task path; PushLaunch/PushRenewal names are maintainer-corroborated (lead).
- **Read-only Appx/capability inventories (claim `C-0031`).** Every non-WhatIf run logs
  `DISM /Image /Get-ProvisionedAppxPackages` names and `/Get-Capabilities`
  identity/state records. The script never invokes `/Remove-*` or `/Add-*` for either
  (contract-tested). Policy-based inbox-app removal (`RemoveDefaultMicrosoftStorePackages`,
  claim `C-0029`) is a **manual SET** (EDU/ENT 24H2+, Enabled + curated list; the
  default list is empty so Enabled alone removes nothing).
- **Compressed export (`-ExportCompressedCopy`).** Post-commit
  `DISM /Export-Image /Compress:Max /CheckIntegrity` to a sibling `*-compressed.wim`
  with SHA-256; additive only; destination collision refused.
- **User-class exclusion.** The seven CloudContent User-class policies and
  `TurnOffWindowsCopilot` are User scope; the shipped write machinery has no
  default-user `NTUSER.DAT` path, so they are recorded LEAVE in
  [`antimdm-artifact-dossier.md`](antimdm-artifact-dossier.md) rather than written.
- **Dossier.** Every artifact class from the specification enumeration carries a
  REMOVE/DISABLE/SET/LEAVE record in
  [`antimdm-artifact-dossier.md`](antimdm-artifact-dossier.md) (`.json`/`.csv` twins).
`-KitchenSink`) sets `Start = 4` (REG_DWORD) under `SYSTEM\<CS>\Services\<name>`
in the offline SYSTEM hive for exactly five presence-guarded targets. This
follows the **WPBT R3-exception pattern** above: the servicing catalogue is
SOFTWARE-hive-only (`EXPECTED_HIVE = "SOFTWARE"`), so SYSTEM-hive service
`Start` writes live inline in code behind the opt-in switch, with claims in
`state/CLAIMS.csv` and a README/matrix trail instead of a catalogue row. WhatIf
discloses the plan (`Would disable remote management services ...`) and writes
nothing; a default run logs `Remote-management service disable skipped`.

| Service | Role / why in scope | Claim | Absent on image | Impact when disabled |
|---|---|---|---|---|
| `WinRM` | WS-Management/PowerShell remoting listener = remote management | `C-0024` (UNVERIFIED lead) | `NotApplicable` | WinRM clients/RSRP unreachable after reboot; local management unaffected |
| `RemoteRegistry` | remote registry edits | `C-0025` (UNVERIFIED lead) | `NotApplicable` | remote registry access stops; Windows 11 commonly ships it Disabled already |
| `PushToInstall` | Store app push provisioning | `C-0026` (UNVERIFIED lead) | `NotApplicable` | store push provisioning stops; complements the `DisablePushToInstall` policy row |
| `CcmExec` | ConfigMgr/SCCM agent (SMS Agent Host) | `C-0027` (UNVERIFIED lead) | `NotApplicable` (no ConfigMgr client) | ConfigMgr management stops |
| `IntuneManagementExtension` | Intune Win32/agent sidecar | `C-0027` (UNVERIFIED lead) | `NotApplicable` (not enrolled / no IME) | Intune agent management stops |

Evidence and limits:

- CIS Microsoft Windows 11 benchmark mirrors list WinRM/RemoteRegistry/PushToInstall
  as service `Disabled` with `Start REG_DWORD = 4` - **snippets = leads**, the
  full CIS text was not fetched; the claims stay `UNVERIFIED`, which is why the
  switch is opt-in and default-off (spec sections 5/6).
- **Client/server divergence:** Microsoft's server-side service security guidance
  says "do not disable" these services; this targets client images only. The
  divergence is recorded, not silently resolved.
- Boot-critical/never-disable services (`RpcSs`, `HTTP`, `Lanman*`, `wuauserv`,
  `WinDefend`, `BFE`, ...) are excluded by the explicit name list; `TermService`
  (RDP) is out of scope - remote *access*, not management/MDM.
- Behavior claims: readback proves `Start` bytes only; runtime non-start after
  reboot is an R7 observation. A missing key is `NotApplicable` (never an error);
  a non-numeric existing `Start` is recorded `Blocked` (refusal, not overwrite).
- Restore: set each recorded service's `Start` back to its before-value from the
  run log/evidence (offline `reg add ... /t REG_DWORD /d <before>`, or live
  `Set-Service`/`sc config <name> start= ...`), or restore the pre-run image
  backup. WS2 does not implement service writes (tier mapping in
  `docs/ws2-artifact-matrix.md`).

## 23rd increment: MDM platform surfaces (added 2026-12-17)

The directive for this increment was recursive: disable/remove/set every
applicable related Windows surface (apps, tasks, services, values, protocols,
hooks, features) not already addressed within the anti-MDM framing. Research
closed five threads (MicrosoftDocs service table, Microsoft Learn deep-link and
WinDC pages, Microsoft Company Portal docs, the SySS HKCR observation, and the
Patch My PC MMP-C article); the ADMX corpus, DISM optional features and the
protocol surface were re-checked and yielded no additional writable class.
Three opt-in writers shipped; the rest are recorded dispositions.

- **MDM platform services (`-DisableMdmPlatformServices`, claims `C-0035`/
  `C-0036`/`C-0037`).** Presence-guarded `Start = 4` (REG_DWORD) writes under
  `SYSTEM\<CS>\Services\<name>` for exactly three names: `dmwappushservice`,
  `DmEnrollmentSvc`, `dcsvc`. Same R3-exception pattern and mechanics as the
  remote-management list above (explicit name list; boot-critical/never-disable
  names excluded; `NotApplicable`/`Blocked`/`NoChange`/`WriteAttempted`/
  `AppliedOffline`; readback mismatch refuses the commit; WhatIf discloses the
  plan). MicrosoftDocs service guidelines (server table, ms.date 2024-08-22):
  `dmwappushservice` is Manual with recommendation **OK to disable** and the
  comment that the service is required on client devices for Intune, MDM and
  similar management technologies and for Unified Write Filter ("Not needed for
  Server"); `DmEnrollmentSvc` ("Performs Device Enrollment Activities for Device
  Management") is Manual with **No guidance** - so the client-image disable is
  operator-directed with the enrollment/push-sync loss stated, not a Microsoft
  recommendation. `dcsvc` (WinDC engine) is `SOURCED-THIRD-PARTY`: Microsoft
  Learn documents the Declared Configuration dual-enrollment contract but not
  the service name; the name comes from the Patch My PC MMP-C article opened in
  full ("Declared Configuration, powered by the WinDC service (dcsvc)").
  Client divergence and reversion caveats: community reports say Windows may
  revert a disabled `dmwappushservice` to `Manual (Triggered)` (KB4023057-era
  machines) and that sysprep/"Getting Ready" flows may require it - recorded,
  not silently resolved. Restore: set each recorded `Start` back to its
  before-value from the run evidence (offline `reg add ... /t REG_DWORD`, or
  live `sc config <name> start= ...`), or restore the pre-run image backup.
- **Company Portal provisioned-appx removal (`-RemoveCompanyPortalAppx`,
  claims `C-0031`/`C-0038`/`C-0039`).** `DISM /Image
  /Remove-ProvisionedAppxPackage -PackageName:` for `Package Name` prefix
  `Microsoft.CompanyPortal_`. Microsoft Learn documents Company Portal as the
  app through which users enroll with Intune and install company apps on
  Windows (Store assignment, LOB appxbundle, or Autopilot provisioning); the
  exact package-family prefix is community-consistent and stays `UNVERIFIED`,
  which is why the action is opt-in and the contract test pins a single
  invocation inside the gate (no other prefix can match; `/Add-*` and
  `/Remove-Capability` remain never-invoked). Evidence directory required:
  pre-removal snapshot `companyportal-appx-prestate-<runid>.json`, fresh
  `/Get-ProvisionedAppxPackages` readback, any residual package refuses the
  commit. Provisioning record only - per-user registrations in existing
  profiles are untouched; a fresh profile simply no longer gets the app (the
  intended effect). Restore: working copy, or `/Add-ProvisionedAppxPackage`
  from an operator-retained package source.
- **Enrollment deep-link handler (`-DisableEnrollmentUriHandler`, claims
  `C-0040`/`C-0041`).** Microsoft Learn (`mdm-enrollment-of-windows-devices`)
  documents the `ms-device-enrollment:?mode={mode_name}` deep link as a
  supported path into the built-in enrollment app (deep links execute only in
  Internet Explorer or Microsoft Edge). The machine-side registration is
  observed under `HKEY_CLASSES_ROOT\ms-device-enrollment` with default value
  `URL:ms-device-enrollment` (SySS Tech Blog "Abusing MS Office Protos",
  2022-01-31, full article opened; Windows 10 1809), which maps to
  `SOFTWARE\Classes\ms-device-enrollment` in the offline SOFTWARE hive. The
  opt-in walks the key tree with explicit bounds (visited < 512, tree < 256,
  64 values and 64 subkeys per key), snapshots values to
  `enrollment-uri-handler-prestate-<runid>.json`, runs `reg.exe DELETE /f`
  after a GC collect, and proves key absence by readback (`Blocked` refuses
  the commit; an absent key records `NotApplicable` - a manifest-based/AppX
  registration would not appear as a Classes key and is recorded, never
  guessed). Settings- and OOBE-based enrollment paths stay covered by the
  policy rows. Restore: re-create keys/values from the snapshot JSON, or the
  working copy. The snapshot records values only (no security descriptors).
- **WinDC / declared configuration (dossier `AM-072`).** The engine service is
  part of the three-name service list above; the `deviceenroller.exe
  /DeclaredConfigurationRefresh` task under `EnterpriseMgmt` is covered by the
  21st increment's `-DisableEnrollmentTasks`; `LinkedEnrollment` nodes are
  inventoried read-only at WS1 and authorization-gated at WS2. WinDC requires a
  second OMA-DM enrollment that depends on the primary MDM enrollment
  (Microsoft Learn), so a server-side MMP-C enrollment cannot be removed
  locally - Tier C, never claimed.
- **Tenant toggle and Autopilot (`AM-073`/`AM-074`, LEAVE).** The
  "Disable MDM enrollment when adding work or school account" slider is a
  tenant-side setting (Tier C); the local equivalent is the GPO/policy row
  path already written. Autopilot staged profiles (classic + device
  preparation) stay read-only inventory at WS1, authorization-gated removal at
  WS2, and payload-side NVRAM DeviceLink cleanup at W2; server-side
  assignment/registration is never claimed removed.
- **Negative research results (recorded so they are not re-litigated).** The
  236-file vendored ADMX corpus (3,633 policies) contains no MDM-enrollment
  policy beyond the four already mapped (`AutoEnrollMDM`,
  `UseAADCredentialType`, `MDMApplicationId`, `DisableRegistration`) and no
  policy value to disable the enrollment UI; no DISM optional feature or
  capability corresponds to MDM; no enrollment protocol exists beyond
  `ms-device-enrollment:` and `ms-settings:workplace`; `ms-settings:workplace`
  is already covered by the `SettingsPageVisibility` hide row (UI-only).

## 24th increment: enrollment residue, task root, fourth MDM service (added 2026-12-17)

- **Enrollment residue removal (`-RemoveEnrollmentResidue`, claims
  `C-0042`/`C-0043`).** Microsoft Learn (`mdm-diagnose-enrollment`, opened in
  full 2026-12-17) documents that outdated entries under
  `HKLM > Software > Microsoft > Enrollments` persist after a device has
  unenrolled and that "A resolution to this issue is to remove the registry key
  manually" (claim `C-0042`, SOURCED). The concrete per-root family on Windows
  is documented by the community script `Remove-IntuneCurrentEnrollment.ps1`
  (Steve Prentice, opened in full; eight roots plus the logger value; claim
  `C-0043`, SOURCED-THIRD-PARTY): `Enrollments\{GUID}` and
  `Enrollments\Status\{GUID}`, `EnterpriseResourceManager\Tracked\{GUID}`,
  `PolicyManager\AdmxInstalled\{GUID}` and `PolicyManager\Providers\{GUID}`,
  `Provisioning\OMADM\Accounts|Logger|Sessions\{GUID}`, plus
  `Provisioning\OMADM\Logger\CurrentEnrollmentId` when its data matches a
  deleted GUID. The opt-in requires the evidence directory, scans each root
  first with a canonical `[8,4,4,4,12]` GUID filter (the housekeeping subkeys
  `Context`/`Ownership`/`Status`/`ValidNodePaths` and every non-GUID child
  never match, by construction), writes the bounded prestate snapshot to
  `enrollment-residue-prestate-<runid>.json`, deletes only GUID keys with
  `reg.exe DELETE /f` after a GC collect, and refuses the commit if any root
  still reads a canonical GUID (or a read limit/error blocks the scan). Zero
  GUID targets anywhere records `NotApplicable` and deletes nothing. Restore:
  the snapshot JSON or the working copy. Out of scope for this switch (stated,
  not silent): the Intune certificate-store entries named by the community
  script (human-reviewed inventory), and the `EnterpriseMgmt` task files
  (separate `-DisableEnrollmentTasks` opt-in).
- **Fourth MDM platform service (`OMADMClient`, claim `C-0044`).** The same
  Patch My PC MMP-C article (opened in full) names "the `OMADMClient` service"
  as the MDM client service that handles OMA-DM sessions; community guidance
  additionally ties its invocation to the `Schedule to run OMADMClient by
  client` task. Added as the fourth presence-guarded target of
  `-DisableMdmPlatformServices` with `Claim='C-0044'` and
  `Label='SOURCED-THIRD-PARTY'` (same write pattern: before/after readback,
  `Start=4`, boot-critical excluded). Limits recorded: the MicrosoftDocs
  services table contains no `OMADMClient` row (0 rows fetched 2026-12-17) and
  no `sc qc` output is archived - the service name is third-party-documented
  only.
- **Config Refresh task root (`EnterpriseMgmtNonCritical`, claim `C-0045`).**
  The Microsoft Windows IT Pro Blog "Intro to Config Refresh" (opened in full
  2026-12-17) documents that Config Refresh creates its scheduled task in the
  `Microsoft/Windows/EnterpriseMgmtNonCritical` node (action =
  `deviceenroller.exe`, default 90-minute cadence; registry state under
  `Enrollments\<ID>\ConfigRefresh`). The 21st increment's
  `-DisableEnrollmentTasks` now walks both roots (`EnterpriseMgmt` +
  `EnterpriseMgmtNonCritical`) with per-root presence guards, per-file backup,
  before/after proof and blocked-file refusal - same mechanism, second root.
- **Negative research results, 24th increment (recorded so they are not
  re-litigated).** The MicrosoftDocs system-services guidelines table
  (full-table fetch 2026-12-17) says of `EntAppSvc`: Recommendation **"No
  guidance"** (leave at default; the IoT-variant row's "OK to disable" is a
  different product), and of `UevAgentService`: Recommendation **"Already
  disabled"** (Startup type Disabled by default) - both recorded as dossier
  `AM-076`/`AM-077` (LEAVE), no writes. `CredentialEnrollmentManagerUserSvc`
  has no row in that table and no researched primary evidence on Windows 11
  26100; the community CVE-2022-35841 disable advice for `EntAppSvc` is
  community-tier and does not override Microsoft's table row.

## Sources

- Microsoft, [Windows Autopilot registration overview](https://learn.microsoft.com/en-us/autopilot/registration-overview), opened 2026-12-10.
- Microsoft, [Compare Windows Autopilot device preparation and Windows Autopilot](https://learn.microsoft.com/en-us/autopilot/device-preparation/compare) and [device preparation requirements](https://learn.microsoft.com/en-us/autopilot/device-preparation/requirements?tabs=software), opened 2026-12-10.
- Microsoft, [Group Policy Settings Reference Spreadsheet for Windows 11 2024 Update (24H2)](https://www.microsoft.com/en-us/download/details.aspx?id=106255), official XLSX linked at the Microsoft Download Center page and opened this review.
- Microsoft, [Mobile device enrollment](https://learn.microsoft.com/en-us/windows/client-management/mobile-device-enrollment), opened previously on 2026-12-10; documents the separate Disable MDM Enrollment GPO and `DisableRegistration` key.
- Microsoft, [Enroll a Windows device automatically using Group Policy](https://learn.microsoft.com/en-us/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy), opened previously on 2026-12-10; documents GPO name/location, scope, requirements, and scheduled enrollment task.

- Operator-confirmed official and verified Microsoft ADMX corpus: [Windows 11 Sep 2026 Update templates](https://github.com/coke-ipod-portal/Windows-11_x64-Installation-Hardening/tree/24d4e7ab154d80e6710c8ef3133c61462c559f34/Administrative%20Templates%20%28.admx%29%20for%20Windows%2011%20Sep%202026%20Update), 236 files, inspected 2026-12-10. Provenance is `CONFIRMED` by the operator (claim `OPERATOR-ADMX-OFFICIAL-VERIFIED-055`); template contents remain distinct from target-build applicability and the separate direct non-Policies registry path.
- Microsoft, [Diagnose MDM enrollment](https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-enrollment), opened 2026-12-10; documents the EnterpriseMgmt auto-enrollment task and stale `HKLM\Software\Microsoft\Enrollments` troubleshooting context, not the direct `AutoEnrollMDM` path.
- Microsoft, [Diagnose MDM enrollment failures](https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-enrollment), re-opened in full (3 chunks) 2026-12-15 for round-2; GPO/task/events/error-table content only, no `AutoEnrollMDM` path named (claim `MS-MDM-LEARN-DIAGNOSE-R2-058`).
- Microsoft, [Troubleshooting Windows 10 Group Policy-based auto-enrollment in Intune](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-auto-enrollment), opened in full (2 chunks, page last updated 2026-03-30) 2026-12-15; GPO policy name/location and task schedule only, no `AutoEnrollMDM` path named (claim `MS-MDM-LEARN-TROUBLESHOOT-R2-059`).
- [MDM.admx (mxk/windows-secure-group-policy mirror)](https://github.com/mxk/windows-secure-group-policy/blob/main/PolicyDefinitions/MDM.admx), opened 2026-12-15; full file defines only the two Policies-key policies, `AutoEnrollMDM` enabled `1`/disabled `0`, `UseAADCredentialType` `1`/`2`, `clientExtension {7909AD9E-09EE-4247-BAB9-7029D5F0A278}` (claim `MS-MDM-ADMX-XML-R2-057`, third-party mirror of a Microsoft artifact).

- MicrosoftDocs, [Security guidelines for disabling system services in Windows Server](https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server.md), opened 2026-12-17; `dmwappushservice` Manual / "OK to disable" with the client-role comment, `DmEnrollmentSvc` Manual / "No guidance" (claims `C-0035`, `C-0036`; table is server-scoped, client divergence recorded).
- Microsoft, [Add the Windows Company Portal app](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-company-portal-windows) and [Company Portal download (id=108156)](https://www.microsoft.com/en-us/download/details.aspx?id=108156), opened 2026-12-17 (claims `C-0038`, `C-0039`).
- Microsoft, [MDM enrollment of Windows devices](https://learn.microsoft.com/en-us/windows/client-management/mdm-enrollment-of-windows-devices), opened 2026-12-17; `ms-device-enrollment:?mode={mode_name}` deep link (claim `C-0040`).
- SySS IT Security GmbH (Matthias Zoellner), [Abusing MS Office Protos](https://blog.syss.com/posts/abusing-ms-office-protos/), 2022-01-31, opened in full 2026-12-17; `HKCR\ms-device-enrollment` default `URL:ms-device-enrollment` (claim `C-0041`, SOURCED-THIRD-PARTY).
- Microsoft, [Windows Declared Configuration](https://learn.microsoft.com/en-us/windows/client-management/declared-configuration), opened 2026-12-17; WinDC dual-enrollment contract (claim `C-0037` context).
- Patch My PC (Rudy Ooms), [MMP-C: The Future of Windows Device Management with Intune](https://patchmypc.com/blog/mmp-c-the-future-of-windows-device-management-with-intune/), posted 2025-10-22, opened in full 2026-12-17; "Declared Configuration, powered by the WinDC service (dcsvc)" (claim `C-0037` service name, SOURCED-THIRD-PARTY); the same opened article names "the `OMADMClient` service" (claim `C-0044`).
- Microsoft, [Diagnose MDM enrollment](https://learn.microsoft.com/en-us/windows/client-management/mdm-diagnose-enrollment), opened in full (2 chunks) 2026-12-17 for the 24th increment; outdated `Enrollments` entries persist after unenrollment, "remove the registry key manually" (claim `C-0042`, SOURCED).
- Steve Prentice, [`Remove-IntuneCurrentEnrollment.ps1`](https://github.com/steve-prentice/powershell-scripts/blob/master/Remove-IntuneCurrentEnrollment.ps1), opened in full 2026-12-17; eight-root residue removal family plus `CurrentEnrollmentId` (claim `C-0043`, SOURCED-THIRD-PARTY; community script, not a Microsoft contract).
- Admin365, [Fix "Device already set up in another organization" in Intune](https://admin365.blog/2026/10/16/fix-device-already-set-up-in-another-organization-in-intune/), opened in full 2026-12-17; GUID subkeys under `Enrollments`, housekeeping subkeys `Context`/`Ownership`/`Status`/`ValidNodePaths` to keep (corroboration for the residue filter design).
- Microsoft, [Intro to Config Refresh](https://techcommunity.microsoft.com/blog/windows-itpro-blog/intro-to-config-refresh-%e2%80%93-a-refreshingly-new-mdm-feature/4176921), Windows IT Pro Blog, posted 2024-06-27, opened 2026-12-17; Config Refresh task in the `EnterpriseMgmtNonCritical` node and `ConfigRefresh` registry state (claim `C-0045`).
- MicrosoftDocs, [Security guidelines for disabling system services](https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server.md), full-table fetch 2026-12-17; `EntAppSvc` Manual / "No guidance", `UevAgentService` Disabled / "Already disabled" (dossier `AM-076`/`AM-077` research negatives).
