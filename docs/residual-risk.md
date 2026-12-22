# Residual risk and limitations

This file consolidates the limitations that are easy to lose between the README,
the runbook, and the research matrix. It does not certify production readiness.

## WS1 image servicing

- **No real Windows image runtime proof.** Automated checks run on `windows-latest` CI
  with synthetic fixtures (`R1` parse, `R2` PSScriptAnalyzer, `R4` Pester, `R5` preview,
  `R5b` regipy fixture) plus portable Python checks (`R0`/`R3`). They do not execute
  DISM or `reg.exe` against a licensed Windows 11 image. Static checks and synthetic CI
  fixtures do not prove mount, hive-load, commit, discard, or boot behavior.
- **Strict offline preview defers index metadata.** `-WhatIf` invokes no native DISM and
  requires a positive explicit index. That index is not proof it exists or matches the
  target; real servicing retains native index listing/validation.
- **Target metadata and Default-User hive code exist offline but remain human-gated.**
  Slice 5 added offline `SOFTWARE` `CurrentVersion` reads and bounds-checked `ntdll.dll`
  PE machine-architecture capture into manifest `target_metadata`, plus Default-User
  `Users\Default\NTUSER.DAT` load/read-only summary/unload under a unique alias into
  `default_user_profile` (`DefaultUserHiveLoaded` is wired into `Dismount-OfflineHive`
  and `finally -HivesUnloaded`). Neither path has been executed against a real Windows
  image or hive fixture in this sandbox; both remain `gate:human` (R7).
- **WPBT is opt-in and `UNVERIFIED (community-consistent)`.** `DisableWpbtExecution=1` (via `-EnableUnverifiedWpbtValue`)
  is a community-consistent recipe (claim `C-0012`). A primary-document search on 2026-12-15
  found no Microsoft documentation of the value (GRC and other sources explicitly call it
  undocumented), so the label stands unchanged. Microsoft's own WPBT paper (recovered via
  third-party verbatim preservation, claim `WPBT-PAPER-001`) defines the table as
  firmware-supplied persistence that survives OS reinstallation and recommends WDAC for
  WPBT binaries - not this registry value. Readback proves only that the DWORD was written;
  it does not prove WPBT suppression, and it cannot remove firmware, ESP, SPI, or
  already-executed payloads. Default runs leave the value unchanged.
- **Policy presence is not policy enforcement.** A registry value can be ignored,
  overridden by higher-precedence configuration, or differ by build/SKU/role. The
  manifest records bytes and typed readback, not runtime effectiveness.
- **The catalogue is data-driven and reviewable, not infallible.** The 177 static rows
  are the reviewable source of every default policy write; each row carries
  provenance, claims and an evidence label, but the catalogue can still be
  wrong for a given build, SKU or role.
- **21st-increment gap closure is file-level, not behaviour-level.** OOBE answer
  suppression (`-SetOobeUnattendAnswers`) and enrollment-task non-execution
  (`-DisableEnrollmentTasks`) are proven only to the byte (backup + hash readback);
  screens and task scheduling are R7 observations. `TurnOffWindowsCopilot` stays
  LEAVE (deprecated per Microsoft; AppLocker is the supported control). The 22nd
  increment adds a default-user write path: eight CloudContent rows
  (`W1-0170`..`W1-0177`) land in the default-user `NTUSER.DAT` template, so profiles
  created after servicing inherit them while existing profiles are unchanged.
  `RemoveDefaultMicrosoftStorePackages` is a manual SET whose default list is
  empty (Enabled alone removes nothing). `-ExportCompressedCopy` costs disk space and
  never modifies the committed image; collisions are refused. Full per-artifact
  records: `docs/antimdm-artifact-dossier.md`.
  are validated against the schema and the pre-refactor golden snapshot. The WindowsAI
  rows retain a non-`Policies\...` path convention; that asymmetry is preserved rather
  than silently normalized and remains opt-in because the exact mapping is unverified.
  Unsourced rows default off; RDP disabling and Defender-adjacent/OS-upgrade rows are
  blocked. Store automatic app-update restriction is separately opt-in. An optional
  offline `-CataloguePath` is resolved as a normal FileSystem JSON leaf and captured once;
  the plan/apply/manifest share its path, SHA-256 and schema. A custom file is not
  trusted merely because it was supplied and is still subject to runtime validation.
- **The direct non-Policies `AutoEnrollMDM` path is not implemented.** Evidence for a
  direct `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MDM` contract and its numeric
  encoding was exhausted; only the documented GPO `Policies` mapping is written.
  Offline writes cannot guarantee future enrollment prevention or unenroll an existing
  device.

## WS2 mounted-image-only remediation

- **Single-file mounted-image architecture; live-endpoint path retired.** All production
  PowerShell logic lives in `WIM-Servicer-2.0.0.ps1`. Legacy forwarding shims
  (`Invoke-EnrollmentRemediation.ps1` and `src/*.psm1`) were deleted in Slice 2, and the
  former live-endpoint parameter set, dispatcher, and setter were removed. WS2 operates
  only against an already-mounted image (`-ImageRoot`).
- **Apply/Verify/Rollback are not runtime-validated against a real image.** They are
  gated (`-PlanPath`, `-PlanHash`, current inventory digest, `-AuthorizeOfflineApply`,
  `-AuthorizeOfflinePolicyWrite`, `-OfflineRecoverySourceAvailable` or categorized
  override, and `ShouldProcess`), backed up where applicable, and write the three
  sourced machine Policies rows (`AutoEnrollMDM=0`, `DisableRegistration=1`,
  `BlockAADWorkplaceJoin=1`) plus the Automatic-Device-Join task disable; opt-in
  `-EgressBlockListPath` adds plan-bound firewall values when a list is supplied.
  Generic artifact deletion, task unregistration, and service
  stop/disable remain refused (`Blocked`).
- **Inventory is finite and context-limited.** It covers documented local surfaces,
  not every user hive, WAM/token store, provisioning-package location or content, event
  channel, or firmware mechanism. Offline WS1 inventories only immediate `.ppkg` metadata
  at the conventional `Windows\Provisioning\Packages` root (INFERRED from the prior
  convention); names are redacted, reparse points are skipped, and package contents are
  never opened or deleted. Image-shape classification (`golden` vs `captured`) reflects
  only indicators visible across the finite inspected offline surfaces; absence is not
  proven where read warnings occur or surfaces are uninspected.

## Tier B first-boot payload and UEFI NVRAM limits

- **`SetupComplete.cmd` OEM-key restriction (`SETUPCOMPLETE-RUNTIME-004`, SOURCED).**
  `SetupComplete.cmd` runs as `SYSTEM` after Windows Setup and before first logon, does
  not verify exit codes (chain ends unconditionally with `exit /b 0`), and is disabled on
  OEM-keyed images except Enterprise/Server editions. Applicability to a target edition
  must be confirmed at runtime (R7).
- **W3 first-logon task is opt-in and unverified (`OFFLINE-TASK-REGISTRATION-UNVERIFIED`).**
  `-StageFirstLogonTask` places a plain task XML file and standalone marker script
  without calling `Register-ScheduledTask`; `TaskCache` registration and first-logon
  execution remain unverified until observed on a real boot. The TaskCache *structure*
  is researched (claim `TASKCACHE-STRUCT-001`, SOURCED-THIRD-PARTY): `Tree\<path>`
  carries `Id`/`Index`/`SD` (the `SD` gates Task Scheduler visibility) and
  `Tasks\{GUID}` carries `Path` plus binary `Actions`/`Triggers`/`DynamicInfo` blobs
  whose layouts are undocumented reverse-engineered formats - offline registration
  cannot be built without inventing them, so spec section 12 keeps `DeferredBlocked`
  as the correct outcome rather than guessing.
- **Specialize `RunSynchronous` staging is implemented as validated create-or-merge
  (spec section 12 second window; claim `RUNSYNC-ADK-001`, SOURCED).**
  `New-SpecializeRunSynchronousEntry` creates `Windows\Panther\unattend.xml` when
  absent or merges a `Microsoft-Windows-Deployment\RunSynchronous` command into an
  existing answer file only after parse, root/namespace, element-count,
  pass-preservation and Path-preservation invariants all hold; any refusal records
  `DeferredBlocked` with no write (backups as `unattend.xml.bak.<sha12>`, readback
  hash verification on every write). What cannot be proven offline remains: the
  specialize pass never runs in this environment (R7), so the merged file's effect
  on a real OOBE is unobserved, and the entry's Path length/order guards (259/500)
  follow the Learn string-type limits rather than an executed constraint test.
- **NVRAM enumeration uses an undocumented API (`NVRAM-ENUM-NT-001`, SOURCED-THIRD-PARTY).**
  `NtEnumerateSystemEnvironmentValuesEx` (plural `ValuesEx`; prompt text references
  singular `NtEnumerateSystemEnvironmentValueEx`) is undocumented and gated behind a
  curated candidate-list + `bcdedit /enum firmware` fallback. Absence claims require
  successful enumeration or a per-name probe; otherwise absence is
  `blocked(unfalsifiable-by-available-artifacts)`.
- **Zero-length NVRAM deletion mechanism is `SOURCED` (`NVRAM-DELETE-DOC-008`, upgrading
  `NVRAM-DELETE-ZERO-005`); the safety posture is unchanged.** HP's `Set-HPUEFIVariable`
  documentation states a NULL value deletes the variable, and the phnt
  `NtSetSystemEnvironmentValueEx` doc-comment states a zero parameter deletes it. The
  Under **1.0.0 / v8.0.0 `SAFE-03`**, automated firmware variable writes, deletes,
  flashing, and boot repair are retired (see
  [`docs/firmware-v5-migration-and-lifecycle.md`](firmware-v5-migration-and-lifecycle.md));
  the payload operates strictly read-only (`Off`/`Inventory`/`RecoveryAssessment`/
  `Compare`/`VerifyLifecycle`) with `CandidateListOnly` coverage and
  `EvidenceSnapshotOnly` recovery assessment. Server-side enrollment records, TPM
  state, and tenant device objects are never changed.
- **Autopilot device preparation association outlives local cleanup (added 2026-12-15,
  `APDP-ASSOC-PERSIST-009`, SOURCED).** Device association stores tenant affinity in the
  Device Link UEFI namespace `{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}` (four variables),
  and Microsoft documents that the affinity persists across a Windows reset, OS
  reinstallation, and removal of enrollment. Under v8.0.0 `SAFE-03` / `FW-09`, the
  payload classifies all four variables read-only (`DeviceLinkJwtCompressed` is
  `AuthenticationMaterial` / `DoNotCollect` and never queried for raw contents);
  clearing or releasing the device association is a Tier C authorized
  organization/MDM administrative lifecycle operation verified afterwards via
  `-NvramMode VerifyLifecycle`. A device that remains MDM-enrolled can be re-associated by the provider on its next
  check-in. Absence of the four variables cannot be proved from an offline image or a
  `CandidateListOnly` query alone.
- **Signing vs pinned hash.** The emitted first-boot payload is **not** Authenticode-signed
  by this repository. Its integrity is pinned by SHA-256 in `WimServicer-Emission.json`
  and logged in the WS1 evidence manifest and every payload evidence record (`self_hash`).

## Egress blocks, Automatic-Device-Join disable, and page hide (added 2026-12-15)

- **Egress writes are opt-in and runtime-unverified (`C-0021` SOURCED, `C-0022`
  SOURCED-THIRD-PARTY).** `-EgressBlockListPath` writes `v2.30` outbound `Block`
  values only when the operator supplies a list; default runs write nothing.
  Readback proves bytes across invocations (run tags normalized), not Base
  Filtering Engine pickup or effective enforcement on the target build; first-boot
  BFE load and block-over-allow precedence stay R7 observations. The string format
  has no first-party contract. Bare IPv4/IPv6 literals only: no hostnames, CIDR,
  ports or protocols, and no generic or multi-tenant block list. Rollback deletes
  exactly the recorded value names from the apply evidence and restores nothing
  else; the pre-write snapshot proves what existed before.
- **Automatic-Device-Join disable proves bytes, not runtime non-execution
  (`C-0019`/`C-0020` SOURCED).** Readback shows `Settings/Enabled=false` plus an
  XML reparse and a backup beside the evidence; whether the scheduler honors it on
  the target build is R7. Community reports of disabled tasks still running exist
  (the traced first-party Q&A case was a re-enablement), so the doubt stays
  recorded. A missing evidence directory means `Blocked` with no write; a missing
  task file is `NotApplicable`.
- **Page hide is UI-only (`C-0023` SOURCED-THIRD-PARTY).**
  `hide:ms-settings:workplace` hides one Settings page and only when no
  `SettingsPageVisibility` value exists yet; it never merges existing content and
  does not disable any enrollment mechanism. Enrollment paths stay covered by the
  policy rows and remain subject to the README's covered/uncovered statement.

## Remote-management services (opt-in, added 2026-12-15)

- **Service disable proves `Start` bytes, not runtime non-start (`C-0024`..
  `C-0027` `UNVERIFIED`).** `-DisableRemoteManagementServices` writes `Start=4`
  for five presence-guarded names only; whether Service Control honors it on the
  target build, and how dependents behave, is R7. Absent services are
  `NotApplicable`; non-numeric existing values are recorded `Blocked`.
- **Evidence is snippet-level (leads).** CIS mirror snippets and community
  service databases were not fetched as full primary text, so the switch stays
  opt-in and default-off; Microsoft's server-side "do not disable" guidance
  diverges and is recorded rather than resolved (`docs/antimdm-scope.md`).
- **Management impact is intended but operator-owned.** WinRM/ConfigMgr/Intune
  remote management stops after reboot; re-enablement by GPO/management or a
  later image action is not tracked by the script. Restore = before-value from
  the evidence/log, or the pre-run backup.

## Detection-only surfaces from the endpoint-scope pass (added 2026-12-15)

- **Five new inventories detect, never remove or enforce.** `Get-OfflineMdmPolicyValueInventory`
  (four MDM value-name presence flags), `Get-OfflineEnrollmentStateInventory`
  (`EnrollmentState`/`ProviderID` aggregates), `Get-OfflineAutopilotDiagnosticsInventory`
  (`IsAutopilotDisabled` 0/1 + exact-name `AutopilotConfigurationFile.json` presence),
  `Get-OfflineHostsFileInventory` (four hostname flags), and
  `Get-OfflineGroupPolicyFileInventory` (`Registry.pol` presence/metadata) are read-only.
  Presence/counts prove bytes in the mounted image, never policy enforcement, enrollment
  removal, containment, or proven absence elsewhere (claims `QN-MDM-ELEMENTS-075`,
  `QN-ENROLLMENT-DETECT-071`, `QN-AUTOPILOT-DIAG-072`, `QN-ENROLL-ENDPOINTS-067`,
  `QN-REGISTRY-POL-073`). `DetectionStatus=Partial` and all missing/inaccessible/limit
  statuses stay non-clean.
- **A hosts flag is not containment.** The watchlist proves someone staged an attempt;
  DoH, direct-IP, and client-embedded endpoints bypass `hosts` entirely, and commented or
  stale entries also flag. No block list exists in the product; Autopilot/OOBE endpoint
  blocking remains a documented refusal (shared-endpoint non-goal, claim
  `QN-AUTOPILOT-ENDPOINTS-069`).
- **`Registry.pol` presence is not a policy verdict, and clearing stays out of scope**
  (runbook section 1): deleting the file could strip deliberate hardening, the engine
  re-applies local policy at boot, and absence does not prove no local policy was ever
  applied (claim `QN-REGISTRY-POL-073`).
- **`dsregcmd /leave` remains an operator endpoint procedure** (runbook section 12): the
  emitted payload never invokes live join tooling (staging-block contract), local leave is
  irreversible on that machine, and `/leave` does not deregister from Intune - server-side
  records stay Tier C (claim `QN-DSREGCMD-LEAVE-074`).
- **Account-surface values are documented, not written.** `NoConnectedUser` and
  `PolicyManager\default\Settings\AllowYourAccount` fail the reviewed path allow-list and
  rest on community-consistent evidence only (claim `QN-ACCOUNT-SURFACE-070`); no GPO here
  blocks work-or-school account addition.

## MDM platform surfaces (opt-in, added 2026-12-17)

- **`dmwappushservice` may not stay disabled.** Community reports (KB4023057-era
  machines) say Windows can revert a disabled `dmwappushservice` to
  `Manual (Triggered)`, and sysprep/"Getting Ready" flows may require it. The
  MicrosoftDocs guidance is server-scoped ("OK to disable" on Server; required
  on client devices for Intune/MDM/UWF). Target-build behaviour is unverified;
  readback proves `Start` bytes only, and runtime non-start is an R7
  observation (claims `C-0035`).
- **`DmEnrollmentSvc` disable is operator-directed.** Microsoft's table says
  "No guidance" for this service; the disable is the intended anti-MDM effect
  with the enrollment-activity loss stated, not a recommendation
  (claim `C-0036`).
- **`dcsvc` name is third-party-documented.** Microsoft Learn documents the
  WinDC dual-enrollment contract but not the service name; the name comes from
  a full third-party article (claim `C-0037`, SOURCED-THIRD-PARTY). Presence is
  guarded: an absent or renamed service records `NotApplicable`. The
  EnterpriseMgmt refresh-task name remains maintainer-corroborated (lead).
- **Company Portal prefix is UNVERIFIED (claim `C-0039`).** The exact
  `Microsoft.CompanyPortal_*` package-family string is community-consistent
  (snippets); the Microsoft page documents the package download, not the
  family name. The match is prefix-scoped and contract-tested to a single
  invocation, so nothing else can be removed - but a renamed or absent package
  simply records `NotApplicable`. Removal affects the provisioning record only:
  existing profiles keep their per-user registration, and Store/LOB
  reinstallation is possible (claims `C-0038`/`C-0039`).
- **Deep-link handler observation is Windows 10 1809 third-party evidence
  (claim `C-0041`).** The exact `HKCR\ms-device-enrollment` registration on a
  Windows 11 26100 image is presence-guarded, never assumed; a manifest-based
  registration would not appear as a Classes key and stays unverifiable
  offline (recorded, never guessed). Settings- and OOBE-based enrollment paths
  remain open (the `SettingsPageVisibility` hide covers only the Settings
  page; claims `C-0040`).
- **Snapshot fidelity.** The URI-handler snapshot records values only (no
  security descriptors); restore re-creates values, not ACLs. All three
  writers record bytes/absence only - enrollment sync failure, app absence and
  deep-link non-resolution are R7 observations on a disposable image.

## Network residue, provisioning packages, policy tattoo and enrollment task cache (opt-ins, added 2026-12-17)

- **Network profile residue removal (`-RemoveNetworkResidue`, dossier `AM-083`).**
  Default off; target-guarded deletion of exactly the documented WLAN XML store,
  the per-interface `WLansvc\Interfaces\<GUID>\Profiles` subtrees,
  `NetworkList\Profiles` subkeys and `rasphone.pbk` at both documented paths
  (claims `C-0061`/`C-0062`/`C-0063` `SOURCED-THIRD-PARTY`). Residual risk: the
  Wlansvc store path is third-party documented as **not officially documented**
  (`C-0061` limit), so an image with profiles outside the documented store keeps
  an inventory-only remainder; saved Wi-Fi/VPN/dial-up connections and their
  stored credentials are gone by design (operator re-entry); machine proxy values
  are deliberately never written (`C-0066` no-write - `WinHttpSettings` must not
  be hand-edited), so any preexisting proxy stays until the documented runtime
  `netsh winhttp reset proxy` step. Runtime confirmation on a booted image is an
  R7 gate.
- **Baked-in provisioning package removal (`-RemoveProvisioningPackages`, dossier `AM-084`).**
  Default off; `*.ppkg`-only deletion under `Recovery\Customizations` and
  `ProgramData\Microsoft\Provisioning` (claim `C-0052` `SOURCED`). Residual risk:
  factory-reset/OEM customizations carried as ppkgs are lost (intended for
  anti-MDM, stated in help + this row); registered runtime packages are NOT
  removed offline (Settings operator step), so a package registered on a running
  device persists until removed there; ppkg files outside the two documented
  roots (if any exist on a nonstandard image) are never enumerated (documented
  scope). Runtime confirmation that OOBE applies no embedded package is an R7
  gate.
- **Applied-policy tattoo removal (`-RemovePolicyTattoo`, dossier `AM-085`).**
  Default off; the `PolicyManager\current\device` subtree only (claims
  `C-0064`/`C-0065` `SOURCED-THIRD-PARTY`). Residual risk: whether the OS
  re-derives the same values from `providers`, `AdmxInstalled` or tenant
  `SOFTWARE\Policies` keys after the delete is a bytes-only claim with an R7
  observation; `Policies` tenant keys are deliberately NOT auto-deleted
  (attribution overlaps the hardening catalogue - operator review), so a tenant
  policy that keeps re-applying will re-tattoo after re-enrollment (intended
  boundary: server-side policy, Tier C). Runtime confirmation on a booted image
  is an R7 gate.
- **Enrollment task cache removal (`-RemoveEnrollmentTaskCache`, dossier `AM-086`).**
  Default off; Tree `EnterpriseMgmt(+NonCritical)` subtrees plus Id-linked
  canonical `Tasks\{GUID}` entries (claim `TASKCACHE-STRUCT-001`
  `SOURCED-THIRD-PARTY`). Residual risk: framed as residue removal, not an
  execution stop - task XML files stay `-DisableEnrollmentTasks` scope, and
  whether the Task Scheduler on a booted image treats a cacheless task file as
  absent/unloadable is an R7 observation (the Tarrask precedent shows SD removal
  hides a task while it keeps running, so execution stop never relies on this
  switch); non-enrollment scheduled tasks are never targeted (exact child-name
  match). Runtime confirmation on a booted image is an R7 gate.

## Device join identity, Autopilot profile residue and Intune Management Extension (opt-ins, added 2026-12-17)

- **Device-join identity removal (`-RemoveDeviceJoinIdentity`, dossier `AM-080`).** Default
  off; presence-guarded per target; the `CDJ` and `CloudDomainJoin` parent keys are never
  targets and the active control set must resolve or the run blocks. Residual risk: the
  `JoinInfo`/`TenantInfo` semantics are `SOURCED-THIRD-PARTY` (`C-0058`/`C-0059`), so an
  unusual tenant's join stack may store state outside the four subtrees (documented
  inventory-only remainder); deleting join identity on an image that will rejoin is
  intended loss, not drift. Runtime confirmation that `dsregcmd`-equivalent state is
  cleared on a booted image is an R7 gate (the script itself never runs `dsregcmd`).
- **Autopilot profile residue removal (`-RemoveAutopilotProfileResidue`, dossier `AM-081`).**
  Default off; values-only delete of exactly the five documented names; the key and
  `IsAutopilotDisabled` are retained by construction. Residual risk: community-reverse-engineered
  `AutopilotSettings`/`PolicyCache` surfaces are never deleted (no primary-source writer
  documentation - research negative), so residual assignment material outside the documented
  value list can persist (inventory-only); Autopilot registration/assignment itself is
  unchanged by design (Tier C). Runtime confirmation on a booted image is an R7 gate.
- **Intune Management Extension removal (`-RemoveIntuneManagementExtension`, dossier `AM-082`).**
  Default off; per-target presence guards with a component reparse-point walk; the
  `IntuneManagementExtension` service key (owned by `-DisableRemoteManagementServices`) and
  `IMECache` are untouched. Residual risk: the `SOFTWARE\Microsoft\IntuneManagementExtension`
  subtree basis is `WS2-IME-006 UNVERIFIED community-consistent` - stated as opt-in, so an
  image whose agent stored state elsewhere keeps an inventory-only remainder; any future
  Intune onboarding reinstalls the agent (intended). Runtime confirmation of no agent
  directories on a booted image is an R7 gate.

## MDM enrollment certificates and legacy agent residue (opt-ins, added 2026-12-17)

- **Enrollment-certificate removal (`-RemoveMdmEnrollmentCertificates`, dossier `AM-078`).** Default
  off; requires the evidence directory; issuer-family match only (`CN=Microsoft Intune MDM
  Device CA`, `CN=SC_Online_Issuing`); MS-Organization-Access and unparsable Blobs are
  preserved by construction; snapshot + all-roots readback refuse the commit on any survivor.
  Residual risk: `ProgramData\Microsoft\Crypto` / `MachineKeys` private-key containers are
  deliberately not touched, so an orphaned key pair can remain after the issuer certificate is
  removed (inventory-only exposure; no secret is exported). Runtime confirmation that no
  enrollment-CA certificate remains on a booted image is an R7 gate.
- **Legacy agent residue (`-RemoveLegacyMdmResidue`, dossier `AM-079`).** Default off;
  presence-guarded per target; the `MmpcEnrollmentFlag` fix is value-only (DWORD 0) so the
  `Enrollments` key and its GUID children stay `-RemoveEnrollmentResidue` scope; absent
  targets record `NotApplicable`. Residual risk: the legacy MSI product-key delete removes
  MSI registration only - any legacy Intune PC-agent program files on the image are outside
  this switch's scope (Programs class recorded as not-addressed for binaries); provisioning
  packages remain settings-removable only (`C-0052`).

## Enrollment residue removal, task root, fourth MDM service (opt-in, added 2026-12-17)

- **Residue removal (`-RemoveEnrollmentResidue`, dossier `AM-075`).** Default
  off; requires the evidence directory; bounded prestate snapshot to
  `enrollment-residue-prestate-<runid>.json`; canonical `[8,4,4,4,12]` GUID
  filter per root so housekeeping subkeys (`Context`, `Ownership`, `Status`,
  `ValidNodePaths`) and non-GUID children never match; `reg.exe DELETE /f` per
  GUID after a GC collect; `CurrentEnrollmentId` removed only when its data
  matches a GUID deleted in the same run; all-roots readback refuses the commit
  on any surviving canonical GUID; zero targets record `NotApplicable`.
  Residual risk: the eight-root family is community-documented
  (`C-0043`) - a GUID tree root the community script omits on some builds
  would survive readback as... only roots in the explicit list are scanned, so
  an unlisted root is never claimed removed (dossier notes the scope); stale
  records outside the canonical GUID shape are preserved by design. Certs and
  `EnterpriseMgmt` tasks are out of this switch's scope (stated in dossier).
  Restore from the snapshot JSON or the working copy; no live endpoint run yet
  (R7).
- **Task root (`EnterpriseMgmtNonCritical`, claim `C-0045`).** Same XML
  mechanics as the primary root: per-root presence guard, backup, before/after
  proof, blocked-file refusal. Residual risk: a Config Refresh task in a
  non-standard location stays enabled (presence-guarded, never guessed); the
  ConfigRefresh registry state under `Enrollments\<ID>\ConfigRefresh` is only
  removed when its GUID tree is removed by `-RemoveEnrollmentResidue`.
- **`OMADMClient` fourth service target (claim `C-0044`).** Presence-guarded
  `Start=4` with readback; residual risk: the service name is
  third-party-documented only (no MicrosoftDocs table row, no archived `sc
  qc`), so a Windows 11 build without the service records `NotApplicable`
  (never a guessed name); OMA-DM client sessions stop after reboot only on
  builds where the service exists (intended anti-MDM effect).
- **Research negatives held (`AM-076`/`AM-077`).** `EntAppSvc` stays Manual
  (MicrosoftDocs "No guidance"); `UevAgentService` is already default-disabled
  ("Already disabled"). Residual risk: none added - no writes; community
  CVE-era disable advice for `EntAppSvc` recorded, not implemented.
- **Token-cache removal is metadata-bounded and never proves runtime
  re-authentication.** `-RemoveTokenCache` (28th increment) deletes per-user
  WAM/token-broker cache residue (`C-0067` `SOURCED`, `C-0068`/`C-0069`/
  `C-0070` `SOURCED-THIRD-PARTY`) but never opens, reads, hashes or copies
  token file contents: the prestate (`token-cache-prestate-<runid>.json`) is
  redacted profile/surface/kind/length/last-write metadata only, so it cannot
  restore the bytes and is not a backup - restore means the working copy.
  Removal is not restorable (caches regenerate on next sign-in; users
  re-authenticate), and cache regeneration plus post-removal WAM broker
  operation are R7 observations. The machine `CloudAPCache` stays
  inventory-only because no sourced safe-removal procedure exists (two source
  classes exhausted; queue `TOKENCACHE-CLOUDAP-001` is blocked on evidence);
  the `Microsoft.AAD.BrokerPlugin` package root,
  `Windows.CloudExperienceHost_*`, Credential Manager and Event log surfaces
  are never targeted. Full record: `docs/antimdm-artifact-dossier.md` entry
  `AM-087`.

## Component-class registry coverage (added 2026-12-19)

`state/COVERAGE.json` records the coverage truth for `catalog/classes.json`: **all 35
classes (C01..C35) are `not-enumerable`** in this repository's environment. No Windows
host, DISM or mounted image exists in the sandbox (capability probe:
`state/PLATFORM.md`), so no enumeration query for any class has executed and every
`member_count` is null with empty `disposition_counts`. Consequences an operator must
not blur: (a) absence of a class's residue in any report here would be unproven, not
proven clean; (b) `Disposition` values in the registry are reviewed defaults with
evidence labels (`INFERRED`/`SOURCED`/`UNVERIFIED ...` per row), not observed removal
outcomes; (c) Tier C and per-user/Tier B classes (C20 WinHTTP guarded refusal, C11/C28
per-user, C32/C33 endpoint NVRAM) stay out of any offline mutation claim by design.
Enumeration and per-class counts are `gate:human` stage-9+ work against a disposable
real image.

## Scope boundaries

- No automatic or default network blocks. Attacker and legitimate tenant traffic may share
  Microsoft multi-tenant endpoints; blocking shared infrastructure would break Update,
  Entra, or M365 connectivity. G4 ships only as the opt-in `-EgressBlockListPath`
  operator-supplied list documented above; a generic block list remains a non-goal.
- No production endpoint, tenant infrastructure, firmware, or external destructive
  testing is authorized by this repository. Human lab validation remains a separate gate.
