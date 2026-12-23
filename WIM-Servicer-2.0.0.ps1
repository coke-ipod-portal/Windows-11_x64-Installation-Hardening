<#
PSScriptInfo
.VERSION 2.0.0
.AUTHOR Alex Eska (pseudonym)
.TAGS wpbt, wim, dism, mdm, privacy, hardening
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.PRIVATEDATA
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    Service one offline Windows installation WIM index and run nested WS2 only against a mounted image.
.DESCRIPTION
    By explicit opt-in only, writes the UNVERIFIED DisableWpbtExecution value;
    otherwise leaves it unchanged. Also writes selected machine policy values.
    This does not create local Group Policy
    objects, guarantee policy enforcement, or block every enrollment or AI path.
    Review README.md and the policy catalog before use. Test a disposable image.
    The component-class registry (catalog\classes.json, schema classes/1) is read
    on every offline run; its SHA-256 is recorded in the evidence manifest, and
    the version declaration sites (file name, $Script:Version, manifest
    script_version, payload banner) must agree or the run aborts at preflight.
    A commit requires -WorkingCopyPath naming a new WIM destination; the source
    image is copied and hash-verified before servicing, and DISM commits only to
    that working copy. In-place source-image commits are refused.
    -WhatIf previews without creating a log, backup, copy, mount, or registry changes.
    It invokes no native DISM command; supply a positive -Index (metadata is not validated).
    -Discard requires a distinct working copy, performs real servicing and discards mounted changes.
    -Phase runs one WS2 phase (Inventory, Plan, Apply, Verify, Rollback) in a
    transaction this run owns: it copies -ImageFile to -WorkingCopyPath, mounts
    the copy, loads its hives, runs the phase, and commits only a successful,
    explicitly authorized Apply. No live-endpoint parameter set exists.
    Every mount writes a transaction journal beside the working copy
    (<working copy>.TRANSACTIONS.jsonl).
    -StageFirstBootPayload stages a post-setup verification kit and registers
    nothing to run automatically: Verify-AfterSetup.cmd (reg.exe/bcdedit.exe,
    no PowerShell) is run by the operator after setup, and its output folder is
    judged on this host with -VerificationEvidencePath.
    -KitchenSink enables every non-mutually-exclusive explicit opt-in in one
    flag: the reversible capability switches (-Backup, -EnableWorkplacePageHide,
    -EnableStoreAutoUpdateRestriction, -EnableNetworkProtection,
    -DisableRemoteManagementServices, -SetOobeUnattendAnswers,
    -DisableEnrollmentTasks, -DisableMdmPlatformServices,
    -RemoveCompanyPortalAppx, -DisableEnrollmentUriHandler,
    -RemoveEnrollmentResidue, -RemoveMdmEnrollmentCertificates,
    -RemoveLegacyMdmResidue, -RemoveDeviceJoinIdentity,
    -RemoveAutopilotProfileResidue, -RemoveIntuneManagementExtension,
    -RemoveNetworkResidue, -RemoveProvisioningPackages,
    -RemovePolicyTattoo, -RemoveEnrollmentTaskCache,
    -RemoveTokenCache,
    -ExportCompressedCopy), the default-off
    catalogue gates (-EnableBlockNtlm, -EnableCompatibilityPolicies,
    -EnableBiometricPolicy, -EnableRemoteManagementWinRM, -EnableNoAutoReboot),
    the unverified options (-EnableUnverifiedWpbtValue,
    -EnableUnverifiedWorkplaceJoinValue, -EnableUnsourcedCatalogueRows), and the
    runtime-staging opt-ins (-StageFirstBootPayload and
    read-only -NvramMode Inventory; destructive V5 modes removed per v8.0.0
    SAFE-03). Unverified and
    unsourced rows keep their evidence labels and limitations; the run discloses
    every expanded flag. Never set: Skip* (scope reducers; any operator-supplied
    Skip* still wins at catalogue-filter time), -Discard (mode selector), -Force
    (rejected), -SkipVerification (weakens verification), WS2 set parameters
    (Phase/PlanPath/authorizations/risk-gate acknowledgments), and
    operator-supplied value parameters such as -EgressBlockListPath (values are
    never invented).
    An explicit -<name>:$false alongside -KitchenSink opts that one flag
    out, and an explicit -NvramMode:<value> keeps the operator's mode.
    KitchenSink also satisfies the commit-time -Backup requirement.
.PARAMETER VerificationEvidencePath
    Folder written by Verify-AfterSetup.cmd. Evaluated read-only; no image is mounted and no elevation is needed. Exit 0 match, 1 mismatch, 2 incomplete, 10 refused.
.PARAMETER VerificationReportPath
    Optional new JSON report file for -VerificationEvidencePath.
.PARAMETER BaselineObservation
    Read-only host mode: an earlier firmware inventory.json to compare against -CurrentObservation.
    Exit 0 when compared, 10 when refused.
.PARAMETER BaselineObservationHash
    SHA-256 of the -BaselineObservation file.
.PARAMETER CurrentObservation
    A later firmware inventory.json of the same firmware target.
.PARAMETER CurrentObservationHash
    SHA-256 of the -CurrentObservation file.
.PARAMETER CrossPlatformComparison
    Compare snapshots of different firmware targets; the result is labelled research only.
.PARAMETER ComparisonReportPath
    Optional new JSON comparison report file.
.PARAMETER CataloguePath
    Custom settings catalogue JSON (alias -CatalogPath). Defaults to WIM-Servicer-Catalogue.json next to the script; must resolve through the FileSystem provider to an existing normal .json leaf.
.PARAMETER ClassRegistryPath
    Component-class registry JSON (schema classes/1). Defaults to catalog\classes.json next to the script; must resolve through the FileSystem provider to an existing normal .json leaf.
.PARAMETER MountDir
    Optional mount directory for the selected index. It must be empty; DISM refuses a non-empty mount point.
.PARAMETER ScratchDir
    Optional local DISM scratch directory. It must be empty.
.PARAMETER SkipEdge
    Skip Edge policy catalogue rows for this run.
.PARAMETER SkipWindowsAI
    Skip Windows AI policy catalogue rows for this run.
.PARAMETER SkipPrivacy
    Skip privacy and telemetry policy catalogue rows for this run.
.PARAMETER SkipAntiMDM
    Skip anti-MDM policy catalogue rows and the built-in Automatic-Device-Join task disable for this run.
.PARAMETER SkipHardening
    Skip hardening policy catalogue rows for this run.
.PARAMETER SkipWindowsUpdate
    Skip Windows Update policy catalogue rows for this run.
.PARAMETER SkipStoreAutoUpdate
    Omit the Store automatic app-update restriction; an existing policy is never cleared by this switch.
.PARAMETER AllowTelemetryValue
    Value written for the AllowTelemetry policy row when privacy rows apply (default 0). 0 is supported only on Enterprise/Education/Server and may behave as 1 elsewhere; the run logs that caveat (3 permits optional diagnostic data).
.PARAMETER DODownloadMode
    Delivery Optimization download-mode value (default 0, HTTP only). The run warns on 99/100 (offline or deprecated bypass) and on 1/2/3 (peer-to-peer).
.PARAMETER DeferFeatureDays
    Days to defer feature updates via DeferFeatureUpdatesPeriodInDays (default 30).
.PARAMETER DeferQualityDays
    Days to defer quality updates via DeferQualityUpdatesPeriodInDays (default 0).
.PARAMETER TargetReleaseVersionInfo
    When set, writes the TargetReleaseVersionInfo REG_SZ that pins the Windows Update target release version (catalogue id PARAM-TRV-INFO).
.PARAMETER LogPath
    Optional log file path; the console log is mirrored there.
.PARAMETER ReferenceSha256
    When supplied, the computed source image SHA-256 must match it (upper-invariant compare) or the run aborts before servicing.
.PARAMETER EvidenceManifestPath
    Explicit path for the evidence manifest JSON. It must be a new path (never overwritten) and must not be the image, its backup, or the log file; several backup-dependent actions require it or -LogPath to define the evidence directory.
.PARAMETER OutputDirectory
    WS2 evidence directory (inventory, plan, apply and transaction records); required for Apply, Verify and Rollback. A mounted image path is refused.
.PARAMETER PlanPath
    WS2 plan JSON from the Plan phase; required with -PlanHash for Apply. It carries the PlanCore (identities, hashes, claim revisions and each action with its expected state before and after) and expires after 30 days. Apply refuses it if the image, configuration or scope no longer gives the same PlanCore. One authorization is derived per plan and allows one commit attempt; -Discard runs before it do not use it up. The plan's .consumed.json sibling records that use; it stops accidental reuse but is not tamper-proof.
.PARAMETER PlanHash
    Expected SHA-256 of the plan file; a mismatch refuses Apply (exit 13).
.PARAMETER OfflineRecoverySourceAvailable
    Risk-gate acknowledgment that an independent image recovery source (backup or reinstall media) is available; an enforced gate without this or a categorized override refuses offline Apply.
.PARAMETER RiskGateOverride
    Categorized override for the enforced risk gate; requires -RiskGateOverrideReason and records an operator-override state instead of the recovery-source acknowledgment.
.PARAMETER RiskGateOverrideReason
    Required justification paired with -RiskGateOverride from the supported categories (AuthorizedIRPlan, DisposableLab, OtherDocumentedReason); recorded in the gate summary.
.PARAMETER InventoryPath
    Declared on the WS2 parameter set for interface stability. The current offline implementation does not read it. Do not rely on it.
.PARAMETER SkipCertificateInventory
    Mounted-image WS2: omit the offline certificate-store sweep from the Inventory phase.
.PARAMETER AuthorizeOfflineApply
    Required with -AuthorizeOfflinePolicyWrite for a non-preview WS2 Apply phase: explicit authorization for the offline apply actions. Apply records it in ws2-offline-approval.json as an ExecutionAuthorization for the OfflineWorkingCopy domain, bound to the reviewed PlanCore and valid for at most 12 hours; -Confirm is only confirmation.
.PARAMETER AuthorizeOfflinePolicyWrite
    Required with -AuthorizeOfflineApply for a non-preview WS2 Apply phase: explicit authorization for policy-value writes.
.EXAMPLE
    .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -WhatIf
.EXAMPLE
    .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -Backup
.EXAMPLE
    .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\test.wim -Discard
.EXAMPLE
    .\WIM-Servicer-2.0.0.ps1 -ImageFile C:\images\install.wim -Index 1 -WorkingCopyPath C:\work\serviced.wim -KitchenSink -WhatIf
.NOTES
    Windows PowerShell 5.1 Desktop x64 on Windows, elevated; DISM must support
    the target image. Registry readback verifies data, not feature effectiveness.
    A failed or interrupted DISM operation may require manual recovery; restore
    from an independent backup when in doubt. See README.md for risks and sources.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'OfflineImage')]
param(

    [Parameter(Mandatory = $false, Position = 0, HelpMessage = 'Specify the .wim file to mount when invoking the servicing operation', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $true, ParameterSetName = 'OfflineRemediation', HelpMessage = 'Source .wim whose working copy the WS2 phase mounts; for Verify, the image the Apply committed.')]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $ImageFile,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional new WIM path to copy the source to and service; destination must not exist.', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation', HelpMessage = 'New .wim the run copies the source to and mounts; required except for preview and Rollback.')]
    [string] $WorkingCopyPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional JSON catalogue path; defaults to the adjacent shipped catalogue.', ParameterSetName = 'OfflineImage')]
    [Alias('CatalogPath')]
    [ValidateNotNullOrEmpty()]
    [string] $CataloguePath,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional component-class registry JSON path (schema classes/1); defaults to catalog\classes.json next to the script. Its SHA-256 is recorded in the evidence manifest; a registry that fails schema validation refuses the run before any write.', ParameterSetName = 'OfflineImage')]
    [ValidateNotNullOrEmpty()]
    [string] $ClassRegistryPath,

    [Parameter(Mandatory = $false, Position = 1, HelpMessage = 'Image index to service (1-based). 0 = list and prompt on real runs; preview requires a positive index.', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $true, ParameterSetName = 'OfflineRemediation', HelpMessage = 'Image index (1 or higher) the WS2 phase services.')]
    [ValidateRange(0, 2147483647)]
    [int] $Index = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional mount directory (must be empty).', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation')]
    [string] $MountDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional empty local DISM scratch directory.', ParameterSetName = 'OfflineImage')]
    [string] $ScratchDir,

    [Parameter(Mandatory = $false, HelpMessage = 'Copy WIM to .bak before modifying.', ParameterSetName = 'OfflineImage')]
    [switch] $Backup,

    [Parameter(Mandatory = $false, HelpMessage = 'Discard changes instead of committing (test mode).', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation')]
    [switch] $Discard,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Edge policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipEdge,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows AI policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipWindowsAI,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip privacy/telemetry policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipPrivacy,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip anti-MDM policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipAntiMDM,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to the UNVERIFIED W1-0157 autoWorkplaceJoin policy value; no effectiveness claim is made.', ParameterSetName = 'OfflineImage') ]
    [switch] $EnableUnverifiedWorkplaceJoinValue,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing hide:ms-settings:workplace into the machine SettingsPageVisibility policy when no such value exists yet; existing content is never merged or overwritten (SOURCED-THIRD-PARTY, UI-only).', ParameterSetName = 'OfflineImage')]
    [switch] $EnableWorkplacePageHide,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional JSON file of operator-supplied outbound egress block rules (bare IP targets plus a required evidence field). Absent means zero firewall writes.')]
    [string] $EgressBlockListPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing the UNVERIFIED DisableWpbtExecution DWORD value; presence does not prove WPBT suppression.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableUnverifiedWpbtValue,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip hardening policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipHardening,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip Windows Update policies.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipWindowsUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'Omit the Store automatic app-update restriction; existing policy is not cleared.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipStoreAutoUpdate,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to catalogue rows whose exact value has no primary-source mapping; excluded rows remain blocked.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableUnsourcedCatalogueRows,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to Store AutoDownload=2; this may prevent Store app security updates.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableStoreAutoUpdateRestriction,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly opt in to Network Protection block mode (EnableNetworkProtection=1); may block legitimate destinations and requires Defender active.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableNetworkProtection,

    # Default-off catalogue gates (repository review P3): these groups used to be
    # default-on and surprised operators; they now require an explicit opt-in.
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing BlockNTLM=1 under Policies\Microsoft\Windows\LanmanWorkstation (default off since the repository review: blocks NTLM on this workstation; confirm nothing you need still uses NTLM).', ParameterSetName = 'OfflineImage')]
    [switch] $EnableBlockNtlm,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to the default-off Compatibility group: RestrictRemoteClients=1 (remote RPC) and DisableUserAuth=1 (Microsoft account sign-in). Default off since the repository review; validate role and account workflows first.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableCompatibilityPolicies,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing Enabled=0 under Policies\Microsoft\Biometrics (disables Windows Hello biometric sign-in). Default off since the repository review.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableBiometricPolicy,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to the default-off WinRM service hardening group (W1-0134..W1-0144). Default off since the repository review; remote-management tooling may stop working.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableRemoteManagementWinRM,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to disabling remote-management services (WinRM, RemoteRegistry, PushToInstall, CcmExec, IntuneManagementExtension) by setting Start=4 REG_DWORD under the offline SYSTEM hive - anti-MDM framing, 20th increment. Presence-guarded: services absent from the image are recorded NotApplicable and never error. Default off: WinRM/ConfigMgr/Intune remote tooling stops working after reboot, and Microsoft server guidance says do not disable these services (server/client divergence recorded in docs/antimdm-scope.md). Readback proves Start bytes only, not runtime non-start. Included by -KitchenSink; an explicit -DisableRemoteManagementServices:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $DisableRemoteManagementServices,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing OOBE unattend answers (Microsoft-Windows-Shell-Setup OOBE: HideEULAPage, HideOEMRegistrationScreen, HideOnlineAccountScreens, HideWirelessSetupInOOBE = true, ProtectYourPC = 3) into Windows\Panther\unattend.xml - anti-MDM/anti-consumer OOBE, 21st increment (claim C-0028 SOURCED, Microsoft Learn ADK unattend docs). Creates the answer file when absent; merges only missing children into a validated existing file (existing values are never overwritten; unsafe files are refused). Default off: OOBE skips those pages, including the online-account prompt; local-account creation and the 25H2 bypassnro replacement are operator steps documented in docs/antimdm-scope.md. Included by -KitchenSink; an explicit -SetOobeUnattendAnswers:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $SetOobeUnattendAnswers,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to disabling scheduled-task XML files under Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt and Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmtNonCritical (MDM enrollment-client tasks: auto-enrollment schedule, PushLaunch/PushRenewal and Schedule #N under each EnrollmentID, plus the Config Refresh "Schedule created by dm client to refresh settings" task under the NonCritical node - claim C-0045 SOURCED, Microsoft Windows IT Pro Blog Config Refresh article: the task is created in the Microsoft/Windows/EnterpriseMgmtNonCritical node and executes deviceenroller.exe) in the mounted image - anti-MDM, 21st increment (claim C-0030 SOURCED, Microsoft Learn Intune auto-enrollment troubleshooting), extended 24th increment. Presence-guarded per root: images without an enrollment task root record NotApplicable; each task XML is backed up, Settings/Enabled set to false, and readback-verified or the run refuses to commit. Default off: enrollment-management and Config Refresh tasks stop running (re-enrollment diagnostics, repair flows and MDM policy refresh are affected); restore = the per-task XML backup. Included by -KitchenSink; an explicit -DisableEnrollmentTasks:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $DisableEnrollmentTasks,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to disabling MDM platform services (dmwappushservice, DmEnrollmentSvc, dcsvc, OMADMClient) by setting Start=4 REG_DWORD under the offline SYSTEM hive - anti-MDM framing, 23rd increment (claims C-0035/C-0036 SOURCED service identity and role from the MicrosoftDocs service-guidelines table; C-0037 SOURCED-THIRD-PARTY service name for dcsvc; 24th increment adds OMADMClient, claim C-0044 SOURCED-THIRD-PARTY Patch My PC MMP-C article service name - the MicrosoftDocs table contains no OMADMClient row, recorded in the claim limits, and the service key is presence-guarded exactly like dcsvc). Presence-guarded: services absent from the image are recorded NotApplicable and never error. Default off: MDM/Intune push sync, device-enrollment activity and OMA-DM client sessions stop working after reboot (the intended anti-MDM effect); community reports say Windows may revert a disabled dmwappushservice to Manual(Triggered) and sysprep flows may require it, and Microsoft documents the service as required on client devices (recorded in docs/antimdm-scope.md). Readback proves Start bytes only, not runtime non-start. Included by -KitchenSink; an explicit -DisableMdmPlatformServices:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $DisableMdmPlatformServices,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing provisioned Company Portal app packages (Package Name prefix Microsoft.CompanyPortal_) from the mounted image with DISM /Remove-ProvisionedAppxPackage - anti-MDM framing (Company Portal is the Microsoft-documented Intune client app for Windows), 23rd increment (claims C-0031/C-0038 SOURCED, C-0039 UNVERIFIED community-consistent package-name prefix). Presence-guarded: images without a provisioned Company Portal record NotApplicable; the pre-removal package list is written to evidence, absence is read back with a fresh /Get-ProvisionedAppxPackages, and any failed removal refuses the commit. Default off: Company Portal is unavailable to new users (per-user registrations in existing profiles are not touched; restore = the working copy or re-provision from an operator-retained package source). Requires -EvidenceManifestPath or -LogPath for the evidence directory. Included by -KitchenSink; an explicit -RemoveCompanyPortalAppx:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveCompanyPortalAppx,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing the ms-device-enrollment deep-link protocol handler key (SOFTWARE\Classes\ms-device-enrollment) from the offline SOFTWARE hive - anti-MDM framing (Microsoft Learn documents ms-device-enrollment: deep links as a supported enrollment path), 23rd increment (claims C-0040 SOURCED deep-link contract, C-0041 SOURCED-THIRD-PARTY machine-side Classes registration observed under HKCR). Presence-guarded: the whole key tree is snapshotted to evidence JSON first, then deleted with reg.exe DELETE /f, and key absence is read back; an absent key is NotApplicable (a manifest-based registration would be unverifiable offline and is recorded, never guessed). Default off: deep-link enrollment stops working; Settings-based enrollment paths stay covered by the policy rows. Requires -EvidenceManifestPath or -LogPath for the evidence directory; restore = re-create from the snapshot or the working copy. Included by -KitchenSink; an explicit -DisableEnrollmentUriHandler:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $DisableEnrollmentUriHandler,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing MDM enrollment residue from the offline SOFTWARE hive: canonical-GUID subkey trees under Microsoft\Enrollments, Microsoft\Enrollments\Status, Microsoft\EnterpriseResourceManager\Tracked, Microsoft\PolicyManager\AdmxInstalled, Microsoft\PolicyManager\Providers, and Microsoft\Provisioning\OMADM\Accounts/Logger/Sessions - anti-MDM framing, 24th increment (claim C-0042 SOURCED: Microsoft Learn diagnose-enrollment documents manual removal of outdated enrollment entries under HKLM\SOFTWARE\Microsoft\Enrollments that survive unenrollment; claim C-0043 SOURCED-THIRD-PARTY: third-party removal scripts delete exactly this per-enrollment GUID family and preserve the housekeeping subkeys Context/Ownership/Status/ValidNodePaths). Shape-guarded: only subkeys matching the canonical [8,4,4,4,12] GUID shape are ever deleted - housekeeping subkeys and every non-GUID child (e.g. ExternallyManaged) are preserved by construction; roots with no GUID child record NotApplicable. Every targeted GUID key tree is snapshotted to evidence JSON first, deleted with reg.exe DELETE /f, and all roots are re-enumerated so any surviving GUID refuses the commit; the OMADM Logger CurrentEnrollmentId value is removed only when its data matches a GUID deleted in the same run (otherwise left and recorded). Default off: stale enrollment records that can block re-enrollment are removed; restore = re-create from the snapshot or the working copy. Requires -EvidenceManifestPath or -LogPath for the evidence directory. Included by -KitchenSink; an explicit -RemoveEnrollmentResidue:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveEnrollmentResidue,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing MDM enrollment certificate entries from the offline SOFTWARE hive: certificate entries under the machine and machine-policy My and CA SystemCertificates stores whose ISSUER matches the MDM enrollment CA family (CN=Microsoft Intune MDM Device CA or CN=SC_Online_Issuing) - anti-MDM framing, 25th increment (claim C-0046 SOURCED: Microsoft documents that MDM disconnection removes certificates configured by the MDM server; claim C-0047 SOURCED: Microsoft Intune troubleshooting directs deleting the Intune cert issued by Sc_Online_Issuing from Local Computer Personal certificates to clear a previous/cloned-image enrollment that blocks re-enrollment; claim C-0051 SOURCED-THIRD-PARTY: MS-Organization-Access and other Intune-named certificates must be preserved - the issuer-family match preserves them by construction; claim C-0053 SOURCED: MS-GPEF Certificate BLOB encoding - property records then an encoded-certificate record with reserved bytes 0x20 00 00 00 01 00 00 00, a 4-byte little-endian length and the ASN.1 DER value). Parse-guarded: every entry Blob is walked with the MS-GPEF record structure (fallback: whole-blob X509 load); entries that cannot be parsed are preserved and recorded, never deleted. Matched entries are snapshotted to evidence JSON (public certificate metadata plus DER as base64), deleted with reg.exe DELETE /f per thumbprint subkey, and all four roots are re-enumerated so any surviving target subkey or parseable issuer-family certificate refuses the commit; zero matches anywhere records NotApplicable. Default off: enrollment certificates are removed while device-identity and unrelated certificates stay; restore = re-create from the snapshot or the working copy; private-key containers under ProgramData\Microsoft\Crypto are NOT touched (inventory only, orphaned-key limit stated in docs). Requires -EvidenceManifestPath or -LogPath for the evidence directory. Included by -KitchenSink; an explicit -RemoveMdmEnrollmentCertificates:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveMdmEnrollmentCertificates,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing legacy MDM/Intune agent residue from the offline SOFTWARE hive - anti-MDM framing, 25th increment: (a) the Microsoft\OnlineManagement key tree (claim C-0048 SOURCED: Microsoft Intune troubleshooting directs deleting HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OnlineManagement and all sub keys when it exists); (b) the legacy Intune PC-agent MSI product key Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95 (claim C-0049 SOURCED: same article directs deleting KEY_CLASSES_ROOT\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95 if it exists); (c) the MmpcEnrollmentFlag DWORD under Microsoft\Enrollments set to 0 (claim C-0050 SOURCED-THIRD-PARTY: Microsoft Tech Community thread documents data 0x00000002 as the enrolled state and that setting the value to 0 resolves re-enrollment - the Enrollments key itself and its GUID children are never touched here; those remain -RemoveEnrollmentResidue scope). Provisioning-package stores are deliberately out of scope for this switch: packages embedded in the Windows image always apply during OOBE regardless of signature (claim C-0052 SOURCED) and stand-alone packages are removable only through Settings > Accounts > Access work or school; recorded as not-addressed in docs/research-and-coverage-matrix.md. Presence-guarded per target (an absent target records NotApplicable), snapshot to evidence JSON before any write, reg.exe DELETE /f for key targets and reg.exe ADD DWORD 0 for the flag with before/after readback; zero targets anywhere records NotApplicable. Default off: legacy agent registration records are removed; restore = snapshot re-create or the working copy. Requires -EvidenceManifestPath or -LogPath for the evidence directory. Included by -KitchenSink; an explicit -RemoveLegacyMdmResidue:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveLegacyMdmResidue,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing device join identity residue from the mounted image: delete the SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD subkey (claim C-0054 SOURCED: Microsoft Entra hybrid registration reads the tenant ID and domain name from this subkey), the SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin subtree (claim C-0059 SOURCED-THIRD-PARTY: Microsoft Q&A answers place workplace-join tenant info under the HKLM mirror of the HKCU path), and the SYSTEM control-set Control\CloudDomainJoin\JoinInfo and Control\CloudDomainJoin\TenantInfo subtrees (claim C-0058 SOURCED-THIRD-PARTY for JoinInfo; claim C-0055 SOURCED: Microsoft documents stale old-tenant values surviving under CloudDomainJoin\TenantInfo after an improper unjoin). Presence-guarded per target; the CDJ parent, the CloudDomainJoin parent, and every other join key are preserved; snapshot to evidence JSON first, reg.exe DELETE /f per subtree, readback; zero targets anywhere stays NotApplicable. Default off: local join state is deleted (restore = working copy); server-side Entra/Intune device objects are never touched (Tier C) and dsregcmd /leave remains an operator-run endpoint procedure. Per-user HKCU WorkplaceJoin/NTUSER profiles are not addressed (documented). Included by -KitchenSink; an explicit -RemoveDeviceJoinIdentity:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveDeviceJoinIdentity,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing tenant-bound Windows Autopilot profile residue from the mounted image: delete the documented value names AadTenantId, CloudAssignedTenantDomain, CloudAssignedTenantId, TenantMatched and CloudAssignedOobeConfig under SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot (claim C-0056 SOURCED: Microsoft documents this key as the store for profile settings received from the Autopilot deployment service), and delete the staged profile file Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json when present (claim C-0060 SOURCED: Microsoft documents the exact file name and its deletion by the existing-devices task sequence). Values-only under the registry key - the key itself and the IsAutopilotDisabled diagnostic value are never deleted; file target reparse-point guarded; snapshot to evidence JSON first, reg.exe DELETE /v per value plus Remove-Item for the exact-name file, readback; zero targets anywhere stays NotApplicable. Default off: Autopilot registration/assignment is server-side (Tier C, never changed) and undocumented AutopilotSettings/PolicyCache/APv2 surfaces are deliberately not written (third-party reverse-engineered, documented in docs). Restore = snapshot re-create or working copy. Included by -KitchenSink; an explicit -RemoveAutopilotProfileResidue:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveAutopilotProfileResidue,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing Intune Management Extension (IME) agent files and registry state from the mounted image: delete the mounted-image directories Program Files (x86)\Microsoft Intune Management Extension, Program Files\Microsoft Intune Management Extension and ProgramData\Microsoft\IntuneManagementExtension when present (claim C-0057 SOURCED: Microsoft names the Program Files (x86) install directory via its config file and the ProgramData data/logs directory), plus the SOFTWARE\Microsoft\IntuneManagementExtension subtree (claim WS2-IME-006 UNVERIFIED community-consistent - stated as opt-in with no runtime-effect claim). Presence-guarded per target; reparse-point guarded; bounded metadata snapshot first; reg.exe DELETE /f for the registry subtree and Remove-Item for the directories; readback; zero targets anywhere stays NotApplicable. The IntuneManagementExtension SERVICE is NOT written here (use -DisableRemoteManagementServices; service disable is already SOURCED C-0027); Windows\IMECache and per-user IME state are not addressed (documented). Default off: Win32 app/script deployment stops working (restore = working copy or Intune re-provision). Included by -KitchenSink; an explicit -RemoveIntuneManagementExtension:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveIntuneManagementExtension,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing network profile residue from the mounted image: delete WLAN profile XML files under ProgramData\Microsoft\Wlansvc\Profiles\Interfaces (claim C-0061 SOURCED-THIRD-PARTY: community and Microsoft-hosted forum documentation of the store path and of XML-file deletion; the source states the path is not officially documented), the per-interface Profiles registry subtrees under SOFTWARE\Microsoft\WLansvc\Interfaces (claim C-0061), NetworkList profile subkeys under SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles (claim C-0062 SOURCED-THIRD-PARTY: Microsoft Q&A maps profile name/category/GUID subkeys there), and rasphone.pbk phonebooks at ProgramData\Microsoft\Network\Connections\Pbk plus each mounted user profile AppData\Roaming\Microsoft\Network\Connections\Pbk (claim C-0063 SOURCED-THIRD-PARTY: both paths, Windows recreates an empty file, file deletion removes the saved entries; the Windows-managed _hiddenPbk folder is deliberately excluded). Component reparse-point guards; bounded metadata snapshot (network-residue-prestate-<runid>.json: per-file length/sha256 + registry records) before any write; reg.exe DELETE /f per registry target and Remove-Item for files; readback refuses survivors; zero targets stays NotApplicable. Machine WinINET/WinHTTP proxy values are NOT written here (claim C-0066 SOURCED: Microsoft says do not manually edit the WinHttpSettings binary; proxy reset stays a documented runtime operator step). Default off: saved Wi-Fi/VPN/dial-up connections and network category metadata are removed (restore = snapshot or working copy; saved credentials must be re-entered). Included by -KitchenSink; an explicit -RemoveNetworkResidue:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveNetworkResidue,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing baked-in provisioning packages from the mounted image: delete only *.ppkg files under Recovery\Customizations and ProgramData\Microsoft\Provisioning (recursive, extension-filtered; every other file untouched) - claim C-0052 SOURCED: Microsoft documents that the provisioning engine always applies packages persisted in C:\Recovery\Customizations, copies acquired packages to %ProgramData%\Microsoft\Provisioning, always applies image-embedded packages during the Windows Setup OOBE pass regardless of signature, and that runtime settings applied from packages include bootstrapping MDM enrollment. Component reparse-point guards; bounded metadata snapshot (provisioning-packages-prestate-<runid>.json: path/length/sha256; package contents are never opened, preserving the inventory redaction policy); Remove-Item per file; readback confirms no *.ppkg remains under either root; zero targets stays NotApplicable. Functionality limit: OEM/factory-reset customizations carried as ppkgs are lost (restore = snapshot/working copy); registered-runtime package removal stays the Settings > Accounts > Access work or school operator step on a running device. Default off: image-embedded provisioning packages are removed so OOBE cannot apply them. Included by -KitchenSink; an explicit -RemoveProvisioningPackages:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveProvisioningPackages,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing applied-policy tattoo records from the mounted SOFTWARE hive: delete the SOFTWARE\Microsoft\PolicyManager\current\device subtree (claims C-0064 SOURCED-THIRD-PARTY: current\device holds the merged values the OS is currently applying, per provider under providers\<EnrollmentGUID>; C-0065 SOURCED-THIRD-PARTY: community workaround deletes exactly this key to clear tattoos that survived unassignment). Scope-guarded: only the current\device subtree is targeted - the current parent, PolicyManager\providers and PolicyManager\AdmxInstalled remain -RemoveEnrollmentResidue scope, PolicyManager\AdmxDefault is untouched (defaults, attribution unclear), and SOFTWARE\Policies tenant-pushed keys are never auto-deleted (attribution overlaps the hardening catalogue; operator review). Bounded snapshot (policy-tattoo-prestate-<runid>.json) before any write; reg.exe DELETE /f of the device subtree; readback refuses survivors; zero targets stays NotApplicable. Bytes-only claim: whether the OS re-derives values from remaining sources is an R7 observation. Default off: records of previously applied policy are removed. Included by -KitchenSink; an explicit -RemovePolicyTattoo:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemovePolicyTattoo,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing enrollment scheduled-task registry cache entries from the mounted SOFTWARE hive: delete the TaskCache\Tree\Microsoft\Windows\EnterpriseMgmt and TaskCache\Tree\Microsoft\Windows\EnterpriseMgmtNonCritical subtrees plus every Id-linked canonical-GUID entry under TaskCache\Tasks (claim TASKCACHE-STRUCT-001 SOURCED-THIRD-PARTY: Tree\<task path> holds Id/Index/SD and Tasks\{GUID} holds the task record; the pairing is documented by the Microsoft Tarrask analysis). Ids are collected from the Tree walk before any delete (canonical [8,4,4,4,12] shape only); bounded snapshot (enrollment-task-cache-prestate-<runid>.json) before any write; each Tree root subtree and Tasks\{GUID} key is deleted with DELETE and read rights only (reg.exe is refused on these keys; no ownership or ACL change); readback refuses survivors; zero targets stays NotApplicable. Task XML files are NOT written here - execution disable remains -DisableEnrollmentTasks scope (XML Settings/Enabled=false); whether a cacheless task file is invisible or unloadable at runtime is an R7 observation (tarrask shows SD removal hides a task while it keeps running, so execution stop never relies on this switch). Default off: enrollment-task registry residue is removed. Included by -KitchenSink; an explicit -RemoveEnrollmentTaskCache:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveEnrollmentTaskCache,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to removing WAM/token-broker cache residue from the mounted image: delete per-profile AppData\Local\Microsoft\TokenBroker\Cache *.tbres files, the AppData\Local\Microsoft\OneAuth and AppData\Local\Microsoft\IdentityCache folders, and the bounded AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker subtrees when present (claims C-0067 SOURCED: Microsoft FSLogix documentation names the TokenBroker and Microsoft.AAD.BrokerPlugin package directories as Microsoft Entra ID broker directories; C-0068 SOURCED-THIRD-PARTY: Microsoft staff Q&A directs clearing the TokenBroker\Cache .tbres store; C-0069 SOURCED-THIRD-PARTY: Microsoft Q&A documents OneAuth/IdentityCache removal with recreation in the background; C-0070 SOURCED-THIRD-PARTY: Microsoft Q&A locates the broker accounts cache at the AC\TokenBroker subtree). Component reparse-point guards; bounded metadata snapshot (token-cache-prestate-<runid>.json: redacted profile ID, surface, kind, length, last-write only) before any write; token file contents are never opened, read, hashed or copied; Remove-Item per target; readback refuses survivors; zero targets stays NotApplicable. Never targeted: the machine systemprofile CloudAPCache (no sourced safe-removal procedure - inventory only), the Microsoft.AAD.BrokerPlugin package root (only the AC\TokenBroker subtree), CloudExperienceHost, Credential Manager, and any token contents. Functionality limit: cached sign-in state is discarded - users re-authenticate after first boot; removal is not restorable (caches regenerate; restore = working copy). Default off: per-user WAM/token-broker cache residue is removed. Included by -KitchenSink; an explicit -RemoveTokenCache:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $RemoveTokenCache,
    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to exporting the committed servicing result to a sibling *-compressed.wim with DISM /Export-Image /Compress:Max /CheckIntegrity and reporting its SHA-256 (spec section 3 step 12), 21st increment. Additive only: the committed working copy is never modified; an existing destination is refused, never overwritten; a failed export leaves the committed copy intact. Default off: no extra compressed copy is produced (disk-cost opt-in). Included by -KitchenSink; an explicit -ExportCompressedCopy:$false alongside -KitchenSink opts that one out.', ParameterSetName = 'OfflineImage')]
    [switch] $ExportCompressedCopy,

    [Parameter(Mandatory = $false, HelpMessage = 'Opt in to writing NoAutoRebootWithLoggedOnUsers=1 (W1-0131). Default off since the repository review.', ParameterSetName = 'OfflineImage')]
    [switch] $EnableNoAutoReboot,

    [Parameter(Mandatory = $false, HelpMessage = 'AllowTelemetry value 0, 1, or 3 (default 0).', ParameterSetName = 'OfflineImage')]
    [ValidateSet(0, 1, 3)]
    [int] $AllowTelemetryValue = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Delivery Optimization mode (default 0 = HTTP only).', ParameterSetName = 'OfflineImage')]
    [ValidateSet(0, 1, 2, 3, 99, 100)]
    [int] $DODownloadMode = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Feature-update deferral in days (default 30).', ParameterSetName = 'OfflineImage')]
    [ValidateRange(0, 365)]
    [int] $DeferFeatureDays = 30,

    [Parameter(Mandatory = $false, HelpMessage = 'Quality-update deferral in days (default 0).', ParameterSetName = 'OfflineImage')]
    [ValidateRange(0, 30)]
    [int] $DeferQualityDays = 0,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional feature-update pin, e.g. 24H2.', ParameterSetName = 'OfflineImage')]
    [ValidateScript({ [string]::IsNullOrEmpty($_) -or $_ -match '^\d{2}H[12]$' })]
    [string] $TargetReleaseVersionInfo,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional log file path.')]
    [string] $LogPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional expected SHA-256 of the source image. If supplied, the script refuses to service the image when its computed hash differs (Part 11 step 1).', ParameterSetName = 'OfflineImage')]
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation')]
    [ValidateScript({ if ([string]::IsNullOrEmpty($_)) { return $true }; if ($_ -match '^[0-9a-fA-F]{64}$') { return $true }; throw 'ReferenceSha256 must be a 64-character hexadecimal SHA-256 value.' })]
    [string] $ReferenceSha256,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional evidence-manifest path (JSON-lines). Written once, never overwritten. Emitted only on non-WhatIf runs (Part 11 step 9).', ParameterSetName = 'OfflineImage')]
    [string] $EvidenceManifestPath,

    # Read-only host-side judgement of a Verify-AfterSetup.cmd output folder.
    [Parameter(Mandatory = $true, ParameterSetName = 'VerificationEvidence', HelpMessage = 'Folder written by Verify-AfterSetup.cmd on the set-up machine; evaluated read-only on this host.')]
    [ValidateNotNullOrEmpty()]
    [string] $VerificationEvidencePath,

    [Parameter(Mandatory = $false, ParameterSetName = 'VerificationEvidence', HelpMessage = 'Optional new JSON report path; an existing file is never overwritten.')]
    [string] $VerificationReportPath,

    # Read-only host-side comparison of two firmware observation snapshots.
    [Parameter(Mandatory = $true, ParameterSetName = 'SnapshotComparison', HelpMessage = 'Baseline inventory.json written by the operator-run assessment.')]
    [ValidateNotNullOrEmpty()]
    [string] $BaselineObservation,

    [Parameter(Mandatory = $true, ParameterSetName = 'SnapshotComparison', HelpMessage = 'SHA-256 of the baseline snapshot file.')]
    [ValidateNotNullOrEmpty()]
    [string] $BaselineObservationHash,

    [Parameter(Mandatory = $true, ParameterSetName = 'SnapshotComparison', HelpMessage = 'Later inventory.json of the same firmware target.')]
    [ValidateNotNullOrEmpty()]
    [string] $CurrentObservation,

    [Parameter(Mandatory = $true, ParameterSetName = 'SnapshotComparison', HelpMessage = 'SHA-256 of the current snapshot file.')]
    [ValidateNotNullOrEmpty()]
    [string] $CurrentObservationHash,

    [Parameter(Mandatory = $false, ParameterSetName = 'SnapshotComparison', HelpMessage = 'Allow a different firmware target and label the result research only.')]
    [switch] $CrossPlatformComparison,

    [Parameter(Mandatory = $false, ParameterSetName = 'SnapshotComparison', HelpMessage = 'Optional new JSON report path; an existing file is never overwritten.')]
    [string] $ComparisonReportPath,

    # Tier B: stage the post-setup verification kit into the mounted image during
    # WS1 apply (default off). Nothing is registered to run automatically.
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineImage')]
    [switch] $StageFirstBootPayload,

    # Read-only UEFI/NVRAM firmware assessment mode used with -StageFirstBootPayload
    # (v8.0.0 SAFE-03/FW-15/FW-23: default Off; destructive V5 modes removed with no hidden alias).
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineImage', HelpMessage = 'Read-only firmware evidence mode: Off (default), Inventory, RecoveryAssessment, Compare, or VerifyLifecycle.')]
    [ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]
    [string] $NvramMode = 'Off',

    # -KitchenSink meta-switch: one flag enables every non-mutually-exclusive
    # explicit opt-in (operator directive, 19th increment): the reversible
    # capability switches (-Backup, -EnableWorkplacePageHide,
    # -EnableStoreAutoUpdateRestriction, -EnableNetworkProtection,
    # DisableRemoteManagementServices - anti-MDM service disable, Start=4,
    # presence-guarded; SetOobeUnattendAnswers - OOBE unattend answers;
    # DisableEnrollmentTasks - EnterpriseMgmt task disable;
    # ExportCompressedCopy - post-commit /Compress:Max export), the
    # default-off catalogue gates (EnableBlockNtlm, EnableCompatibilityPolicies,
    # EnableBiometricPolicy, EnableRemoteManagementWinRM, EnableNoAutoReboot),
    # the unverified options (EnableUnverifiedWpbtValue,
    # EnableUnverifiedWorkplaceJoinValue, EnableUnsourcedCatalogueRows - rows
    # keep their UNVERIFIED/VERIFIED-LOCAL labels and limitations), and the
    # runtime-staging opt-ins (StageFirstBootPayload and
    # read-only NvramMode Inventory; destructive V5 modes removed per SAFE-03).
    # Expanded in Main by post-bind variable assignment (community pattern, SO
    # 75302321): every reader consumes the variables directly, never
    # $PSBoundParameters[name] (presence-only, breaks for meta-switches).
    # Excluded by design: Skip* (scope reducers - mutually exclusive with
    # maximum scope), -Discard (mode selector), -Force (rejected: backups are
    # never overwritten), -SkipVerification (weakens verification), WS2 set
    # parameters (Phase/PlanPath/authorizations/risk-gate acknowledgments -
    # fact assertions in a different workstream), and operator-supplied value
    # parameters such as -EgressBlockListPath (values are never invented).
    [Parameter(Mandatory = $false, HelpMessage = 'Convenience meta-switch: enables every non-mutually-exclusive explicit opt-in in one flag - the reversible capability switches (-Backup, -EnableWorkplacePageHide, -EnableStoreAutoUpdateRestriction, -EnableNetworkProtection, -DisableRemoteManagementServices, -SetOobeUnattendAnswers, -DisableEnrollmentTasks, -DisableMdmPlatformServices, -RemoveCompanyPortalAppx, -DisableEnrollmentUriHandler, -RemoveEnrollmentResidue, -RemoveMdmEnrollmentCertificates, -RemoveLegacyMdmResidue, -RemoveDeviceJoinIdentity, -RemoveAutopilotProfileResidue, -RemoveIntuneManagementExtension, -RemoveNetworkResidue, -RemoveProvisioningPackages, -RemovePolicyTattoo, -RemoveEnrollmentTaskCache, -RemoveTokenCache, -ExportCompressedCopy), the default-off catalogue gates (-EnableBlockNtlm, -EnableCompatibilityPolicies, -EnableBiometricPolicy, -EnableRemoteManagementWinRM, -EnableNoAutoReboot), the unverified options (-EnableUnverifiedWpbtValue, -EnableUnverifiedWorkplaceJoinValue, -EnableUnsourcedCatalogueRows; rows keep their evidence labels), and the runtime-staging opt-ins (-StageFirstBootPayload, read-only -NvramMode Inventory; destructive firmware modes removed per v8.0.0 SAFE-03). Never set: Skip* scope reducers (any operator-supplied Skip* still wins at catalogue-filter time), -Discard (mode selector), -Force (rejected), -SkipVerification (weakens verification), WS2 set parameters (Phase/PlanPath/authorizations/risk-gate), and operator-supplied value parameters (e.g. -EgressBlockListPath - values are never invented); an explicit -<name>:$false alongside -KitchenSink opts that one out, and an explicit -NvramMode:<value> keeps the operator mode.', ParameterSetName = 'OfflineImage')]
    [switch] $KitchenSink,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip post-write verification only in discard rehearsal; commit is refused.', ParameterSetName = 'OfflineImage')]
    [switch] $SkipVerification,

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten.', ParameterSetName = 'OfflineImage')]
    [switch] $Force,

    [Parameter(Mandatory = $true, ParameterSetName = 'OfflineRemediation', HelpMessage = 'WS2 phase. Inventory, Plan, Verify and Rollback never commit; only an authorized Apply does.')]
    [ValidateSet('Inventory', 'Plan', 'Apply', 'Verify', 'Rollback')]
    [string] $Phase,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $OutputDirectory,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $PlanPath,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string] $PlanHash,

    [Parameter(ParameterSetName = 'OfflineRemediation', HelpMessage = 'Acknowledge that an independently verified recovery source exists for the mounted image (discard path or verified working-copy backup).')]
    [switch] $OfflineRecoverySourceAvailable,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [switch] $RiskGateOverride,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [ValidateSet('AuthorizedIRPlan', 'DisposableLab', 'OtherDocumentedReason')]
    [string] $RiskGateOverrideReason,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [ValidateNotNullOrEmpty()]
    [string] $InventoryPath,

    [Parameter(ParameterSetName = 'OfflineRemediation')]
    [switch] $SkipCertificateInventory,

    # --- OfflineRemediation parameter set (WS2 against a mounted working copy / "WHIM") ---
    # The run owns the mount: it copies -ImageFile, mounts the copy and loads its hives, then
    # hands WS2 a transaction handle. WS2 inventories files + loaded offline hives, plans
    # image-applicable config (no live incident selection), applies only WS1-permitted
    # catalogue/re-enrollment-reduction values, and refuses prohibited artifact deletion.
    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation', HelpMessage = 'Authorize the offline Apply of selected re-enrollment-reduction policy values to the mounted image.')]
    [switch] $AuthorizeOfflineApply,

    [Parameter(Mandatory = $false, ParameterSetName = 'OfflineRemediation', HelpMessage = 'Authorize writing the sourced re-enrollment-reduction policy values to the mounted image.')]
    [switch] $AuthorizeOfflinePolicyWrite
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Script state (for cleanup in finally)
# ---------------------------------------------------------------------------
$script:LogPathResolved = $null
$script:MountDirPath = $null
$script:MountDirCreatedByScript = $false
$script:ScratchDirPath = $null
$script:Mounted = $false
$script:MountAttempted = $false
$script:MountResidueDetected = $false
$script:SystemHiveLoaded = $false
$script:SoftwareHiveLoaded = $false
$script:DefaultUserHiveLoaded = $false
$script:Committed = $false
$script:CommitAttempted = $false
$script:DiscardAttempted = $false
$script:DiscardCompleted = $false
$script:OperationCompleted = $false
$script:ExitCode = 0
# Version contract (spec section 1): file name, this constant, the evidence
# manifest script_version and the emitted payload banner must agree or the run
# aborts at preflight (Assert-VersionDeclarationAgreement).
$Script:Version = '2.0.0'
# WS2 approval policy: how long a reviewed Plan stays usable, and how long the
# authority one Apply run derives from it stays valid before the commit.
$script:WS2PlanLifetimeDays = 30
$script:WS2AuthorizationLifetimeHours = 12
$script:SourceSha256 = $null
$script:SourceImageFile = $null
$script:SourceRecoveryVerified = $null
$script:WorkingCopyPathResolved = $null
$script:WorkingCopyHashVerified = $false
$script:EvidenceRows = [System.Collections.ArrayList]::new()
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]::new()
$script:WpbtEvidence = $null
# Always-defined auxiliary-action summaries (egress rules, Automatic-Device-Join
# task, Settings page hide) so the manifest and nested phase records never
# reference an unset variable under Set-StrictMode.
$script:EgressRules = @()
$script:EgressResults = @()
$script:EgressPrestatePath = $null
$script:DeviceJoinTaskResult = $null
# Anti-MDM remote-management service targets (20th increment): presence-guarded
# Start=4 writes under the offline SYSTEM hive, opt-in via
# -DisableRemoteManagementServices. Claims C-0024..C-0027 (UNVERIFIED, opt-in);
# boot-critical/never-disable services (RpcSs, HTTP, Lanman*, wuauserv, WinDefend,
# BFE, ...) are excluded by this explicit name list.
$script:RemoteManagementServiceTargets = @(
    @{ Name = 'WinRM'; Claim = 'C-0024' },
    @{ Name = 'RemoteRegistry'; Claim = 'C-0025' },
    @{ Name = 'PushToInstall'; Claim = 'C-0026' },
    @{ Name = 'CcmExec'; Claim = 'C-0027' },
    @{ Name = 'IntuneManagementExtension'; Claim = 'C-0027' }
)
$script:RemoteManagementServicesEvidence = @()
# Anti-MDM MDM platform service targets (23rd increment; OMADMClient added
# 24th increment): presence-guarded Start=4 writes under the offline SYSTEM
# hive, opt-in via -DisableMdmPlatformServices. Claims C-0035/C-0036 (SOURCED
# service identity and role, MicrosoftDocs service-guidelines table), C-0037
# (SOURCED-THIRD-PARTY dcsvc service name) and C-0044 (SOURCED-THIRD-PARTY
# OMADMClient service name from the same Patch My PC article; the MicrosoftDocs
# table has no OMADMClient row - absence recorded in the claim limits).
# Boot-critical and
# never-disable services stay excluded by this explicit name list.
$script:MdmPlatformServiceTargets = @(
    @{ Name = 'dmwappushservice'; Claim = 'C-0035'; Label = 'SOURCED' },
    @{ Name = 'DmEnrollmentSvc'; Claim = 'C-0036'; Label = 'SOURCED' },
    @{ Name = 'dcsvc'; Claim = 'C-0037'; Label = 'SOURCED-THIRD-PARTY' },
    @{ Name = 'OMADMClient'; Claim = 'C-0044'; Label = 'SOURCED-THIRD-PARTY' }
)
$script:MdmPlatformServicesEvidence = @()
$script:CompanyPortalAppxResults = @()
$script:EnrollmentUriHandlerEvidence = $null
$script:EnrollmentResidueEvidence = $null
$script:MdmEnrollmentCertificatesEvidence = $null
$script:LegacyMdmResidueEvidence = $null
$script:DeviceJoinIdentityEvidence = $null
$script:AutopilotProfileResidueEvidence = $null
$script:IntuneManagementExtensionEvidence = $null
$script:NetworkResidueEvidence = $null
$script:ProvisioningPackagesEvidence = $null
$script:PolicyTattooEvidence = $null
$script:EnrollmentTaskCacheEvidence = $null
$script:TokenCacheEvidence = $null
$script:OobeAnswersResult = $null
$script:EnrollmentTaskResults = @()
$script:WorkplacePageHideEvidence = $null
# Rows whose catalogue label is UNVERIFIED. Populated by Get-PolicyCatalog and
# disclosed in the plan/preview, the log and the evidence envelope so an operator
# cannot write an unverified value without being told.
$script:CatalogueUnverifiedRows = [System.Collections.ArrayList]::new()
$script:CatalogueRowsRequiringBeforeFirstBoot = 0
$script:CatalogueRowsWithRuntimeGate = 0
$script:CatalogueSelectedCount = 0
$script:CatalogueSnapshot = $null
$script:FinalImageSha256 = $null
$script:ManifestPathResolved = $null
$script:NestedWs2Phases = New-Object System.Collections.ArrayList
$script:EvidenceManifestWritten = $false
$script:WriteSuccess = 0
$script:WriteFailed = 0
$script:VerifyPassed = 0
$script:VerifyFailed = 0
$script:StartTime = Get-Date
$runId = [guid]::NewGuid().ToString('N')
$script:SystemHiveName = 'OWH_SYS_' + $runId
$script:SoftwareHiveName = 'OWH_SOFT_' + $runId
$script:DefaultUserHiveName = 'OWH_USR_' + $runId
$script:ServicingJournal = $null
# TX-06 cleanup contract, recorded with every mount.
$script:MountCleanupContract = 'Commit only after every owned hive is unloaded and verification passes; otherwise discard. Never discard after a commit attempt. Keep a mount with a loaded hive, or one DISM still lists, for manual recovery.'
# Always-defined evidence summaries so the manifest never references an unset variable.
$script:TargetMetadata = [ordered]@{ status = 'not-read' }
$script:DefaultUserProfileSummary = [ordered]@{ status = 'not-read' }
$script:ImageShapeClassification = [ordered]@{ Shape = 'unclassified'; SignalCount = 0; Evidence = @() }
$script:ClassRegistrySnapshot = $null
$script:RegExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\reg.exe' } else { $null }
$script:DismExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\dism.exe' } else { $null }

# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------
function Write-StatusLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string] $Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Info', 'Warning', 'Error', 'Success', 'Verbose')]
        [string] $Level = 'Info'
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        'Warning'  { Write-Host $line -ForegroundColor Yellow }
        'Error'    { Write-Host $line -ForegroundColor Red }
        'Success'  { Write-Host $line -ForegroundColor Green }
        'Verbose'  { Write-Verbose $line }
        default    { Write-Host $line }
    }

    if (-not [string]::IsNullOrEmpty($script:LogPathResolved)) {
        try {
            Add-FileLine -Path $script:LogPathResolved -Line $line -Confirm:$false
        }
        catch {
            # Logging must never break servicing; warn once to console only.
            Write-Host "[$timestamp] [Warning] Could not write to log file '$($script:LogPathResolved)': $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Get-FileSystemProviderPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    # Translate PowerShell-only drives before passing paths to .NET and DISM.
    # Reject other providers instead of interpreting their internal paths as
    # filesystem paths. Translation does not resolve physical aliases/reparse points.
    $provider = $null
    $drive = $null
    $result = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($null -eq $provider -or $provider.Name -ne 'FileSystem') {
        throw "Path must use the FileSystem provider: '$Path'."
    }
    return $result
}

function Assert-WindowsHost {
    [CmdletBinding()]
    param()

    # NOTE: Do NOT reference $PSEdition here. It does not exist in Windows PowerShell 5.1,
    # and under Set-StrictMode -Version Latest referencing it throws. Use .NET OS detection
    # (works identically on 5.1 and 7.x) plus $PSVersionTable.Platform hashtable access (safe).
    $windowsHost = $false
    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        $windowsHost = $true
    }
    else {
        try {
            $platform = $PSVersionTable.Platform
        }
        catch {
            $platform = $null
        }
        if ($platform -eq 'Win32NT') {
            $windowsHost = $true
        }
    }

    if (-not $windowsHost) {
        throw 'Microsoft Windows is required to run Disable-WpbtExecution (DISM.exe and reg.exe are Windows-only).'
    }
}

function Assert-Administrator {
    [CmdletBinding()]
    param()

    $principal = [System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Elevated (Administrator) permissions are required to run Disable-WpbtExecution. Start PowerShell with "Run as administrator".'
    }
}

function Assert-NativeArgumentFragment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [AllowEmptyString()]
        [string[]] $ArgumentList
    )

    # Windows PowerShell 5.1 does not quote native arguments. It joins the parsed
    # arguments into one space-separated command line, which the target program then
    # re-splits with the C runtime / CommandLineToArgvW rules. Each fragment must
    # therefore re-parse as exactly one token. Backslashes immediately before a double
    # quote are escape characters for that parser, so a fragment whose trailing quote
    # is backslash-escaped (for example a quoted path ending in '\') would absorb the
    # next argument; empty arguments are dropped outright. See README.md for sources.
    if ($null -eq $ArgumentList) { return }
    for ($argumentIndex = 0; $argumentIndex -lt $ArgumentList.Count; $argumentIndex++) {
        $fragment = $ArgumentList[$argumentIndex]
        if ($null -eq $fragment) {
            throw "Native argument $argumentIndex is null; pass an explicit string."
        }
        if ($fragment.Length -eq 0) {
            throw "Native argument $argumentIndex is empty; Windows PowerShell 5.1 drops empty native arguments, so the argument list would shift."
        }

        $inQuotes = $false
        $tokenCount = 0
        $position = 0
        $length = $fragment.Length
        while ($position -lt $length) {
            $character = $fragment[$position]
            if ($character -eq [char]32 -or $character -eq [char]9) {
                $position++
                continue
            }
            $tokenCount++
            while ($position -lt $length) {
                $character = $fragment[$position]
                if ($character -eq [char]92) {
                    $backslashes = 0
                    while ($position -lt $length -and $fragment[$position] -eq [char]92) {
                        $backslashes++
                        $position++
                    }
                    if ($position -lt $length -and $fragment[$position] -eq [char]34) {
                        if (($backslashes % 2) -eq 1) {
                            throw "Native argument $argumentIndex ('$fragment') contains a backslash-escaped double quote; it cannot re-parse as one token."
                        }
                        $inQuotes = -not $inQuotes
                        $position++
                    }
                    continue
                }
                if ($character -eq [char]34) {
                    $inQuotes = -not $inQuotes
                    $position++
                    continue
                }
                if (-not $inQuotes -and ($character -eq [char]32 -or $character -eq [char]9)) {
                    break
                }
                $position++
            }
        }

        if ($inQuotes) {
            throw "Native argument $argumentIndex ('$fragment') has an unmatched double quote; the fragment would absorb later arguments."
        }
        if ($tokenCount -ne 1) {
            throw "Native argument $argumentIndex ('$fragment') parses as $tokenCount tokens; each native argument must parse as exactly one token. Wrap a value containing spaces in embedded double quotes."
        }
    }
}

function Format-NativeArgumentForLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]] $ArgumentList
    )
    foreach ($argument in @($ArgumentList)) {
        if ($null -eq $argument) { continue }
        if ($argument -match '\s') {
            '"' + ($argument -replace '"', '\"') + '"'
        }
        else {
            $argument
        }
    }
}

function Invoke-NativeCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $FilePath,

        [Parameter(Mandatory = $false)]
        [string[]] $ArgumentList = @(),

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    Assert-NativeArgumentFragment -ArgumentList $ArgumentList
    Write-StatusLog "Running: $Description" -Level Verbose
    $logArguments = Format-NativeArgumentForLog -ArgumentList $ArgumentList
    Write-StatusLog "  $FilePath $logArguments" -Level Verbose

    # In Windows PowerShell 5.1 native stderr may become a terminating error
    # when redirected by a caller using Stop. Inspect the process exit code instead.
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { throw "Native executable not found: '$FilePath'." }
    $savedPreference = $ErrorActionPreference
    $nativeStderrPath = $null
    $code = $null
    try {
        $ErrorActionPreference = 'Continue'
        # Capture native stderr (F8): merge into the success stream and tee to a temp file so
        # DISM/reg diagnostics survive into the failure exception; host display is preserved.
        $nativeStderrPath = Join-Path $env:TEMP ('wim-servicer-native-' + [guid]::NewGuid().ToString('N') + '.log')
        & $FilePath @ArgumentList 2>&1 | Tee-Object -FilePath $nativeStderrPath
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    if ($null -eq $code) { throw "$Description did not return an exit code; the process may not have started." }
    if ($code -ne 0) {
        $nativeTail = ''
        if ($nativeStderrPath -and (Test-Path -LiteralPath $nativeStderrPath -PathType Leaf)) {
            $nativeTail = (@(Get-Content -LiteralPath $nativeStderrPath -Tail 12) -join [Environment]::NewLine)
        }
        $detail = "$Description failed with exit code $code ($FilePath $logArguments)."
        if ($nativeTail) { $detail = $detail + [Environment]::NewLine + 'Native stderr (tail):' + [Environment]::NewLine + $nativeTail }
        $detail = $detail + [Environment]::NewLine + 'See DISM/reg output above and C:\Windows\Logs\Dism\dism.log.'
        if ($nativeStderrPath) { Remove-Item -LiteralPath $nativeStderrPath -Force -ErrorAction SilentlyContinue }
        throw $detail
    }
    if ($nativeStderrPath -and (Test-Path -LiteralPath $nativeStderrPath -PathType Leaf)) {
        Remove-Item -LiteralPath $nativeStderrPath -Force -ErrorAction SilentlyContinue
    }
}

function Get-DismAppxPackageName {
    # DISM /English lists each provisioned package as "PackageName : <full name>".
    [CmdletBinding()]
    param([AllowNull()][object[]] $Lines)
    foreach ($line in @($Lines)) {
        if ([string]$line -match '^\s*PackageName\s*:\s*(\S+)\s*$') { $Matches[1] }
    }
}

function Get-ImageIndexList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath
    )

    Write-StatusLog "Listing images in '$WimPath' ..."
    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Get-ImageInfo', "/ImageFile:`"$WimPath`"") -Description 'DISM /Get-ImageInfo'
}

function Test-ImageIndexValid {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath,

        [Parameter(Mandatory = $true)]
        [int] $ImageIndex
    )

    # DISM returns non-zero for an invalid index. Display its detailed information
    # to the host for manual review without leaking it into the function result.
    # Do not parse localized text or treat a successful query as target validation.
    Write-StatusLog "Validating and displaying details for index $ImageIndex ..."
    try {
        Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Get-ImageInfo', "/ImageFile:`"$WimPath`"", "/Index:$ImageIndex") -Description "DISM /Get-ImageInfo index $ImageIndex" | Out-Host
    }
    catch {
        throw "Could not validate image index $ImageIndex for '$WimPath': $($_.Exception.Message)"
    }
}

function Resolve-ImageIndex {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $WimPath,

        [Parameter(Mandatory = $true)]
        [int] $RequestedIndex
    )

    # DISM writes its own diagnostics even for /Get-ImageInfo. Strict preview must
    # not launch it; real servicing below still lists and validates the chosen index.
    if ($WhatIfPreference) {
        if ($RequestedIndex -lt 1) { throw 'Preview requires -Index with a positive value; native DISM enumeration is suppressed.' }
        Write-StatusLog "Preview: requested index $RequestedIndex; native DISM index/metadata validation is deferred to real servicing." -Level Warning
        return $RequestedIndex
    }

    Get-ImageIndexList -WimPath $WimPath | Out-Host

    if ($RequestedIndex -gt 0) {
        Test-ImageIndexValid -WimPath $WimPath -ImageIndex $RequestedIndex
        return $RequestedIndex
    }

    # Interactive fallback: redirected stdin is rejected, but this check is not a general host-interactivity test.
    if ([System.Console]::IsInputRedirected) {
        throw 'No -Index was supplied and stdin is redirected (non-interactive). Supply -Index explicitly.'
    }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $answer = Read-Host "Specify the index of the image on which to perform the disable operation (attempt $attempt of 3)"
        $parsed = 0
        if ([int]::TryParse($answer, [ref]$parsed) -and $parsed -ge 1) {
            try {
                Test-ImageIndexValid -WimPath $WimPath -ImageIndex $parsed
                return $parsed
            }
            catch {
                Write-StatusLog $_.Exception.Message -Level Warning
            }
        }
        else {
            Write-StatusLog "Invalid index '$answer'. Enter a positive 32-bit integer shown in the list above." -Level Warning
        }
    }

    throw 'Could not determine a valid image index after 3 attempts. Supply -Index explicitly.'
}

function Get-ServicerFileHash {
    # Why not Get-FileHash: it is a ShouldProcess cmdlet. With -WhatIf (or an inherited
    # $WhatIfPreference) it emits NOTHING, so `(Get-FileHash ...).Hash` throws
    # "The property 'Hash' cannot be found on this object" and the preview dies before it
    # can prove anything (observed in the preview gate, CI run 49078609624). Hashing is a
    # read: -WhatIf suppresses writes, not reads.
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Get-ServicerFileHash: path not found: $Path"
    }
    # Delegates to the shared WhatIf-safe implementation so the stream/crypto code exists once.
    # It returns upper-case hex, matching Get-FileHash -Algorithm SHA256 and downstream comparisons.
    return (Get-FileHashSha256Hex -Path $Path)
}

function Test-WimContainer {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $LiteralPath
    )

    # Windows Imaging Format (WIM / ESD / SWM) containers begin at offset 0 with an
    # 8-byte signature "MSWIM\0\0\0" (0x4D 0x53 0x57 0x49 0x4D 0x00 0x00 0x00).
    # SOURCED (WS1-FORMAT-INSPECT-001): Microsoft _WIMHEADER_V1_PACKED ImageTag[8]
    # == "MSWIM\0\0". ESD and the first SWM segment share this exact signature, so a
    # matching signature proves a WIM-family container, NOT a specific variant. This
    # inspection complements (does not replace) the extension check, satisfying
    # Part 11 step 2 (detect format by inspection, not by extension alone).
    $magic = [byte[]] @(0x4D, 0x53, 0x57, 0x49, 0x4D, 0x00, 0x00, 0x00)
    $buffer = New-Object 'byte[]' 8
    $stream = $null
    $byteLength = 0
    try {
        $stream = [System.IO.File]::OpenRead($LiteralPath)
        $byteLength = $stream.Length
        if ($byteLength -lt 8) {
            return [pscustomobject]@{
                LiteralPath = $LiteralPath; ByteLength = $byteLength; MagicBytes = ''
                IsWimFamily = $false; Reason = 'File is shorter than the 8-byte WIM header signature.'
            }
        }
        $read = $stream.Read($buffer, 0, 8)
        if ($read -ne 8) {
            return [pscustomobject]@{
                LiteralPath = $LiteralPath; ByteLength = $byteLength; MagicBytes = ''
                IsWimFamily = $false; Reason = 'Could not read the first 8 bytes of the file.'
            }
        }
    }
    catch {
        throw "Could not read '$LiteralPath' for WIM header inspection: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }

    $match = $true
    $hex = New-Object 'System.Text.StringBuilder'
    for ($i = 0; $i -lt 8; $i++) {
        $null = $hex.Append($buffer[$i].ToString('X2'))
        if ($buffer[$i] -ne $magic[$i]) { $match = $false }
    }

    return [pscustomobject]@{
        LiteralPath = $LiteralPath
        ByteLength  = $byteLength
        MagicBytes  = $hex.ToString()
        IsWimFamily = $match
        Reason      = if ($match) { '' } else { "Signature '$($hex.ToString())' does not match the WIM-family '4D5357494D000000'." }
    }
}

function Get-OfflineNestedWs2PhaseResults {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool] $RunCompleted,
        [Parameter(Mandatory = $true)][bool] $Committed,
        [Parameter(Mandatory = $true)][bool] $Discarded,
        [Parameter(Mandatory = $true)][bool] $VerificationEnabled,
        [Parameter(Mandatory = $true)][bool] $VerificationPassed,
        [Parameter(Mandatory = $true)][bool] $SourceHashRecorded,
        [Parameter(Mandatory = $true)][bool] $WorkingCopyHashVerified,
        [Parameter(Mandatory = $true)][bool] $HivesUnloaded,
        [Parameter(Mandatory = $true)][bool] $MountClean,
        [Parameter(Mandatory = $true)][bool] $RecoverySourceAvailable,
        [Parameter(Mandatory = $true)][bool] $ReductionAttempted,
        [Parameter(Mandatory = $true)][bool] $ValuesSelected
    )
    $inventoryStatus = if ($RunCompleted) { 'Inventoried' } else { 'Blocked' }
    $planStatus = if ($RunCompleted) { 'Planned' } else { 'Blocked' }
    $configurationStatus = if (-not $ReductionAttempted -and $RunCompleted) { 'NotApplicable' } elseif ($Committed -and $ReductionAttempted) { 'Applied' } elseif ($Discarded) { 'NotApplicable' } else { 'Blocked' }
    $verifyStatus = if (-not $VerificationEnabled -or -not $RunCompleted) { 'Blocked' } elseif (-not $ValuesSelected) { 'NotApplicable' } elseif ($VerificationPassed) { 'Applied' } else { 'Blocked' }
    $rollbackStatus = if ($Discarded) { 'Discarded' } elseif ($Committed) { 'NotApplicable' } else { 'Blocked' }
    $offlineRiskChecks = [ordered]@{
        source_hash_recorded = $SourceHashRecorded
        working_copy_hash_verified = $WorkingCopyHashVerified
        hive_cleanup_complete = $HivesUnloaded
        mount_cleanup_complete = $MountClean
        verification_passed = [bool]($VerificationEnabled -and $VerificationPassed)
        values_selected = $ValuesSelected
        commit_or_discard_resolved = [bool]($Committed -or $Discarded)
        recovery_source_available = $RecoverySourceAvailable
        reduction_attempted = $ReductionAttempted
    }
    $offlineRiskBlockers = @($offlineRiskChecks.GetEnumerator() | Where-Object { $_.Key -notin @('values_selected', 'reduction_attempted') -and -not $_.Value } | ForEach-Object { $_.Key })
    $riskGateStatus = if ($RunCompleted -and $offlineRiskBlockers.Count -eq 0) { 'Eligible' } else { 'Blocked' }
    $riskGateReason = if ($RunCompleted -and $offlineRiskBlockers.Count -eq 0) {
        'Offline image-risk checks passed for source integrity, working-copy integrity, hive/mount cleanup, verification, disposition, and recovery source. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    elseif ($offlineRiskBlockers.Count -gt 0) {
        'Offline image-risk gate blocked; checks not satisfied: ' + ($offlineRiskBlockers -join ', ') + '. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    else {
        'Offline image-risk gate blocked because the servicing run did not complete. Live sign-in, tenant, network, and EDR risks remain unassessable offline.'
    }
    return @(
        [pscustomobject]@{ phase = 'Inventory'; status = $inventoryStatus; reason = if ($RunCompleted) { 'Finite offline file and hive inventories ran; no live join, service, current-user, or token state was simulated.' } else { 'Servicing did not complete; inventory completeness is unknown.' } },
        [pscustomobject]@{ phase = 'Plan'; status = $planStatus; reason = if ($RunCompleted) { 'Image policy catalogue was selected for this offline image; no incident-specific enrollment was selected.' } else { 'No complete offline plan result is available because servicing did not complete.' } },
        [pscustomobject]@{ phase = 'RiskGate'; status = $riskGateStatus; reason = $riskGateReason; checks = $offlineRiskChecks },
        [pscustomobject]@{ phase = 'ArtifactRemoval'; status = 'Blocked'; reason = 'WS1 never automatically removes provisioning packages, certificates, or persistence findings (no catalogue-less auto-clean); no live enrollment linkage exists offline. Enrollment registry residue, MDM enrollment certificates, and legacy agent residue are removable ONLY through the explicit evidence-guarded opt-ins -RemoveEnrollmentResidue (24th increment, GUID-scoped), -RemoveMdmEnrollmentCertificates and -RemoveLegacyMdmResidue (25th increment, issuer/target-guarded), -RemoveDeviceJoinIdentity, -RemoveAutopilotProfileResidue and -RemoveIntuneManagementExtension (26th increment, join/Autopilot/IME target-guarded), and -RemoveNetworkResidue, -RemoveProvisioningPackages, -RemovePolicyTattoo and -RemoveEnrollmentTaskCache (27th increment, network/ppkg/policy-tattoo/task-cache target-guarded), and -RemoveTokenCache (28th increment, WAM/token-broker cache target-guarded); WS2 itself never removes them.' },
        [pscustomobject]@{ phase = 'ReEnrollmentReduction'; status = $configurationStatus; reason = if (-not $ReductionAttempted -and $RunCompleted) { 'No enrollment-reduction catalogue rows were selected; nothing was applied.' } elseif ($Committed) { 'Only the configured offline policy catalogue was committed; it does not guarantee future enrollment prevention.' } elseif ($Discarded) { 'Policy writes were made only in the temporary mount and then discarded; no serviced-image policy state remains.' } else { 'No committed configuration result is available.' } },
        [pscustomobject]@{ phase = 'Verify'; status = $verifyStatus; reason = if (-not $VerificationEnabled) { 'Value verification was explicitly skipped.' } elseif (-not $RunCompleted) { 'Verification did not pass or the run did not complete.' } elseif (-not $ValuesSelected) { 'No catalogue values were selected; there was nothing to reread.' } elseif ($VerificationPassed) { 'Configured values were reread before unload; runtime/OOBE behavior remains unverified.' } else { 'Verification did not pass or the run did not complete.' } },
        [pscustomobject]@{ phase = 'Rollback'; status = $rollbackStatus; reason = if ($Discarded) { 'Mounted changes were discarded; this does not restore any live endpoint state.' } elseif ($Committed) { 'No rollback was performed; use the verified backup/working copy recovery procedure if needed.' } else { 'Rollback outcome is unknown because servicing did not complete.' } }
    )
}

function Write-EvidenceManifest {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $ManifestPath,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Run
    )

    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($ManifestPath, 'Write the reserved offline evidence manifest')) { return }
    # Records reach this serializer in several shapes (a NotApplicable record has
    # no before/after hashes, a catalogue row no BlockedReason). Under strict mode
    # one missing field lost the whole manifest, so here it serializes as null.
    Set-StrictMode -Off
    # JSON-lines evidence manifest (Part 11 step 9): one JSON object per line.
    # Line 1 is the run envelope; subsequent lines are per-setting before/after
    # records. UTF-8 without BOM, LF line endings, to match the repository
    # convention and the JSON-lines spec. Writes never overwrite (caller has
    # already confirmed the path is absent via CreateNew semantics).
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $null = $lines.Add(($Run | ConvertTo-Json -Compress -Depth 4))

    foreach ($row in $script:EvidenceRows) {
        $record = [ordered]@{
            kind        = 'setting'
            hive        = $row.Hive
            path        = $row.Path
            name        = $row.Name
            type        = $row.Type
            desired     = $row.Desired
            before      = $row.Before
            before_kind = $row.BeforeKind
            after       = $row.After
            after_kind  = $row.AfterKind
            passed      = $row.Passed
            # Reviewable origin for the written value: catalogue id, CLAIMS.csv anchors,
            # evidence label and the runtime validation still owed. Without these the
            # manifest would record bytes with no traceable justification.
            catalogue_id      = $row.CatalogueId
            claims            = $row.Claims
            evidence_label    = $row.Label
            goal              = $row.Goal
            runtime_validation = $row.RuntimeValidation
            still_needs_runtime_validation = $true
            applicability = $row.Applicability
            blocked_reason = [string]$row.BlockedReason
            provenance_role = if ($row.ContainsKey('ProvenanceRole')) { $row.ProvenanceRole } else { 'STATIC-CATALOGUE' }
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    foreach ($phaseResult in $script:NestedWs2PhaseResults) {
        $record = [ordered]@{
            kind = 'nested_ws2_phase'
            phase = $phaseResult.phase
            status = $phaseResult.status
            reason = $phaseResult.reason
        }
        if ($phaseResult.PSObject.Properties.Name -contains 'checks') { $record['checks'] = $phaseResult.checks }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }
    # Keep JSONL phase records aligned with the envelope's First-boot staging phase
    # (only populated when Invoke-Ws1NestedWs2Phases ran while the mount was live).
    foreach ($outerPhase in $script:NestedWs2Phases) {
        if ($outerPhase.phase -eq 'First-boot staging') {
            $stagingRecord = [ordered]@{
                kind = 'nested_ws2_phase'
                phase = 'FirstBootStaging'
                status = [string]$outerPhase.result
                reason = [string]$outerPhase.reason
            }
            $null = $lines.Add(($stagingRecord | ConvertTo-Json -Compress -Depth 4))
        }
    }

    if ($null -ne $script:WpbtEvidence) {
        $w = $script:WpbtEvidence
        $record = [ordered]@{
            kind        = 'setting'
            hive        = $w.Hive
            path        = $w.Path
            name        = $w.Name
            type        = $w.Type
            desired     = $w.Desired
            before      = $w.Before
            before_kind = $w.BeforeKind
            after       = $w.After
            after_kind  = $w.AfterKind
            passed      = $w.Passed
            note        = $w.Note
            catalogue_id       = 'WPBT-DISABLEWPBTEXECUTION'
            claims             = @('C-0012')
            evidence_label     = 'UNVERIFIED'
            goal               = 'G5'
            runtime_validation = 'R7 human gate: value presence only; WPBT suppression is not proven by any readback.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    foreach ($svcEv in @($script:RemoteManagementServicesEvidence)) {
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SYSTEM'
            path        = [string]$svcEv.path
            name        = 'Start'
            type        = 'REG_DWORD'
            desired     = 4
            before      = $svcEv.before
            after       = $svcEv.after
            passed      = ($svcEv.result -eq 'AppliedOffline')
            note        = [string]$svcEv.note
            result      = [string]$svcEv.result
            catalogue_id = 'RM-SERVICES-DISABLE'
            claims      = @([string]$svcEv.claim)
            evidence_label = 'UNVERIFIED'
            goal        = 'G5'
            runtime_validation = 'R7 human gate: readback proves Start bytes only; runtime service non-start after reboot is unproven here.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    foreach ($mdmSvcEv in @($script:MdmPlatformServicesEvidence)) {
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SYSTEM'
            path        = [string]$mdmSvcEv.path
            name        = 'Start'
            type        = 'REG_DWORD'
            desired     = 4
            before      = $mdmSvcEv.before
            after       = $mdmSvcEv.after
            passed      = ($mdmSvcEv.result -eq 'AppliedOffline')
            note        = [string]$mdmSvcEv.note
            result      = [string]$mdmSvcEv.result
            catalogue_id = 'MDM-PLATFORM-SERVICES-DISABLE'
            claims      = @([string]$mdmSvcEv.claim)
            evidence_label = [string]$mdmSvcEv.label
            goal        = 'G2'
            runtime_validation = 'R7 human gate: readback proves Start bytes only; runtime service non-start after reboot is unproven here.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    foreach ($cpEv in @($script:CompanyPortalAppxResults)) {
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'FILE'
            path        = 'provisioned-appx:Microsoft.CompanyPortal_*'
            name        = 'Company Portal provisioned package(s)'
            type        = 'DISM-PROVISIONED-APPX'
            desired     = 'removed'
            before      = (@($cpEv.removed) -join ',')
            after       = (@($cpEv.after_missing) -join ',')
            passed      = ($cpEv.result -eq 'AppliedOffline')
            note        = [string]$cpEv.note
            result      = [string]$cpEv.result
            catalogue_id = 'COMPANYPORTAL-APPX-REMOVE'
            claims      = @('C-0031', 'C-0038', 'C-0039')
            evidence_label = 'UNVERIFIED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: confirm the provisioned app is absent for a new profile on a booted image; per-user registrations are untouched by design.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:EnrollmentUriHandlerEvidence) {
        $uriEv = $script:EnrollmentUriHandlerEvidence
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = [string]$uriEv.key
            name        = '(key tree)'
            type        = 'REG-KEY-TREE'
            desired     = 'absent'
            before      = [string]$uriEv.before
            after       = [string]$uriEv.after
            passed      = ($uriEv.result -eq 'AppliedOffline')
            note        = [string]$uriEv.note
            result      = [string]$uriEv.result
            catalogue_id = 'ENROLLMENT-URI-HANDLER-DISABLE'
            claims      = @('C-0040', 'C-0041')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: confirm ms-device-enrollment: links no longer launch the enrollment app on a booted image.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:EnrollmentResidueEvidence) {
        $residueEv = $script:EnrollmentResidueEvidence
        $residueBefore = ''
        $residueAfter = ''
        if ([string]$residueEv.result -eq 'AppliedOffline') {
            $residueBefore = ([string]$residueEv.guid_keys_deleted) + ' canonical-GUID enrollment residue key tree(s) present across 8 roots'
            $residueAfter = '0 surviving canonical-GUID children (all-roots readback)'
        }
        elseif ([string]$residueEv.result -eq 'NotApplicable') {
            $residueBefore = '0 canonical-GUID enrollment residue key trees'
            $residueAfter = '0 (NotApplicable; no write)'
        }
        else {
            $residueBefore = 'enumeration or readback incomplete'
            $residueAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = 'Microsoft\Enrollments (+ Status, EnterpriseResourceManager\Tracked, PolicyManager\AdmxInstalled, PolicyManager\Providers, Provisioning\OMADM\Accounts/Logger/Sessions)'
            name        = '(canonical-GUID subkey trees)'
            type        = 'REG-KEY-TREE'
            desired     = 'absent (GUID shape only; housekeeping and non-GUID children preserved)'
            before      = $residueBefore
            after       = $residueAfter
            passed      = ([string]$residueEv.result -eq 'AppliedOffline')
            note        = [string]$residueEv.note
            result      = [string]$residueEv.result
            catalogue_id = 'ENROLLMENT-RESIDUE-REMOVE'
            claims      = @('C-0042', 'C-0043')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm no canonical-GUID enrollment residue remains under the eight roots and that Settings > Accounts > Access work or school shows no stale enrollment; restore = snapshot JSON re-create or working copy.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:MdmEnrollmentCertificatesEvidence) {
        $mdmCertEv = $script:MdmEnrollmentCertificatesEvidence
        $mdmCertBefore = ''
        $mdmCertAfter = ''
        if ([string]$mdmCertEv.result -eq 'AppliedOffline') {
            $mdmCertBefore = ([string]$mdmCertEv.matched) + ' issuer-family MDM enrollment certificate entrie(s) present across 4 SystemCertificates roots'
            $mdmCertAfter = '0 surviving issuer-family entries (all-roots readback)'
        }
        elseif ([string]$mdmCertEv.result -eq 'NotApplicable') {
            $mdmCertBefore = '0 issuer-family MDM enrollment certificate entries'
            $mdmCertAfter = '0 (NotApplicable; no write)'
        }
        else {
            $mdmCertBefore = 'enumeration, parse, snapshot, or readback incomplete'
            $mdmCertAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = 'Microsoft\SystemCertificates (+ Policies\Microsoft\SystemCertificates) My/CA \Certificates entries'
            name        = '(issuer-family certificate entries)'
            type        = 'REG-KEY-TREE'
            desired     = 'absent (issuer CN=Microsoft Intune MDM Device CA or CN=SC_Online_Issuing only; MS-Organization-Access and non-matching issuers preserved)'
            before      = $mdmCertBefore
            after       = $mdmCertAfter
            passed      = ([string]$mdmCertEv.result -eq 'AppliedOffline')
            note        = [string]$mdmCertEv.note
            result      = [string]$mdmCertEv.result
            catalogue_id = 'MDM-ENROLLMENT-CERTIFICATES-REMOVE'
            claims      = @('C-0046', 'C-0047', 'C-0051', 'C-0053')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm certlm.msc LocalMachine Personal holds no Microsoft Intune MDM Device CA or SC_Online_Issuing-issued certificate while MS-Organization-Access remains; restore = snapshot re-create or working copy.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:LegacyMdmResidueEvidence) {
        $legacyEv = $script:LegacyMdmResidueEvidence
        $legacyBefore = ''
        $legacyAfter = ''
        if ([string]$legacyEv.result -eq 'AppliedOffline') {
            $legacyBefore = ([string]$legacyEv.targets_applied) + ' legacy MDM/Intune agent residue target(s) present (OnlineManagement tree, legacy MSI product key, MmpcEnrollmentFlag)'
            $legacyAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$legacyEv.result -eq 'NotApplicable') {
            $legacyBefore = '0 legacy MDM/Intune agent residue targets'
            $legacyAfter = '0 (NotApplicable; no write)'
        }
        else {
            $legacyBefore = 'enumeration, snapshot, or readback incomplete'
            $legacyAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = 'Microsoft\OnlineManagement; Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95; Microsoft\Enrollments value MmpcEnrollmentFlag'
            name        = '(legacy agent residue)'
            type        = 'REG-KEY-TREE + REG-DWORD'
            desired     = 'OnlineManagement absent; product key absent; MmpcEnrollmentFlag = 0 (Enrollments key and GUID children untouched)'
            before      = $legacyBefore
            after       = $legacyAfter
            passed      = ([string]$legacyEv.result -eq 'AppliedOffline')
            note        = [string]$legacyEv.note
            result      = [string]$legacyEv.result
            catalogue_id = 'LEGACY-MDM-RESIDUE-REMOVE'
            claims      = @('C-0048', 'C-0049', 'C-0050')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm reg query shows no Microsoft\OnlineManagement tree, no legacy Intune PC-agent product key, and MmpcEnrollmentFlag = 0 or absent while Enrollments GUID children are unchanged; restore = snapshot re-create or working copy.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:DeviceJoinIdentityEvidence) {
        $joinEv = $script:DeviceJoinIdentityEvidence
        $joinBefore = ''
        $joinAfter = ''
        if ([string]$joinEv.result -eq 'AppliedOffline') {
            $joinBefore = ([string]$joinEv.targets_applied) + ' device join identity subtree target(s) present (CDJ\AAD, WorkplaceJoin, CloudDomainJoin JoinInfo/TenantInfo)'
            $joinAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$joinEv.result -eq 'NotApplicable') {
            $joinBefore = '0 device join identity subtree targets'
            $joinAfter = '0 (NotApplicable; no write)'
        }
        else {
            $joinBefore = 'enumeration, snapshot, or readback incomplete'
            $joinAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE + SYSTEM'
            path        = 'Microsoft\Windows\CurrentVersion\CDJ\AAD; Microsoft\Windows NT\CurrentVersion\WorkplaceJoin; <CS>\Control\CloudDomainJoin\JoinInfo; <CS>\Control\CloudDomainJoin\TenantInfo'
            name        = '(device join identity residue)'
            type        = 'REG-KEY-TREE'
            desired     = 'CDJ\AAD absent; WorkplaceJoin absent; CloudDomainJoin JoinInfo/TenantInfo absent; CDJ and CloudDomainJoin parents untouched'
            before      = $joinBefore
            after       = $joinAfter
            passed      = ([string]$joinEv.result -eq 'AppliedOffline')
            note        = [string]$joinEv.note
            result      = [string]$joinEv.result
            catalogue_id = 'DEVICE-JOIN-IDENTITY-REMOVE'
            claims      = @('C-0054', 'C-0055', 'C-0058', 'C-0059')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm dsregcmd /status reports no local device-join tenant material and reg query shows the four subtrees absent while CDJ/CloudDomainJoin parents remain; restore = snapshot re-create or working copy; server-side Entra device objects unchanged (Tier C).'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:AutopilotProfileResidueEvidence) {
        $apEv = $script:AutopilotProfileResidueEvidence
        $apBefore = ''
        $apAfter = ''
        if ([string]$apEv.result -eq 'AppliedOffline') {
            $apBefore = ([string]$apEv.targets_applied) + ' Autopilot profile residue target(s) present (documented Diagnostics\AutoPilot values and/or staged AutopilotConfigurationFile.json)'
            $apAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$apEv.result -eq 'NotApplicable') {
            $apBefore = '0 Autopilot profile residue targets'
            $apAfter = '0 (NotApplicable; no write)'
        }
        else {
            $apBefore = 'enumeration, snapshot, or readback incomplete'
            $apAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE + FILE'
            path        = 'Microsoft\Provisioning\Diagnostics\AutoPilot values; Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json'
            name        = '(Autopilot profile residue)'
            type        = 'REG-VALUE + FILE'
            desired     = 'AadTenantId/CloudAssignedTenantDomain/CloudAssignedTenantId/TenantMatched/CloudAssignedOobeConfig absent; staged profile file absent; key and IsAutopilotDisabled retained'
            before      = $apBefore
            after       = $apAfter
            passed      = ([string]$apEv.result -eq 'AppliedOffline')
            note        = [string]$apEv.note
            result      = [string]$apEv.result
            catalogue_id = 'AUTOPILOT-PROFILE-RESIDUE-REMOVE'
            claims      = @('C-0056', 'C-0060')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm the five documented values and the exact-name staged profile file are absent while IsAutopilotDisabled remains readable; restore = snapshot re-create or working copy; Autopilot registration/assignment stays server-side (Tier C).'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:IntuneManagementExtensionEvidence) {
        $imeEv = $script:IntuneManagementExtensionEvidence
        $imeBefore = ''
        $imeAfter = ''
        if ([string]$imeEv.result -eq 'AppliedOffline') {
            $imeBefore = ([string]$imeEv.targets_applied) + ' Intune Management Extension target(s) present (agent directories and/or SOFTWARE\Microsoft\IntuneManagementExtension subtree)'
            $imeAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$imeEv.result -eq 'NotApplicable') {
            $imeBefore = '0 Intune Management Extension targets'
            $imeAfter = '0 (NotApplicable; no write)'
        }
        else {
            $imeBefore = 'enumeration, snapshot, or readback incomplete'
            $imeAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE + FILE'
            path        = 'Microsoft\IntuneManagementExtension subtree; Program Files (x86)\Microsoft Intune Management Extension; Program Files\Microsoft Intune Management Extension; ProgramData\Microsoft\IntuneManagementExtension'
            name        = '(Intune Management Extension agent)'
            type        = 'REG-KEY-TREE + DIRS'
            desired     = 'IME registry subtree absent; agent directories absent; service and IMECache untouched'
            before      = $imeBefore
            after       = $imeAfter
            passed      = ([string]$imeEv.result -eq 'AppliedOffline')
            note        = [string]$imeEv.note
            result      = [string]$imeEv.result
            catalogue_id = 'INTUNE-MANAGEMENT-EXTENSION-REMOVE'
            claims      = @('C-0057', 'WS2-IME-006')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm the agent directories and SOFTWARE\Microsoft\IntuneManagementExtension are absent while the IntuneManagementExtension service key still exists only if -DisableRemoteManagementServices was not used; restore = working copy or Intune re-provision; registry-key basis for the subtree is WS2-IME-006 UNVERIFIED community-consistent (stated, no runtime-effect claim).'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:NetworkResidueEvidence) {
        $nrEv = $script:NetworkResidueEvidence
        $nrBefore = ''
        $nrAfter = ''
        if ([string]$nrEv.result -eq 'AppliedOffline') {
            $nrBefore = ([string]$nrEv.targets_applied) + ' network residue target(s) present (WLAN profile XML files, WLansvc Profiles registry subtrees, NetworkList profile subkeys and/or rasphone.pbk phonebooks)'
            $nrAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$nrEv.result -eq 'NotApplicable') {
            $nrBefore = '0 network residue targets'
            $nrAfter = '0 (NotApplicable; no write)'
        }
        else {
            $nrBefore = 'enumeration, snapshot, or readback incomplete'
            $nrAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE + FILE'
            path        = 'ProgramData\Microsoft\Wlansvc\Profiles\Interfaces; SOFTWARE\Microsoft\WLansvc\Interfaces\<guid>\Profiles; SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles; ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk; Users\<profile>\AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk'
            name        = '(network profile residue)'
            type        = 'REG-KEY-TREE + FILES'
            desired     = 'WLAN profile XML files absent; WLansvc Profiles subtrees absent; NetworkList profile subkeys absent; rasphone.pbk phonebooks absent; machine proxy values untouched'
            before      = $nrBefore
            after       = $nrAfter
            passed      = ([string]$nrEv.result -eq 'AppliedOffline')
            note        = [string]$nrEv.note
            result      = [string]$nrEv.result
            catalogue_id = 'NETWORK-RESIDUE-REMOVE'
            claims      = @('C-0061', 'C-0062', 'C-0063', 'C-0066')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm saved Wi-Fi profiles, NetworkList entries and VPN/dial-up phonebook entries are gone while machine proxy settings still reflect the operator configuration'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:ProvisioningPackagesEvidence) {
        $ppEv = $script:ProvisioningPackagesEvidence
        $ppBefore = ''
        $ppAfter = ''
        if ([string]$ppEv.result -eq 'AppliedOffline') {
            $ppBefore = ([string]$ppEv.targets_applied) + ' provisioning package file(s) present under Recovery\Customizations and/or ProgramData\Microsoft\Provisioning'
            $ppAfter = '0 surviving *.ppkg files (before/after readback)'
        }
        elseif ([string]$ppEv.result -eq 'NotApplicable') {
            $ppBefore = '0 provisioning package files'
            $ppAfter = '0 (NotApplicable; no write)'
        }
        else {
            $ppBefore = 'enumeration, snapshot, or readback incomplete'
            $ppAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'FILE'
            path        = 'Recovery\Customizations\*.ppkg; ProgramData\Microsoft\Provisioning\**\*.ppkg'
            name        = '(baked-in provisioning packages)'
            type        = 'FILES'
            desired     = 'no *.ppkg files under either root; all non-ppkg files untouched; package contents never opened'
            before      = $ppBefore
            after       = $ppAfter
            passed      = ([string]$ppEv.result -eq 'AppliedOffline')
            note        = [string]$ppEv.note
            result      = [string]$ppEv.result
            catalogue_id = 'PROVISIONING-PACKAGES-REMOVE'
            claims      = @('C-0052')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a disposable boot confirm OOBE applies no embedded provisioning package and that factory-reset/OEM customization loss matches the operator acceptance recorded at apply'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:PolicyTattooEvidence) {
        $ptEv = $script:PolicyTattooEvidence
        $ptBefore = ''
        $ptAfter = ''
        if ([string]$ptEv.result -eq 'AppliedOffline') {
            $ptBefore = ([string]$ptEv.targets_applied) + ' PolicyManager current\device target(s) present'
            $ptAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$ptEv.result -eq 'NotApplicable') {
            $ptBefore = '0 PolicyManager current\device targets'
            $ptAfter = '0 (NotApplicable; no write)'
        }
        else {
            $ptBefore = 'enumeration, snapshot, or readback incomplete'
            $ptAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = 'Microsoft\PolicyManager\current\device'
            name        = '(applied-policy tattoo records)'
            type        = 'REG-KEY-TREE'
            desired     = 'current\device subtree absent; current parent, providers, AdmxInstalled, AdmxDefault and SOFTWARE\Policies untouched'
            before      = $ptBefore
            after       = $ptAfter
            passed      = ([string]$ptEv.result -eq 'AppliedOffline')
            note        = [string]$ptEv.note
            result      = [string]$ptEv.result
            catalogue_id = 'POLICY-TATTOO-REMOVE'
            claims      = @('C-0064', 'C-0065')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm PolicyManager\current\device is absent or re-derived only from remaining local sources; tenant Policies keys remain an operator-review item'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:EnrollmentTaskCacheEvidence) {
        $tcEv = $script:EnrollmentTaskCacheEvidence
        $tcBefore = ''
        $tcAfter = ''
        if ([string]$tcEv.result -eq 'AppliedOffline') {
            $tcBefore = ([string]$tcEv.targets_applied) + ' enrollment TaskCache target(s) present (Tree roots and/or Id-linked Tasks GUID entries)'
            $tcAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$tcEv.result -eq 'NotApplicable') {
            $tcBefore = '0 enrollment TaskCache targets'
            $tcAfter = '0 (NotApplicable; no write)'
        }
        else {
            $tcBefore = 'enumeration, snapshot, or readback incomplete'
            $tcAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'SOFTWARE'
            path        = 'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\EnterpriseMgmt(+NonCritical); TaskCache\Tasks\<GUID>'
            name        = '(enrollment scheduled-task registry cache)'
            type        = 'REG-KEY-TREE'
            desired     = 'Tree root subtrees absent; Id-linked canonical Tasks GUID entries absent; task XML files untouched'
            before      = $tcBefore
            after       = $tcAfter
            passed      = ([string]$tcEv.result -eq 'AppliedOffline')
            note        = [string]$tcEv.note
            result      = [string]$tcEv.result
            catalogue_id = 'ENROLLMENT-TASK-CACHE-REMOVE'
            claims      = @('TASKCACHE-STRUCT-001')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm the enrollment TaskCache entries are absent while task execution state still derives from the -DisableEnrollmentTasks XML setting'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:TokenCacheEvidence) {
        $tkEv = $script:TokenCacheEvidence
        $tkBefore = ''
        $tkAfter = ''
        if ([string]$tkEv.result -eq 'AppliedOffline') {
            $tkBefore = ([string]$tkEv.targets_applied) + ' per-user WAM/token-broker cache target(s) present (TokenBroker\Cache *.tbres files, OneAuth/IdentityCache folders and/or BrokerPlugin AC\TokenBroker subtrees)'
            $tkAfter = '0 surviving targets (before/after readback)'
        }
        elseif ([string]$tkEv.result -eq 'NotApplicable') {
            $tkBefore = '0 per-user WAM/token-broker cache targets'
            $tkAfter = '0 (NotApplicable; no write)'
        }
        else {
            $tkBefore = 'enumeration, snapshot, or readback incomplete'
            $tkAfter = 'uncommitted (Blocked; run refuses to commit)'
        }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'FILE'
            path        = 'Users\<redacted profile>\AppData\Local\Microsoft\TokenBroker\Cache\*.tbres; Users\<redacted profile>\AppData\Local\Microsoft\OneAuth; Users\<redacted profile>\AppData\Local\Microsoft\IdentityCache; Users\<redacted profile>\AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker'
            name        = '(WAM/token-broker cache residue)'
            type        = 'FILES'
            desired     = 'per-user TokenBroker\Cache *.tbres files, OneAuth and IdentityCache folders and BrokerPlugin AC\TokenBroker subtrees absent; machine CloudAPCache, the package root, CloudExperienceHost and Credential Manager untouched; token contents never opened, read, hashed or copied'
            before      = $tkBefore
            after       = $tkAfter
            passed      = ([string]$tkEv.result -eq 'AppliedOffline')
            note        = [string]$tkEv.note
            result      = [string]$tkEv.result
            catalogue_id = 'TOKEN-CACHE-REMOVE'
            claims      = @('C-0067', 'C-0068', 'C-0069', 'C-0070', 'TOKENBROKER-PATH-001')
            evidence_label = 'SOURCED-THIRD-PARTY'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: on a booted image confirm WAM prompts re-authenticate from scratch, no prior-tenant sign-in state remains in the per-user caches, and CloudAPCache-backed offline sign-in still functions'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    if ($null -ne $script:OobeAnswersResult) {
        $oobeRec = $script:OobeAnswersResult
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'FILE'
            path        = 'Windows\Panther\unattend.xml'
            name        = 'OOBE answers'
            type        = 'XML-children'
            desired     = 'HideEULAPage/HideOEMRegistrationScreen/HideOnlineAccountScreens/HideWirelessSetupInOOBE=true; ProtectYourPC=3'
            before      = $oobeRec.before_sha256
            after       = $oobeRec.after_sha256
            passed      = $oobeRec.passed
            note        = [string]$oobeRec.reason
            result      = [string]$oobeRec.result
            added       = @($oobeRec.added)
            catalogue_id = 'UNATTEND-OOBE-ANSWERS'
            claims      = @('C-0028')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: answer-file bytes verified; OOBE screen suppression and local-account flow must be observed on a disposable boot.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }
    foreach ($enrollRec in @($script:EnrollmentTaskResults)) {
        if ($null -eq $enrollRec) { continue }
        $record = [ordered]@{
            kind        = 'setting'
            hive        = 'FILE'
            path        = [string]$enrollRec.task
            name        = 'Settings/Enabled'
            type        = 'XML-boolean'
            desired     = 'false'
            before      = $enrollRec.before_sha256
            after       = $enrollRec.after_sha256
            passed      = $enrollRec.passed
            note        = [string]$enrollRec.reason
            result      = [string]$enrollRec.result
            catalogue_id = 'ENTERPRISEMGMT-TASK-DISABLE'
            claims      = @('C-0030')
            evidence_label = 'SOURCED'
            goal        = 'G2'
            runtime_validation = 'R7 human gate: task-file bytes verified; runtime non-execution after boot is unproven here.'
            still_needs_runtime_validation = $true
        }
        $null = $lines.Add(($record | ConvertTo-Json -Compress -Depth 4))
    }

    $enc = New-Object System.Text.UTF8Encoding($false)
    $sw = $null
    $tempPath = $null
    try {
        # Write the complete JSONL document to a sibling temporary file, then move the
        # finished file over the path reserved with CreateNew. A mid-write failure leaves
        # only a temporary file; the reserved target is never presented as a complete
        # manifest.
        $manifestDir = [System.IO.Path]::GetDirectoryName($ManifestPath)
        $manifestName = [System.IO.Path]::GetFileName($ManifestPath)
        $tempPath = [System.IO.Path]::Combine($manifestDir, ($manifestName + '.tmp-' + [guid]::NewGuid().ToString('N')))
        $sw = New-Object System.IO.StreamWriter($tempPath, $false, $enc)
        foreach ($line in $lines) {
            $sw.Write($line)
            $sw.Write([char]10)
        }
        $sw.Dispose()
        $sw = $null
        if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
            # PowerShell 5.1 converts $null to an empty string for .NET string parameters.
            # File.Replace requires a real null when no backup path is requested.
            [System.IO.File]::Replace($tempPath, $ManifestPath, [NullString]::Value)
        }
        else {
            [System.IO.File]::Move($tempPath, $ManifestPath)
        }
        $tempPath = $null
    }
    finally {
        if ($null -ne $sw) { $sw.Dispose() }
        if ($null -ne $tempPath -and (Test-Path -LiteralPath $tempPath -PathType Leaf)) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-OfflineScheduledTaskInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $TaskRoot)

    if (-not (Test-Path -LiteralPath $TaskRoot -PathType Container)) {
        throw "Scheduled-task directory does not exist: '$TaskRoot'."
    }

    $rootItem = Get-Item -LiteralPath $TaskRoot -Force -ErrorAction Stop
    if (Test-LinkReparsePoint -Item $rootItem) {
        throw "Scheduled-task root must not be a reparse point: '$TaskRoot'."
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($rootItem.FullName)
    $maximumBytes = 1MB

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        try {
            $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)
        }
        catch {
            $results.Add([pscustomobject]@{
                TaskFile = $directory; TaskUri = ''; Principal = ''; ActionTypes = ''
                Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                Status = 'EnumerationError'; Error = $_.Exception.Message
            })
            continue
        }

        foreach ($child in $children) {
            if (Test-LinkReparsePoint -Item $child) {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'SkippedReparsePoint'; Error = 'Not traversed; inspect target separately.'
                })
                continue
            }
            if ($child.PSIsContainer) {
                $pending.Push($child.FullName)
                continue
            }

            if ($child.Length -gt $maximumBytes) {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'SkippedOversize'; Error = "File exceeds $maximumBytes byte limit."
                })
                continue
            }

            $reader = $null
            try {
                $settings = New-Object System.Xml.XmlReaderSettings
                $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
                $settings.XmlResolver = $null
                $settings.MaxCharactersInDocument = $maximumBytes
                $reader = [System.Xml.XmlReader]::Create($child.FullName, $settings)
                $document = New-Object System.Xml.XmlDocument
                $document.XmlResolver = $null
                $document.Load($reader)
                if ($null -eq $document.DocumentElement -or $document.DocumentElement.LocalName -ne 'Task') {
                    throw 'XML document root is not a Task element.'
                }

                $uriNode = $document.SelectSingleNode("//*[local-name()='Task']/*[local-name()='RegistrationInfo']/*[local-name()='URI']")
                $principalNode = $document.SelectSingleNode("//*[local-name()='Task']/*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId' or local-name()='GroupId' or local-name()='LogonType']")
                $triggerNodes = $document.SelectNodes("//*[local-name()='Task']/*[local-name()='Triggers']/*")
                $actionNodes = $document.SelectNodes("//*[local-name()='Task']/*[local-name()='Actions']/*")
                $actionTypes = New-Object 'System.Collections.Generic.List[string]'
                $commands = New-Object 'System.Collections.Generic.List[string]'
                $arguments = New-Object 'System.Collections.Generic.List[string]'
                $workingDirectories = New-Object 'System.Collections.Generic.List[string]'
                foreach ($action in $actionNodes) {
                    $actionTypes.Add($action.LocalName)
                    foreach ($tuple in @(
                        @{ Name = 'Command'; List = $commands },
                        @{ Name = 'Arguments'; List = $arguments },
                        @{ Name = 'WorkingDirectory'; List = $workingDirectories }
                    )) {
                        $node = $action.SelectSingleNode("./*[local-name()='$($tuple.Name)']")
                        if ($null -ne $node) { $tuple.List.Add($node.InnerText) }
                    }
                }
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName
                    TaskUri = if ($null -ne $uriNode) { $uriNode.InnerText } else { '' }
                    Principal = if ($null -ne $principalNode) { $principalNode.InnerText } else { '' }
                    ActionTypes = ($actionTypes -join ' | ')
                    Commands = ($commands -join ' | ')
                    Arguments = ($arguments -join ' | ')
                    WorkingDirectories = ($workingDirectories -join ' | ')
                    TriggerCount = $triggerNodes.Count
                    Status = 'Parsed'
                    Error = ''
                })
            }
            catch {
                $results.Add([pscustomobject]@{
                    TaskFile = $child.FullName; TaskUri = ''; Principal = ''; ActionTypes = ''
                    Commands = ''; Arguments = ''; WorkingDirectories = ''; TriggerCount = 0
                    Status = 'ParseError'; Error = $_.Exception.Message
                })
            }
            finally {
                if ($null -ne $reader) { $reader.Dispose() }
            }
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryKeyMetadataSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 8192)][int] $MaximumValues = 8192
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $valueNames = @($key.GetValueNames())
        $totalValues = $valueNames.Count
        $valuesLimited = $totalValues -gt $MaximumValues
        if ($valuesLimited) { $valueNames = @($valueNames | Select-Object -First $MaximumValues) }
        if ($valueNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'KeyEmpty'; Error = ''
            }
        }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($valueName in $valueNames) {
            $kind = $key.GetValueKind($valueName)
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = $valueName
                Kind = $kind.ToString(); Status = 'Read'; Error = ''
            })
        }
        if ($valuesLimited) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Status = 'LimitReached'
                Error = "Value limit $MaximumValues reached; $totalValues names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Get-OfflineRegistryKeySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 8192)][int] $MaximumValues = 8192
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $valueNames = @($key.GetValueNames())
        $totalValues = $valueNames.Count
        $valuesLimited = $totalValues -gt $MaximumValues
        if ($valuesLimited) { $valueNames = @($valueNames | Select-Object -First $MaximumValues) }
        if ($valueNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'KeyEmpty'; Error = ''
            }
        }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($valueName in $valueNames) {
            $kind = $key.GetValueKind($valueName)
            $data = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $records.Add([pscustomobject]@{
                HiveName = $HiveName
                KeyPath = $KeyPath
                ValueName = $valueName
                Kind = $kind.ToString()
                Data = $data
                Status = 'Read'
                Error = ''
            })
        }
        if ($valuesLimited) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
                Kind = ''; Data = $totalValues; Status = 'LimitReached'
                Error = "Value limit $MaximumValues reached; $totalValues names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Get-OfflineRegistrySubKeySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [ValidateRange(1, 65536)][int] $MaximumSubKeys = 256
    )

    $registryPath = "$HiveName\$KeyPath"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($registryPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
            }
        }

        $subKeyNames = @($key.GetSubKeyNames())
        if ($subKeyNames.Count -eq 0) {
            return [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'KeyEmpty'; Error = ''
            }
        }

        $totalSubKeys = $subKeyNames.Count
        $limitReached = $totalSubKeys -gt $MaximumSubKeys
        if ($limitReached) { $subKeyNames = @($subKeyNames | Select-Object -First $MaximumSubKeys) }

        $records = New-Object 'System.Collections.Generic.List[object]'
        foreach ($subKeyName in $subKeyNames) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = $subKeyName
                Status = 'Read'; Error = ''
            })
        }
        if ($limitReached) {
            $records.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
                Status = 'LimitReached'; Error = "Subkey limit $MaximumSubKeys reached; $totalSubKeys names were present."
            })
        }
        return $records.ToArray()
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; SubKeyName = ''
            Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Remove-OfflineRegistrySubtree {
    # Deletes with DELETE and read rights only, which Windows grants
    # Administrators on TaskCache keys; reg.exe asks for more and is refused.
    # Only in a hive this run loaded, never through a registry link, and no
    # ownership or ACL is changed.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [Parameter(Mandatory = $true)][string] $Description
    )
    if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName) { throw "Refusing to delete outside a hive this run loaded: '$HiveName'." }
    if (-not $PSCmdlet.ShouldProcess("HKLM\$HiveName\$KeyPath", 'Delete offline registry subtree')) { return }
    Write-StatusLog "$Description (HKLM\$HiveName\$KeyPath)"
    if (-not ('WimServicerHiveDelete' -as [type])) {
        $source = @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class WimServicerHiveDelete {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] private static extern int RegOpenKeyExW(IntPtr root, string subKey, int options, int access, out IntPtr key);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] private static extern int RegQueryValueExW(IntPtr key, string name, IntPtr reserved, out int type, IntPtr data, IntPtr size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] private static extern int RegEnumKeyExW(IntPtr key, int index, StringBuilder name, ref int length, IntPtr reserved, IntPtr keyClass, IntPtr classLength, IntPtr written);
    [DllImport("advapi32.dll")] private static extern int RegCloseKey(IntPtr key);
    [DllImport("ntdll.dll")] private static extern int NtDeleteKey(IntPtr key);
    private static readonly IntPtr LocalMachine = new IntPtr(unchecked((int)0x80000002));
    private const int QueryValue = 0x1;
    private const int DeleteAndRead = 0x10000 | 0x8 | QueryValue; // DELETE, KEY_ENUMERATE_SUB_KEYS

    public static void DeleteTree(string path) {
        string cursor = null;
        foreach (string part in path.Split('\\')) {
            cursor = cursor == null ? part : cursor + "\\" + part;
            IntPtr ancestor = Open(cursor, QueryValue);
            if (ancestor == IntPtr.Zero) { return; }
            RegCloseKey(ancestor);
        }
        Delete(path);
    }

    // Zero when the key is absent; throws for a registry link, which is never followed.
    private static IntPtr Open(string path, int access) {
        IntPtr key;
        int error = RegOpenKeyExW(LocalMachine, path, 8, access, out key); // 8 = REG_OPTION_OPEN_LINK
        if (error == 2) { return IntPtr.Zero; }
        if (error != 0) { throw new Win32Exception(error, "Cannot open HKLM\\" + path + " (error " + error + ")."); }
        int type;
        if (RegQueryValueExW(key, "SymbolicLinkValue", IntPtr.Zero, out type, IntPtr.Zero, IntPtr.Zero) == 0) {
            if (type == 6) { RegCloseKey(key); throw new InvalidOperationException("HKLM\\" + path + " is a registry link; it is never followed."); }
        }
        return key;
    }

    private static void Delete(string path) {
        IntPtr key = Open(path, DeleteAndRead);
        if (key == IntPtr.Zero) { return; }
        try {
            var children = new List<string>();
            var name = new StringBuilder(256);
            for (int index = 0; ; index++) {
                int length = name.Capacity;
                int error = RegEnumKeyExW(key, index, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (error == 259) { break; }
                if (error != 0) { throw new Win32Exception(error, "Cannot enumerate HKLM\\" + path + " (error " + error + ")."); }
                children.Add(name.ToString());
            }
            foreach (string child in children) { Delete(path + "\\" + child); }
            int status = NtDeleteKey(key);
            if (status != 0) { throw new InvalidOperationException("Cannot delete HKLM\\" + path + " (NTSTATUS 0x" + status.ToString("X8") + ")."); }
        }
        finally { RegCloseKey(key); }
    }
}
"@
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
    }
    [WimServicerHiveDelete]::DeleteTree("$HiveName\$KeyPath")
}

function Get-OfflineServiceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumServices = 2048
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # The SCM database is inventoried read-only. Preserve opaque values; do not
    # classify, alter, or remove service/driver configuration.
    $serviceRoot = "$ControlSet\Services"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $serviceSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $serviceRoot)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($serviceSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($serviceSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = $snapshot.SubKeyName; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $serviceNames = @($serviceSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($serviceNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
                KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No service names were returned.'
            })
        }
        return $results.ToArray()
    }

    if ($serviceNames.Count -gt $MaximumServices) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = ''
            KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $serviceNames.Count
            Status = 'LimitReached'; Error = "Only the first $MaximumServices service names returned by the key reader will be inspected."
        })
        $serviceNames = @($serviceNames | Select-Object -First $MaximumServices)
    }

    foreach ($serviceName in $serviceNames) {
        if ([string]::IsNullOrEmpty($serviceName) -or $serviceName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $serviceRoot; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidServiceName'; Error = 'Empty service name or path separator was returned.'
            })
            continue
        }

        $servicePath = "$serviceRoot\$serviceName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $servicePath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = ''; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }

        try {
            $childSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $servicePath)
            if ($childSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
                })
            }
            foreach ($childSnapshot in $childSnapshots) {
                if ($childSnapshot.Status -ne 'Read') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = $childSnapshot.SubKeyName; ValueName = ''; Kind = ''; Data = $null
                        Status = $childSnapshot.Status; Error = $childSnapshot.Error
                    })
                    continue
                }

                $childName = [string]$childSnapshot.SubKeyName
                if ([string]::IsNullOrEmpty($childName) -or $childName.Contains('\')) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $servicePath; SubKeyName = $childName; ValueName = ''; Kind = ''; Data = $null
                        Status = 'InvalidSubKeyName'; Error = 'Empty child key name or path separator was returned.'
                    })
                    continue
                }

                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                    KeyPath = $servicePath; SubKeyName = $childName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'SubKeyPresent'; Error = ''
                })
                if ($childName -ine 'Parameters') { continue }

                $parametersPath = "$servicePath\$childName"
                try {
                    $parameterSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $parametersPath)
                    if ($parameterSnapshots.Count -eq 0) {
                        $results.Add([pscustomobject]@{
                            HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                            KeyPath = $parametersPath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                            Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                        })
                    }
                    else {
                        foreach ($snapshot in $parameterSnapshots) {
                            $results.Add([pscustomobject]@{
                                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                                KeyPath = $parametersPath; SubKeyName = ''; ValueName = $snapshot.ValueName
                                Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                            })
                        }
                    }
                }
                catch {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                        KeyPath = $parametersPath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                        Status = 'ReadError'; Error = $_.Exception.Message
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; ServiceName = $serviceName
                KeyPath = $servicePath; SubKeyName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryPathInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumEntries = 256,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # Inventory one registry root and the raw values in its immediate children.
    # Callers define the relevant tree; this helper never follows entries deeply.
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $rootSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $RootPath -MaximumValues $MaximumValues)
        if ($rootSnapshots.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'Root key reader returned no record.'
            })
        }
        else {
            foreach ($snapshot in $rootSnapshots) {
                if ($snapshot.Status -eq 'Read') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                        ImageName = ''; ValueName = $snapshot.ValueName; Kind = $snapshot.Kind
                        Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
                elseif ($snapshot.Status -ne 'KeyEmpty') {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                        ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                        Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
    }

    try {
        $subKeySnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $RootPath)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($subKeySnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Root subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($subKeySnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $imageNames = @($subKeySnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($imageNames.Count -gt $MaximumEntries) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
            ImageName = ''; ValueName = ''; Kind = ''; Data = $imageNames.Count
            Status = 'LimitReached'; Error = "Only the first $MaximumEntries child names will be inspected."
        })
        $imageNames = @($imageNames | Select-Object -First $MaximumEntries)
    }

    foreach ($imageName in $imageNames) {
        if ([string]::IsNullOrEmpty($imageName) -or $imageName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $RootPath
                ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidSubKeyName'; Error = 'Empty child name or path separator was returned.'
            })
            continue
        }

        $imagePath = "$RootPath\$imageName"
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
            ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
            Status = 'SubKeyPresent'; Error = ''
        })
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $imagePath -MaximumValues $MaximumValues)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                    ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Child key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                        ImageName = $imageName; ValueName = $snapshot.ValueName; Kind = $snapshot.Kind
                        Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; RootPath = $RootPath; KeyPath = $imagePath
                ImageName = $imageName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRegistryValueInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # Snapshot exactly one key. Preserve opaque registry values and reader states.
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues)
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
        }
    }

    if ($snapshots.Count -eq 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = ''
            Kind = ''; Data = $null; Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($snapshot in $snapshots) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; KeyPath = $KeyPath; ValueName = $snapshot.ValueName
            Kind = $snapshot.Kind; Data = $snapshot.Data
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }
    return $results.ToArray()
}

function Get-OfflineShellFolderInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 8192)][int] $MaximumValues = 64
    )

    # UNVERIFIED target layout: raw machine SOFTWARE probes, not folder resolution.
    # Do not expand or follow the returned paths. User hives are out of scope.
    foreach ($keyPath in @(
        'Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
        'Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    )) {
        Get-OfflineRegistryValueInventory -HiveName $HiveName -KeyPath $keyPath -KeyReader $KeyReader -MaximumValues $MaximumValues
    }
}

function Get-MdmEnrollmentCertificateFromBlob {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][byte[]] $Blob
    )

    # MS-GPEF Certificate BLOB (claims C-0046/C-0053): the blob is a sequence of
    # {PropertyID u32 LE; Reserved u32 = 1; Length u32 LE; Value} records and the
    # encoded-certificate record carries PropertyID 0x20 whose Value is the
    # ASN.1 DER X.509 certificate. Walk the records for that Value; if no such
    # record is found, try the whole blob (widely used registry-blob pattern).
    # Returns an X509Certificate2, or $null when the blob cannot be parsed -
    # callers must treat $null as preserved, never as deletable.
    $derBytes = $null
    $i = 0
    while (($i + 12) -le $Blob.Length) {
        $recordId = [BitConverter]::ToUInt32($Blob, $i)
        $recordReserved = [BitConverter]::ToUInt32($Blob, $i + 4)
        $recordLength = [BitConverter]::ToUInt32($Blob, $i + 8)
        if ($recordId -eq 0x20 -and $recordReserved -eq 1 -and $recordLength -gt 0 -and (($i + 12 + $recordLength) -le $Blob.Length)) {
            $derBytes = New-Object byte[] ([int]$recordLength)
            [Array]::Copy($Blob, ($i + 12), $derBytes, 0, [int]$recordLength)
            break
        }
        if ($recordLength -eq 0 -or (($i + 12 + $recordLength) -gt $Blob.Length)) { break }
        $i = $i + 12 + $recordLength
    }
    if ($null -eq $derBytes) { $derBytes = $Blob }
    $parsed = $null
    try {
        $parsed = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $derBytes)
    }
    catch {
        return $null
    }
    if ($null -eq $parsed) { return $null }
    if ([string]::IsNullOrWhiteSpace([string]$parsed.Issuer)) {
        $parsed.Reset()
        return $null
    }
    return $parsed
}

function Get-OfflineCertificateInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [ValidateRange(1, 64)][int] $MaximumStores = 32,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # Scope: machine and machine-policy store roots; see docs/offline-inventory-coverage.md (claim LOCAL-G3-INVENTORY-SCOPE-021).
    # INFERRED probe: Certificates child names only; never parse blobs or assert trust.
    $roots = @('Microsoft\SystemCertificates', 'Policies\Microsoft\SystemCertificates')
    # Project only names/statuses. Do not forward arbitrary reader fields or exception text.
    $readNames = {
        param([string] $Path, [int] $Limit)
        try {
            $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $Path -MaximumSubKeys $Limit)
            if ($snapshots.Count -eq 0) {
                [pscustomobject]@{ Name = ''; Status = 'NoSnapshot' }
                return
            }
            $count = 0
            foreach ($snapshot in $snapshots) {
                if ($count -ge ($Limit + 1)) {
                    [pscustomobject]@{ Name = ''; Status = 'LimitReached' }
                    break
                }
                $count++
                if ($snapshot.Status -ne 'Read') {
                    $status = [string]$snapshot.Status
                    if ($status -notin @('KeyEmpty', 'MissingOrInaccessible', 'ReadError', 'LimitReached')) { $status = 'InvalidSnapshot' }
                    [pscustomobject]@{ Name = ''; Status = $status }
                    continue
                }
                if ($count -gt $Limit) {
                    [pscustomobject]@{ Name = ''; Status = 'LimitReached' }
                    break
                }
                $name = [string]$snapshot.SubKeyName
                if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 255 -or $name -match '[\\/\x00-\x1f]' -or $name -in @('.', '..')) {
                    [pscustomobject]@{ Name = ''; Status = 'InvalidName' }
                    continue
                }
                [pscustomobject]@{ Name = $name; Status = 'Read' }
            }
        }
        catch {
            [pscustomobject]@{ Name = ''; Status = 'ReadError' }
        }
    }

    foreach ($root in $roots) {
        $stores = @(& $readNames -Path $root -Limit $MaximumStores)
        foreach ($store in $stores) {
            if ($store.Status -ne 'Read') {
                [pscustomobject]@{
                    HiveName = $HiveName; RootPath = $root; KeyPath = $root
                    StoreName = ''; EntryName = ''; Status = $store.Status
                }
                continue
            }
            $entryPath = "$root\$($store.Name)\Certificates"
            foreach ($entry in @(& $readNames -Path $entryPath -Limit $MaximumEntries)) {
                [pscustomobject]@{
                    HiveName = $HiveName; RootPath = $root; KeyPath = $entryPath
                    StoreName = $store.Name; EntryName = $entry.Name; Status = $entry.Status
                }
            }
        }
    }
}

function Get-OfflineEnrollmentInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024: Microsoft documents stale MDM
    # enrollment entries under HKLM\Software\Microsoft\Enrollments as a possible
    # troubleshooting condition. Read-only presence/count metadata only: entry
    # names and values can contain tenant/device/user identifiers and are not
    # emitted. This is not cleanup and not proof that no enrollment state exists.
    $keyPath = 'Microsoft\Enrollments'
    try {
        $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries)
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        }
    }

    if ($snapshots.Count -eq 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        }
    }

    $readCount = @($snapshots | Where-Object { $_.Status -eq 'Read' }).Count
    $limitRecord = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' } | Select-Object -First 1)
    $errorRecord = @($snapshots | Where-Object { $_.Status -notin @('Read', 'LimitReached') } | Select-Object -First 1)

    if ($errorRecord.Count -gt 0 -and $readCount -eq 0) {
        $status = [string]$errorRecord[0].Status
        $count = $null
        if ($status -eq 'KeyEmpty') { $count = 0 }
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $count
            Status = $status; Error = [string]$errorRecord[0].Error
        }
    }

    if ($limitRecord.Count -gt 0) {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
            Status = 'LimitReached'; Error = [string]$limitRecord[0].Error
        }
    }

    if ($errorRecord.Count -gt 0) {
        # Mixed read + error: report what was counted but flag the error.
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
            Status = [string]$errorRecord[0].Status; Error = [string]$errorRecord[0].Error
        }
    }

    return [pscustomobject]@{
        HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
        Status = 'Read'; Error = ''
    }
}

function Get-OfflineAutopilotInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [scriptblock] $KeyReader = $null,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # Read-only presence/count metadata for researched Windows Autopilot and
    # Windows Autopilot device preparation ("Autopilot v2") local surfaces
    # (claims APDP-LOCAL-ARTIFACTS-010 and APDP-LOCAL-THIRD-PARTY-011):
    # - EnrollmentStatusTracking (incl. the DevicePreparation subkey tree) is
    #   documented by Microsoft for ESP/device-preparation troubleshooting.
    # - Provisioning\AutopilotSettings is the classic profile staging key.
    # - Provisioning\Diagnostics\AutoPilot holds local Autopilot diagnostics
    #   (third-party observed value names; only presence/count is read here).
    # Subkey names are never emitted: EnrollmentStatusTracking can contain a
    # user SID and AutopilotSettings subkeys can carry per-device data. This is
    # inventory, not cleanup, and says nothing about service-side registration,
    # device association, or tenant assignment (Tier C for those).
    $keyPaths = @(
        'Microsoft\Windows\Autopilot\EnrollmentStatusTracking',
        'Microsoft\Provisioning\AutopilotSettings',
        'Microsoft\Provisioning\Diagnostics\AutoPilot'
    )
    $records = @()
    foreach ($keyPath in $keyPaths) {
        try {
            $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries)
        }
        catch {
            $records += [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            }
            continue
        }
        if ($snapshots.Count -eq 0) {
            $records += [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $null
                Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
            }
            continue
        }
        $readCount = @($snapshots | Where-Object { $_.Status -eq 'Read' }).Count
        $limitRecord = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' } | Select-Object -First 1)
        $errorRecord = @($snapshots | Where-Object { $_.Status -notin @('Read', 'LimitReached') } | Select-Object -First 1)
        if ($errorRecord.Count -gt 0 -and $readCount -eq 0) {
            $status = [string]$errorRecord[0].Status
            $count = $null
            if ($status -eq 'KeyEmpty') { $count = 0 }
            $records += [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $count
                Status = $status; Error = [string]$errorRecord[0].Error
            }
            continue
        }
        if ($limitRecord.Count -gt 0) {
            $records += [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
                Status = 'LimitReached'; Error = [string]$limitRecord[0].Error
            }
            continue
        }
        if ($errorRecord.Count -gt 0) {
            $records += [pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
                Status = [string]$errorRecord[0].Status; Error = [string]$errorRecord[0].Error
            }
            continue
        }
        $records += [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EntryCount = $readCount
            Status = 'Read'; Error = ''
        }
    }

    # APv2 (Windows Autopilot device preparation) mode marker: the Intune
    # Management Extension detects "Autopilot v2" mode by the presence of the
    # AutopilotDevicePrepHint value under AutopilotSettings (third-party
    # reverse engineering, claim APDP-LOCAL-THIRD-PARTY-011). Only value-name
    # presence is recorded; value data is never copied into the record.
    if ($null -ne $KeyReader) {
        $hintPresent = $null
        $hintStatus = 'ReadError'
        $hintError = 'Value probe failed before it started.'
        try {
            $valueRecords = @(& $KeyReader -HiveName $HiveName -KeyPath 'Microsoft\Provisioning\AutopilotSettings' -MaximumValues 4096)
            $badValueRecord = @($valueRecords | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'LimitReached') } | Select-Object -First 1)
            if ($badValueRecord.Count -gt 0) {
                $hintStatus = [string]$badValueRecord[0].Status
                $hintError = [string]$badValueRecord[0].Error
            }
            else {
                $hintStatus = 'Read'
                $hintError = ''
                $hintPresent = 0
                foreach ($valueRecord in $valueRecords) {
                    $nameProp = $valueRecord.PSObject.Properties['ValueName']
                    if ($null -ne $nameProp -and [string]$nameProp.Value -eq 'AutopilotDevicePrepHint') {
                        $hintPresent = 1
                        break
                    }
                }
            }
        }
        catch {
            $hintStatus = 'ReadError'
            $hintError = $_.Exception.Message
        }
        $records += [pscustomobject]@{
            HiveName = $HiveName; KeyPath = 'Microsoft\Provisioning\AutopilotSettings#AutopilotDevicePrepHint'
            EntryCount = $hintPresent; Status = $hintStatus; Error = $hintError
        }
    }
    return ,$records
}

function Get-OfflineAutoLogonInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # These documented names are reported as metadata only. Never return registry data.
    $keyPath = 'Microsoft\Windows NT\CurrentVersion\Winlogon'
    $valueNames = @('AutoAdminLogon', 'DefaultUserName', 'DefaultPassword', 'DefaultDomainName')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Status = 'ReadError' })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflineWinlogonPersistenceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # Read-only persistence surface (B3/G3): Winlogon Shell/Userinit/Taskman.
    # Values are reported for operator review; this is not classification or cleanup.
    # KeyReader must return snapshot records with Data (e.g. Get-OfflineRegistryKeySnapshot).
    $keyPath = 'Microsoft\Windows NT\CurrentVersion\Winlogon'
    $valueNames = @('Shell', 'Userinit', 'Taskman')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $data = $null
            if ($null -ne $match[0].PSObject.Properties['Data']) { $data = $match[0].Data }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Data = $data; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Data = $null; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflineLsaPersistenceInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): LSA SSP/AP package lists.
    # Values are reported for operator review; this is not classification or cleanup.
    $keyPath = "$ControlSet\Control\Lsa"
    $valueNames = @('Authentication Packages', 'Notification Packages', 'Security Packages')
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 8192)
    }
    catch {
        $snapshots = @([pscustomobject]@{ ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message })
    }

    $globalStatus = ''
    if ($snapshots.Count -eq 0) { $globalStatus = 'NoSnapshot' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'ReadError' }).Count -gt 0) { $globalStatus = 'ReadError' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -gt 0) { $globalStatus = 'MissingOrInaccessible' }
    elseif (@($snapshots | Where-Object { $_.Status -eq 'KeyEmpty' }).Count -gt 0) { $globalStatus = 'KeyEmpty' }

    $limitReached = @($snapshots | Where-Object { $_.Status -eq 'LimitReached' }).Count -gt 0
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($valueName in $valueNames) {
        $match = @($snapshots | Where-Object { $_.Status -eq 'Read' -and $_.ValueName -ieq $valueName } | Select-Object -First 1)
        if ($match.Count -gt 0) {
            $data = $null
            if ($null -ne $match[0].PSObject.Properties['Data']) { $data = $match[0].Data }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath; ValueName = $valueName
                Kind = $match[0].Kind; Data = $data; Status = 'Present'; Error = ''
            })
        }
        else {
            $status = $globalStatus
            if (-not $status) {
                if ($limitReached) { $status = 'LimitReached' }
                else { $status = 'Absent' }
            }
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath; ValueName = $valueName
                Kind = ''; Data = $null; Status = $status; Error = ''
            })
        }
    }
    return $results.ToArray()
}

function Get-OfflinePrintMonitorInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 256)][int] $MaximumMonitors = 64
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): print monitors.
    # Values are reported for operator review; this is not classification or cleanup.
    $rootPath = "$ControlSet\Control\Print\Monitors"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $monitorSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $rootPath -MaximumSubKeys $MaximumMonitors)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($monitorSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($monitorSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $monitorNames = @($monitorSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($monitorNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                MonitorName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No monitor names were returned.'
            })
        }
        return $results.ToArray()
    }

    foreach ($monitorName in $monitorNames) {
        if ([string]::IsNullOrEmpty($monitorName) -or $monitorName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidMonitorName'; Error = 'Empty monitor name or path separator was returned.'
            })
            continue
        }

        $monitorPath = "$rootPath\$monitorName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $monitorPath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                    MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                        MonitorName = $monitorName; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $monitorPath
                MonitorName = $monitorName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineTimeProviderInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 256)][int] $MaximumProviders = 64
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Read-only persistence surface (B3/G3): W32Time time providers.
    # Values are reported for operator review; this is not classification or cleanup.
    $rootPath = "$ControlSet\Services\W32Time\TimeProviders"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $providerSnapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $rootPath -MaximumSubKeys $MaximumProviders)
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'ReadError'; Error = $_.Exception.Message
        })
        return $results.ToArray()
    }

    if ($providerSnapshots.Count -eq 0) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = 'NoSnapshot'; Error = 'Subkey reader returned no record.'
        })
        return $results.ToArray()
    }

    foreach ($snapshot in @($providerSnapshots | Where-Object { $_.Status -ne 'Read' })) {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
            ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
            Status = $snapshot.Status; Error = $snapshot.Error
        })
    }

    $providerNames = @($providerSnapshots | Where-Object { $_.Status -eq 'Read' } | ForEach-Object { [string]$_.SubKeyName })
    if ($providerNames.Count -eq 0) {
        if ($results.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                ProviderName = ''; ValueName = ''; Kind = ''; Data = $null
                Status = 'NoSnapshot'; Error = 'No time-provider names were returned.'
            })
        }
        return $results.ToArray()
    }

    foreach ($providerName in $providerNames) {
        if ([string]::IsNullOrEmpty($providerName) -or $providerName.Contains('\')) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $rootPath
                ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                Status = 'InvalidProviderName'; Error = 'Empty time-provider name or path separator was returned.'
            })
            continue
        }

        $providerPath = "$rootPath\$providerName"
        try {
            $valueSnapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $providerPath)
            if ($valueSnapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                    ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                    Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
            }
            else {
                foreach ($snapshot in $valueSnapshots) {
                    $results.Add([pscustomobject]@{
                        HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                        ProviderName = $providerName; ValueName = $snapshot.ValueName
                        Kind = $snapshot.Kind; Data = $snapshot.Data; Status = $snapshot.Status; Error = $snapshot.Error
                    })
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $providerPath
                ProviderName = $providerName; ValueName = ''; Kind = ''; Data = $null
                Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineRunKeyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # Microsoft documents the native HKLM Run/RunOnce paths. Wow6432Node is
    # an offline physical-view probe; Microsoft notes this backing path is
    # reserved and may change. It is read-only and target validation is pending.
    $registryPaths = @(
        'Microsoft\Windows\CurrentVersion\Run',
        'Microsoft\Windows\CurrentVersion\RunOnce',
        'Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $results = New-Object 'System.Collections.Generic.List[object]'

    foreach ($registryPath in $registryPaths) {
        try {
            $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $registryPath)
            if ($snapshots.Count -eq 0) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName; KeyPath = $registryPath; ValueName = ''
                    Kind = ''; Data = $null; Status = 'NoSnapshot'; Error = 'Key reader returned no record.'
                })
                continue
            }
            foreach ($snapshot in $snapshots) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName
                    KeyPath = $registryPath
                    ValueName = $snapshot.ValueName
                    Kind = $snapshot.Kind
                    Data = $snapshot.Data
                    Status = $snapshot.Status
                    Error = $snapshot.Error
                })
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; KeyPath = $registryPath; ValueName = ''
                Kind = ''; Data = $null; Status = 'ReadError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Get-OfflineFirewallRuleInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') {
        throw "Invalid selected control-set name '$ControlSet'."
    }

    # Microsoft documents this FirewallRules registry path and its rule IDs.
    # Preserve values as raw inventory; do not interpret or author rules here.
    $keyPath = "$ControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        $snapshots = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath)
        if ($snapshots.Count -eq 0) {
            $results.Add([pscustomobject]@{
                HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath
                ValueName = ''; Kind = ''; Data = $null; Status = 'NoSnapshot'
                Error = 'Key reader returned no record.'
            })
        }
        else {
            foreach ($snapshot in $snapshots) {
                $results.Add([pscustomobject]@{
                    HiveName = $HiveName
                    ControlSet = $ControlSet
                    KeyPath = $keyPath
                    ValueName = $snapshot.ValueName
                    Kind = $snapshot.Kind
                    Data = $snapshot.Data
                    Status = $snapshot.Status
                    Error = $snapshot.Error
                })
            }
        }
    }
    catch {
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; ControlSet = $ControlSet; KeyPath = $keyPath
            ValueName = ''; Kind = ''; Data = $null; Status = 'ReadError'
            Error = $_.Exception.Message
        })
    }

    return $results.ToArray()
}

function Get-OfflineMdmPolicyValueInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )

    # QuickNote section 1: the researched MDM policy value-name set under
    # SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM - AutoEnrollMDM and
    # DisableRegistration (the kill switches the catalogue writes) plus
    # UseAADCredentialType (1=user/2=device) and MDMApplicationId (REG_SZ), which
    # the vendored MDM.admx defines as enable-state ELEMENTS of the same
    # "Enable automatic MDM enrollment using default Azure AD credentials" policy
    # (ADMX-mapped claim WS1-ADMX-EXACT-MAPPING-001 family). Inventory is
    # presence-only per value name: element data (including any MDMApplicationId
    # text) is never read into output, and nothing here writes, deletes, or
    # changes the policy key. The elements carry no independent disable value, so
    # the documented disable state remains AutoEnrollMDM=0 (existing row).
    $keyPath = 'Microsoft\Windows\CurrentVersion\MDM'
    $researchedNames = @('AutoEnrollMDM', 'DisableRegistration', 'UseAADCredentialType', 'MDMApplicationId')
    $results = New-Object 'System.Collections.Generic.List[object]'
    $present = @{}
    $probeStatus = 'ReadError'
    $probeError = 'Value probe failed before it started.'
    try {
        $valueRecords = @(& $KeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumValues 64)
        $badValueRecord = @($valueRecords | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'LimitReached') } | Select-Object -First 1)
        if ($badValueRecord.Count -gt 0) {
            $probeStatus = [string]$badValueRecord[0].Status
            $probeError = [string]$badValueRecord[0].Error
        }
        else {
            $probeStatus = 'Read'
            $probeError = ''
            foreach ($valueRecord in $valueRecords) {
                $nameProp = $valueRecord.PSObject.Properties['ValueName']
                if ($null -eq $nameProp) { continue }
                $probeName = [string]$nameProp.Value
                if ($probeName -and $researchedNames -contains $probeName) { $present[$probeName] = 1 }
            }
        }
    }
    catch {
        $probeStatus = 'ReadError'
        $probeError = $_.Exception.Message
    }
    foreach ($researchedName in $researchedNames) {
        $flag = $null
        if ($probeStatus -eq 'Read') {
            $flag = 0
            if ($present.ContainsKey($researchedName)) { $flag = 1 }
        }
        $results.Add([pscustomobject]@{
            HiveName = $HiveName; KeyPath = ($keyPath + '\' + $researchedName)
            ValueName = $researchedName; Present = $flag
            Status = $probeStatus; Error = $probeError
        })
    }
    return $results.ToArray()
}

function Get-OfflineEnrollmentStateInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # Section 8 endpoint detection (operator research note QuickNote section 8):
    # per-entry EnrollmentState and ProviderID values are READ for comparison and
    # reduced to aggregate counts only. Entry names, identity values, and provider
    # text are never emitted; "MS DM Server" is the documented Microsoft MDM
    # provider string, compared case-insensitively and reported only as a count.
    # Detection being partial makes the record partial, not clean, and this
    # inventory never changes enrollment state.
    $keyPath = 'Microsoft\Enrollments'
    $state1 = 0
    $msDmServer = 0
    $otherProvider = 0
    $entriesChecked = 0
    $entriesFailed = 0
    $limited = $false
    try {
        $snapshots = @(& $SubKeyReader -HiveName $HiveName -KeyPath $keyPath -MaximumSubKeys $MaximumEntries)
    }
    catch {
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EnrollmentState1Count = $null
            MsDmServerCount = $null; OtherProviderCount = $null; EntriesChecked = 0
            EntriesFailed = 0; DetectionStatus = 'Unavailable'
            Status = 'ReadError'; Error = $_.Exception.Message
        }
    }
    $readSnapshots = @($snapshots | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'Read' })
    $limitRecord = @($snapshots | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'LimitReached' } | Select-Object -First 1)
    if ($limitRecord.Count -gt 0) { $limited = $true }
    if ($readSnapshots.Count -eq 0) {
        $errorRecord = @($snapshots | Where-Object { $null -ne $_ -and [string]$_.Status -notin @('Read', 'LimitReached') } | Select-Object -First 1)
        $status = 'NoSnapshot'
        $errorText = 'Subkey reader returned no record.'
        $detectionStatus = 'Unavailable'
        $stateOut = $null
        $msOut = $null
        $otherOut = $null
        if ($errorRecord.Count -gt 0) {
            $status = [string]$errorRecord[0].Status
            $errorText = [string]$errorRecord[0].Error
            if ($status -eq 'KeyEmpty') {
                # An empty Enrollments key is a complete clean detection.
                $detectionStatus = 'Complete'
                $stateOut = 0
                $msOut = 0
                $otherOut = 0
                $errorText = ''
            }
        }
        elseif ($limited) {
            $status = 'LimitReached'
            $errorText = 'Subkey limit reached before any entry could be inspected; detection unavailable.'
        }
        return [pscustomobject]@{
            HiveName = $HiveName; KeyPath = $keyPath; EnrollmentState1Count = $stateOut
            MsDmServerCount = $msOut; OtherProviderCount = $otherOut; EntriesChecked = 0
            EntriesFailed = 0; DetectionStatus = $detectionStatus
            Status = $status; Error = $errorText
        }
    }
    foreach ($snap in $readSnapshots) {
        $entryName = [string]$snap.SubKeyName
        if ([string]::IsNullOrEmpty($entryName)) { continue }
        try {
            $valueRecords = @(& $KeyReader -HiveName $HiveName -KeyPath ($keyPath + '\' + $entryName) -MaximumValues 128)
            $entriesChecked++
            $stateSeen = $null
            $providerSeen = $null
            foreach ($valueRecord in $valueRecords) {
                if ($null -eq $valueRecord -or [string]$valueRecord.Status -ne 'Read') { continue }
                $valueName = [string]$valueRecord.ValueName
                if ($valueName -eq 'EnrollmentState') { $stateSeen = $valueRecord.Data }
                elseif ($valueName -eq 'ProviderID') { $providerSeen = $valueRecord.Data }
            }
            if ($null -ne $stateSeen -and ("$stateSeen") -eq '1') { $state1++ }
            if ($null -ne $providerSeen) {
                $providerText = "$providerSeen"
                if (-not [string]::IsNullOrWhiteSpace($providerText)) {
                    if ($providerText -ieq 'MS DM Server') { $msDmServer++ }
                    else { $otherProvider++ }
                }
            }
        }
        catch { $entriesFailed++ }
    }
    $detectionStatus = 'Complete'
    $errorText = ''
    if ($limited) {
        $detectionStatus = 'Partial'
        $errorText = 'Subkey limit reached; entries beyond the limit were not inspected.'
    }
    if ($entriesFailed -gt 0) {
        $detectionStatus = 'Partial'
        $entryFailure = "$entriesFailed entry read(s) failed; those entries were not inspected."
        if ($errorText) { $errorText = $errorText + ' ' + $entryFailure } else { $errorText = $entryFailure }
    }
    return [pscustomobject]@{
        HiveName = $HiveName; KeyPath = $keyPath; EnrollmentState1Count = $state1
        MsDmServerCount = $msDmServer; OtherProviderCount = $otherProvider
        EntriesChecked = $entriesChecked; EntriesFailed = $entriesFailed
        DetectionStatus = $detectionStatus; Status = 'Read'; Error = $errorText
    }
}

function Get-OfflineAutopilotDiagnosticsInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [Parameter(Mandatory = $false)][string] $ImageRoot = ''
    )

    # QuickNote appendix sources: the Diagnostics\AutoPilot key holds tenant and
    # domain material alongside the documented IsAutopilotDisabled diagnostic (a
    # read result, not a control this tool sets), and the staged profile file must
    # be exactly AutopilotConfigurationFile.json under Windows\Provisioning\Autopilot.
    # Emitted: the IsAutopilotDisabled name with 0/1 data only, presence, a count of
    # other values whose names/data stay inside this function, plus file metadata.
    # Nothing here changes Autopilot registration, assignment, or association.
    $results = New-Object 'System.Collections.Generic.List[object]'
    $diagKeyPath = 'Microsoft\Provisioning\Diagnostics\AutoPilot'
    $presence = $null
    $value = $null
    $otherValues = $null
    $probeStatus = 'ReadError'
    $probeError = 'Value probe failed before it started.'
    try {
        $valueRecords = @(& $KeyReader -HiveName $HiveName -KeyPath $diagKeyPath -MaximumValues 64)
        $badValueRecord = @($valueRecords | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'LimitReached') } | Select-Object -First 1)
        if ($badValueRecord.Count -gt 0) {
            $probeStatus = [string]$badValueRecord[0].Status
            $probeError = [string]$badValueRecord[0].Error
        }
        else {
            $probeStatus = 'Read'
            $probeError = ''
            $presence = 0
            $otherValues = 0
            foreach ($valueRecord in $valueRecords) {
                $nameProp = $valueRecord.PSObject.Properties['ValueName']
                if ($null -eq $nameProp) { continue }
                $probeName = [string]$nameProp.Value
                if ([string]::IsNullOrEmpty($probeName)) { continue }
                if ($probeName -eq 'IsAutopilotDisabled') {
                    $presence = 1
                    $dataText = "$($valueRecord.Data)"
                    if ($dataText -match '^[01]$') { $value = [int]$dataText }
                }
                else { $otherValues++ }
            }
        }
    }
    catch {
        $probeStatus = 'ReadError'
        $probeError = $_.Exception.Message
    }
    $results.Add([pscustomobject]@{
        HiveName = $HiveName; KeyPath = ($diagKeyPath + '#IsAutopilotDisabled')
        EntryCount = $presence; Value = $value; OtherValueCount = $otherValues
        Status = $probeStatus; Error = $probeError
    })

    if ([string]::IsNullOrWhiteSpace($ImageRoot)) { return $results.ToArray() }
    $locatorDir = 'Windows\Provisioning\Autopilot'
    $locator = 'Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json'
    $dirWalkOk = $true
    $dirPath = $ImageRoot
    foreach ($component in @('Windows', 'Provisioning', 'Autopilot')) {
        $dirPath = Join-Path $dirPath $component
        try { $dirItem = Get-Item -LiteralPath $dirPath -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $locatorDir; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed; profile-file presence was not evaluated.'; Attribution = 'unknown'; ContentsRead = $false })
            $dirWalkOk = $false
            break
        }
        if ($null -eq $dirItem -or -not $dirItem.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $locatorDir; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false })
            $dirWalkOk = $false
            break
        }
        if (Test-LinkReparsePoint -Item $dirItem) {
            $results.Add([pscustomobject]@{ Locator = $locatorDir; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            $dirWalkOk = $false
            break
        }
    }
    if (-not $dirWalkOk) { return $results.ToArray() }
    $filePath = Join-Path $dirPath 'AutopilotConfigurationFile.json'
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.json'; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Exact-name profile file not found; this is not proof that no Autopilot profile was ever staged.'; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    try {
        $fileItem = Get-Item -LiteralPath $filePath -Force -ErrorAction Stop
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.json'; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    if (Test-LinkReparsePoint -Item $fileItem) {
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.json'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'File link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.json'; Length = $fileItem.Length; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
    return $results.ToArray()
}

function Get-OfflineHostsFileInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot
    )

    # Read-only detection of endpoint-side enrollment breakage attempts (QuickNote
    # section 5): the hosts file is opened read-only and scanned for the researched
    # registration, enrollment, sign-in, and Autopilot service hostnames; matches
    # are emitted as one 0/1 flag per watched hostname. The file's other content is
    # never emitted, copied, or retained, and no line is reproduced. A flag proves
    # an attempt was staged, never effective blocking: DNS-over-HTTPS, direct-IP
    # clients, and hard-coded endpoints bypass hosts lookups, and hosts entries can
    # be commented out or stale.
    $watchedHosts = @(
        'enterpriseregistration.windows.net',
        'enterpriseenrollment.manage.microsoft.com',
        'login.live.com',
        'ztd.dds.microsoft.com'
    )
    $locator = 'Windows\System32\drivers\etc\hosts'
    $results = New-Object 'System.Collections.Generic.List[object]'
    $dirPath = $ImageRoot
    foreach ($component in @('Windows', 'System32', 'drivers', 'etc')) {
        $dirPath = Join-Path $dirPath $component
        try { $dirItem = Get-Item -LiteralPath $dirPath -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $null; WatchedHost = ''; Flagged = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed; hosts flags were not evaluated.'; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
            return $results.ToArray()
        }
        if ($null -eq $dirItem -or -not $dirItem.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $null; WatchedHost = ''; Flagged = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $dirItem) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = ''; Length = $null; WatchedHost = ''; Flagged = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
            return $results.ToArray()
        }
    }
    $hostsPath = Join-Path $dirPath 'hosts'
    if (-not (Test-Path -LiteralPath $hostsPath -PathType Leaf)) {
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $null; WatchedHost = ''; Flagged = $null; Status = 'MissingOrInaccessible'; Error = 'Hosts file not found; this is not proof that no hosts-based attempt exists elsewhere.'; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
        return $results.ToArray()
    }
    $text = ''
    $truncated = $false
    $fileLength = $null
    try {
        $hostsItem = Get-Item -LiteralPath $hostsPath -Force -ErrorAction Stop
        if (Test-LinkReparsePoint -Item $hostsItem) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $null; WatchedHost = ''; Flagged = $null; Status = 'SkippedReparsePoint'; Error = 'File link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
            return $results.ToArray()
        }
        $fileLength = $hostsItem.Length
        $buffer = New-Object byte[] 524288
        $stream = New-Object System.IO.FileStream($hostsPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            $read = $stream.Read($buffer, 0, 524288)
            if ($stream.Length -gt 524288) { $truncated = $true }
            $text = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        }
        finally { $stream.Dispose() }
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $fileLength; WatchedHost = ''; Flagged = $null; Status = 'ReadError'; Error = $_.Exception.Message; Attribution = 'unknown'; ContentsRead = $false; ContentEmitted = $false })
        return $results.ToArray()
    }
    foreach ($watchedHost in $watchedHosts) {
        $flagged = 0
        if ($text.IndexOf($watchedHost, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $flagged = 1 }
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = ''; Length = $fileLength; WatchedHost = $watchedHost; Flagged = $flagged; TruncatedRead = $truncated; Status = 'Read'; Error = ''; Attribution = 'unknown'; ContentsRead = $true; ContentEmitted = $false })
    }
    return $results.ToArray()
}

function Get-OfflineGroupPolicyFileInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot
    )

    # Local Group Policy file store presence (QuickNote section 2): Machine and
    # User Registry.pol under %WinDir%\System32\GroupPolicy. Presence and metadata
    # only - the policy file content is never parsed, decoded, edited, or deleted
    # here, because direct Registry.pol editing is an operator-scope decision
    # recorded in docs/operator-runbook.md and clearing local policy could strip
    # deliberate hardening. Absence is not proof that no local policy was ever
    # applied: the policy engine can rewrite the file, and the file survives
    # in-place upgrade while Reset removes it.
    $locators = @(
        'Windows\System32\GroupPolicy\Machine\Registry.pol',
        'Windows\System32\GroupPolicy\User\Registry.pol'
    )
    $results = New-Object 'System.Collections.Generic.List[object]'
    $commonPath = $ImageRoot
    foreach ($component in @('Windows', 'System32', 'GroupPolicy')) {
        $commonPath = Join-Path $commonPath $component
        try { $commonItem = Get-Item -LiteralPath $commonPath -Force -ErrorAction Stop }
        catch {
            foreach ($missingLocator in $locators) {
                $results.Add([pscustomobject]@{ Locator = $missingLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed; policy-file presence was not evaluated.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            }
            return $results.ToArray()
        }
        if ($null -eq $commonItem -or -not $commonItem.PSIsContainer) {
            foreach ($missingLocator in $locators) {
                $results.Add([pscustomobject]@{ Locator = $missingLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            }
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $commonItem) {
            foreach ($missingLocator in $locators) {
                $results.Add([pscustomobject]@{ Locator = $missingLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            }
            return $results.ToArray()
        }
    }
    $storeNames = @('Machine', 'User')
    foreach ($storeName in $storeNames) {
        $storeLocator = 'Windows\System32\GroupPolicy\' + $storeName + '\Registry.pol'
        $storePath = Join-Path $commonPath $storeName
        if (-not (Test-Path -LiteralPath $storePath -PathType Container)) {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Store directory not present; no policy file exists there in this image.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        try { $storeItem = Get-Item -LiteralPath $storePath -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        if (Test-LinkReparsePoint -Item $storeItem) {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Directory link not traversed.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        $filePath = Join-Path $storePath 'Registry.pol'
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'MissingOrInaccessible'; Error = 'No policy file in this store; absence does not prove no local policy was ever applied.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        try {
            $fileItem = Get-Item -LiteralPath $filePath -Force -ErrorAction Stop
        }
        catch {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        if (Test-LinkReparsePoint -Item $fileItem) {
            $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'File link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
            continue
        }
        $results.Add([pscustomobject]@{ Locator = $storeLocator; ItemType = 'File'; Extension = '.pol'; Length = $fileItem.Length; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; Parsed = $false })
    }
    return $results.ToArray()
}

function Get-OfflineDefaultHiveCandidate {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $ImageRoot)

    # INFERRED conventional candidate, not an exhaustive profile discovery API.
    # Metadata only; no hive load, byte read or transaction-log replay.
    $current = $ImageRoot
    $row = [ordered]@{ Path = $current; Status = ''; Length = $null }
    $components = @('', 'Users', 'Default', 'NTUSER.DAT')
    for ($index = 0; $index -lt $components.Count; $index++) {
        if ($index -gt 0) { $current = Join-Path $current $components[$index] }
        $row.Path = $current
        try {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.PSProvider.Name -ne 'FileSystem') {
                $row.Status = 'UnexpectedType'
                return [pscustomobject]$row
            }
            if (Test-LinkReparsePoint -Item $item) {
                $row.Status = 'SkippedReparsePoint'
                return [pscustomobject]$row
            }
            $expectDirectory = $index -lt ($components.Count - 1)
            if ([bool]$item.PSIsContainer -ne $expectDirectory) {
                $row.Status = 'UnexpectedType'
                return [pscustomobject]$row
            }
        }
        catch {
            $row.Status = 'MissingOrInaccessible'
            return [pscustomobject]$row
        }
    }
    $row.Length = $item.Length
    $row.Status = 'CandidatePresent'
    return [pscustomobject]$row
}

function Get-RedactedIdentifierValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Value,
        [Parameter(Mandatory = $true)][ValidateSet('Id')][string] $Kind
    )

    # Preserve stable correlation without disclosing the package's locally discovered name.
    # This hash is a pseudonymous locator, not proof of attribution or secret protection.
    $digest = Get-Sha256StringHex -Text $Value
    return ('<redacted {0}>#{1}' -f $Kind.ToLowerInvariant(), $digest.Substring(0, 12))
}

function Get-OfflineProvisioningPackageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # INFERRED from the existing live WS2 convention, not target-image verification.
    # Inspect immediate .ppkg entries only. Never traverse links, open package contents,
    # parse a package, execute it, or infer enrollment attribution from its presence.
    $components = @('Windows', 'Provisioning', 'Packages')
    $relative = $components -join '\'
    $results = New-Object 'System.Collections.Generic.List[object]'
    $current = $ImageRoot
    $relativeCursor = '.'
    try {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Mounted image root must be a normal FileSystem directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $item) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Image root not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    foreach ($component in $components) {
        $current = Join-Path $current $component
        if ($relativeCursor -eq '.') { $relativeCursor = $component } else { $relativeCursor = "$relativeCursor\$component" }
        try { $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $item) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }

    $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'FolderPresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
    try {
        $children = @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    if ($children.Count -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EmptyDirectory'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    $inspected = 0
    $packageEntries = 0
    $limitReached = $false
    foreach ($child in $children) {
        if ($inspected -ge $MaximumEntries) {
            $limitReached = $true
            $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries directory entries; remaining entries were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
            break
        }
        $inspected++
        $extension = [System.IO.Path]::GetExtension($child.Name)
        if ($extension -ieq '.ppkg') {
            $packageEntries++
            $locator = $relative + '\' + (Get-RedactedIdentifierValue -Value $child.Name -Kind 'Id')
            if (Test-LinkReparsePoint -Item $child) {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = if ($child.PSIsContainer) { 'Directory' } else { 'File' }; Extension = '.ppkg'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Package link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            if ($child.PSIsContainer) {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = '.ppkg'; Length = $null; Status = 'UnexpectedType'; Error = 'A directory named .ppkg is not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.ppkg'; Length = $child.Length; Status = 'PackagePresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
        }
    }
    if (-not $limitReached -and $packageEntries -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoPackageEntries'; Error = 'No immediate .ppkg entry was observed; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
    }
    return $results.ToArray()
}

function Get-OfflineProgramDataProvisioningInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 256
    )

    # Conventional ProgramData provisioning root (INFERRED from the Windows\
    # Provisioning convention, not a target-build contract). Immediate entries plus
    # one bounded subdirectory level for .ppkg metadata only: never traverse links,
    # open package contents, parse a package, execute it, or infer enrollment
    # attribution from its presence. Missing/limit is not clean.
    $components = @('ProgramData', 'Microsoft', 'Provisioning')
    $relative = $components -join '\'
    $results = New-Object 'System.Collections.Generic.List[object]'
    $current = $ImageRoot
    $relativeCursor = '.'
    try {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Mounted image root must be a normal FileSystem directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $item) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Image root not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    foreach ($component in $components) {
        $current = Join-Path $current $component
        if ($relativeCursor -eq '.') { $relativeCursor = $component } else { $relativeCursor = "$relativeCursor\$component" }
        try { $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if ($null -eq $item -or $item.PSProvider.Name -ne 'FileSystem' -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $item) {
            $results.Add([pscustomobject]@{ Locator = $relativeCursor; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }

    $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'FolderPresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
    try {
        $children = @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }
    if ($children.Count -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EmptyDirectory'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
        return $results.ToArray()
    }

    $inspected = 0
    $packageEntries = 0
    $limitReached = $false
    foreach ($child in $children) {
        if ($inspected -ge $MaximumEntries) {
            if (-not $limitReached) {
                $limitReached = $true
                $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries directory entries; remaining entries were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
            }
            break
        }
        $inspected++
        $locator = $relative + '\' + (Get-RedactedIdentifierValue -Value $child.Name -Kind 'Id')
        if (Test-LinkReparsePoint -Item $child) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = if ($child.PSIsContainer) { 'Directory' } else { 'File' }; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Entry not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
            continue
        }
        $extension = [System.IO.Path]::GetExtension($child.Name)
        if ($extension -ieq '.ppkg') {
            if ($child.PSIsContainer) {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = '.ppkg'; Length = $null; Status = 'UnexpectedType'; Error = 'A directory named .ppkg is not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            $packageEntries++
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.ppkg'; Length = $child.Length; Status = 'PackagePresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
            continue
        }
        if ($child.PSIsContainer) {
            # One bounded subdirectory level: provisioning containers commonly hold
            # the package one level down. Nothing deeper is walked.
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SubdirectoryPresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
            try {
                $grandchildren = @(Get-ChildItem -LiteralPath (Join-Path $current $child.Name) -Force -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
            }
            catch {
                $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            foreach ($grandchild in $grandchildren) {
                if ($inspected -ge $MaximumEntries) {
                    if (-not $limitReached) {
                        $limitReached = $true
                        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries directory entries; remaining entries were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
                    }
                    break
                }
                $inspected++
                if ([System.IO.Path]::GetExtension($grandchild.Name) -ine '.ppkg') { continue }
                if (Test-LinkReparsePoint -Item $grandchild) {
                    $results.Add([pscustomobject]@{ Locator = $locator + '\' + (Get-RedactedIdentifierValue -Value $grandchild.Name -Kind 'Id'); ItemType = if ($grandchild.PSIsContainer) { 'Directory' } else { 'File' }; Extension = '.ppkg'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Package link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
                    continue
                }
                if ($grandchild.PSIsContainer) {
                    $results.Add([pscustomobject]@{ Locator = $locator + '\' + (Get-RedactedIdentifierValue -Value $grandchild.Name -Kind 'Id'); ItemType = 'Directory'; Extension = '.ppkg'; Length = $null; Status = 'UnexpectedType'; Error = 'A directory named .ppkg is not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
                    continue
                }
                $packageEntries++
                $results.Add([pscustomobject]@{ Locator = $locator + '\' + (Get-RedactedIdentifierValue -Value $grandchild.Name -Kind 'Id'); ItemType = 'File'; Extension = '.ppkg'; Length = $grandchild.Length; Status = 'PackagePresent'; Error = ''; Attribution = 'unknown'; ContentsRead = $false })
            }
        }
    }
    if (-not $limitReached -and $packageEntries -eq 0) {
        $results.Add([pscustomobject]@{ Locator = $relative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoPackageEntries'; Error = 'No .ppkg entry was observed at this root or one level below; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
    }
    return $results.ToArray()
}

function Get-OfflineTokenBrokerInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot,
        [ValidateRange(1, 4096)][int] $MaximumEntries = 512,
        [ValidateRange(1, 256)][int] $MaximumProfiles = 64
    )

    # Presence/count metadata only for WAM/token-broker surfaces (SOURCED-THIRD-PARTY
    # claim TOKENBROKER-PATH-001): per-user TokenBroker\Cache *.tbres, OneAuth,
    # IdentityCache and Microsoft.AAD.BrokerPlugin_* package folders, plus the machine
    # systemprofile CloudAPCache. Token files are never opened, read, hashed or copied;
    # profile and entry names are redacted to stable IDs. Missing/limit is not clean.
    $results = New-Object 'System.Collections.Generic.List[object]'
    $usersRoot = Join-Path $ImageRoot 'Users'
    $profiles = @()
    try {
        if (-not (Test-Path -LiteralPath $usersRoot -PathType Container)) {
            $results.Add([pscustomobject]@{ Locator = 'Users'; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'; Attribution = 'unknown'; ContentsRead = $false })
        }
        else {
            $usersItem = Get-Item -LiteralPath $usersRoot -Force -ErrorAction Stop
            if (Test-LinkReparsePoint -Item $usersItem) {
                $results.Add([pscustomobject]@{ Locator = 'Users'; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Users root not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            }
            else {
                $profiles = @(Get-ChildItem -LiteralPath $usersRoot -Force -Directory -ErrorAction Stop | Where-Object { (-not (Test-LinkReparsePoint -Item $_)) } | Select-Object -First $MaximumProfiles)
                if ($profiles.Count -eq 0) {
                    $results.Add([pscustomobject]@{ Locator = 'Users'; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoProfileDirectories'; Error = 'No immediate Users profile directory was observed; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
                }
            }
        }
    }
    catch {
        $results.Add([pscustomobject]@{ Locator = 'Users'; ItemType = ''; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
    }

    $inspected = 0
    $limitReached = $false
    $perUserSurfaces = @(
        @{ Relative = 'AppData\Local\Microsoft\TokenBroker\Cache'; Kind = 'Cache' },
        @{ Relative = 'AppData\Local\Microsoft\OneAuth'; Kind = 'Directory' },
        @{ Relative = 'AppData\Local\Microsoft\IdentityCache'; Kind = 'Directory' },
        @{ Relative = 'AppData\Local\Packages\Microsoft.AAD.BrokerPlugin'; Kind = 'PackagePrefix' }
    )
    $surfaceHits = @{}
    foreach ($surface in $perUserSurfaces) { $surfaceHits[[string]$surface.Relative] = 0 }

    foreach ($profile in $profiles) {
        if ($inspected -ge $MaximumEntries) {
            if (-not $limitReached) {
                $limitReached = $true
                $results.Add([pscustomobject]@{ Locator = 'Users'; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries profile/surface inspections; remaining surfaces were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
            }
            break
        }
        $inspected++
        $redactedProfile = Get-RedactedIdentifierValue -Value $profile.Name -Kind 'Id'
        foreach ($surface in $perUserSurfaces) {
            $surfaceRelative = [string]$surface.Relative
            $surfaceLocator = 'Users\' + $redactedProfile + '\' + $surfaceRelative
            if ([string]$surface.Kind -eq 'PackagePrefix') {
                $packagesRoot = Join-Path (Join-Path $ImageRoot 'Users') (Join-Path $profile.Name 'AppData\Local\Packages')
                try {
                    if (-not (Test-Path -LiteralPath $packagesRoot -PathType Container)) { continue }
                    $packageDirs = @(Get-ChildItem -LiteralPath $packagesRoot -Force -Directory -ErrorAction Stop | Where-Object { $_.Name -like 'Microsoft.AAD.BrokerPlugin_*' -and (-not (Test-LinkReparsePoint -Item $_)) } | Select-Object -First 17)
                    if ($packageDirs.Count -gt 0) {
                        $surfaceHits[$surfaceRelative] = [int]$surfaceHits[$surfaceRelative] + $packageDirs.Count
                        $results.Add([pscustomobject]@{ Locator = $surfaceLocator + '*'; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; EntryCount = $packageDirs.Count })
                    }
                }
                catch {
                    $results.Add([pscustomobject]@{ Locator = $surfaceLocator + '*'; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
                }
                continue
            }
            $concrete = Join-Path (Join-Path $ImageRoot 'Users') (Join-Path $profile.Name ($surfaceRelative -replace '/', '\'))
            if (-not (Test-Path -LiteralPath $concrete -PathType Container)) { continue }
            try {
                $surfaceItem = Get-Item -LiteralPath $concrete -Force -ErrorAction Stop
            }
            catch {
                $results.Add([pscustomobject]@{ Locator = $surfaceLocator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            if (Test-LinkReparsePoint -Item $surfaceItem) {
                $results.Add([pscustomobject]@{ Locator = $surfaceLocator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
                continue
            }
            if ([string]$surface.Kind -eq 'Cache') {
                try {
                    $tbres = @(Get-ChildItem -LiteralPath $concrete -Force -File -Filter '*.tbres' -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
                }
                catch {
                    $results.Add([pscustomobject]@{ Locator = $surfaceLocator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
                    continue
                }
                if ($tbres.Count -eq 0) { continue }
                if ($tbres.Count -gt $MaximumEntries) {
                    if (-not $limitReached) {
                        $limitReached = $true
                        $results.Add([pscustomobject]@{ Locator = $surfaceLocator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'LimitReached'; Error = "Stopped after $MaximumEntries .tbres entries; remaining entries were not inspected."; Attribution = 'unknown'; ContentsRead = $false; EntriesInspected = $MaximumEntries })
                    }
                    break
                }
                $totalLength = 0
                foreach ($entry in $tbres) { $totalLength += $entry.Length }
                $surfaceHits[$surfaceRelative] = [int]$surfaceHits[$surfaceRelative] + $tbres.Count
                $results.Add([pscustomobject]@{ Locator = $surfaceLocator + '\*.tbres'; ItemType = 'File'; Extension = '.tbres'; Length = $totalLength; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; EntryCount = $tbres.Count })
            }
            else {
                $surfaceHits[$surfaceRelative] = [int]$surfaceHits[$surfaceRelative] + 1
                $results.Add([pscustomobject]@{ Locator = $surfaceLocator; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; EntryCount = 1 })
            }
        }
    }
    foreach ($surface in $perUserSurfaces) {
        $surfaceRelative = [string]$surface.Relative
        if (-not $limitReached -and [int]$surfaceHits[$surfaceRelative] -eq 0) {
            $results.Add([pscustomobject]@{ Locator = 'Users\<redacted id>\' + $surfaceRelative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'NoPresentEntries'; Error = 'Surface not observed in any inspected profile; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
        }
    }

    $machineRelative = 'Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\CloudAPCache'
    $machineCurrent = $ImageRoot
    $machineMissing = $false
    $machineReparse = $false
    foreach ($component in @('Windows', 'System32', 'config', 'systemprofile', 'AppData', 'Local', 'Microsoft', 'Windows', 'CloudAPCache')) {
        $machineCurrent = Join-Path $machineCurrent $component
        try { $machineItem = Get-Item -LiteralPath $machineCurrent -Force -ErrorAction Stop }
        catch {
            $machineMissing = $true
            break
        }
        if ($null -eq $machineItem -or -not $machineItem.PSIsContainer) { $machineMissing = $true; break }
        if (Test-LinkReparsePoint -Item $machineItem) { $machineReparse = $true; break }
    }
    if ($machineReparse) {
        $results.Add([pscustomobject]@{ Locator = $machineRelative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
    }
    elseif ($machineMissing) {
        $results.Add([pscustomobject]@{ Locator = $machineRelative; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed; this is not proof of absence elsewhere.'; Attribution = 'unknown'; ContentsRead = $false })
    }
    else {
        try {
            $machineChildren = @(Get-ChildItem -LiteralPath $machineCurrent -Force -ErrorAction Stop | Select-Object -First ($MaximumEntries + 1))
            $results.Add([pscustomobject]@{ Locator = $machineRelative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; EntryCount = $machineChildren.Count })
        }
        catch {
            $results.Add([pscustomobject]@{ Locator = $machineRelative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
        }
    }
    return $results.ToArray()
}

function Get-OfflineEventLogInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ImageRoot,
        [ValidateRange(1, 64)][int] $MaximumChannels = 16
    )

    # File-presence inventory for documented MDM/AAD/device-preparation event
    # channels (SOURCED claim EVENTLOG-PATH-001, Microsoft Learn ESP troubleshooting
    # lists the exact winevt\Logs file names). Presence and file metadata only:
    # channels are never opened, parsed, exported or copied, and an absent file is
    # not proof the channel is disabled or empty.
    $channelNames = @(
        'Microsoft-Windows-AAD%4Operational.evtx',
        'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx',
        'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Operational.evtx',
        'Microsoft-Windows-Provisioning-Diagnostics-Provider%4Admin.evtx',
        'Microsoft-Windows-ModernDeployment-Diagnostics-Provider%4Autopilot.evtx'
    )
    $results = New-Object 'System.Collections.Generic.List[object]'
    $logsRelative = 'Windows\System32\winevt\Logs'
    $logsDir = $ImageRoot
    foreach ($component in @('Windows', 'System32', 'winevt', 'Logs')) {
        $logsDir = Join-Path $logsDir $component
        try { $item = Get-Item -LiteralPath $logsDir -Force -ErrorAction Stop }
        catch {
            $results.Add([pscustomobject]@{ Locator = $logsRelative; ItemType = ''; Extension = ''; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed; channel presence was not evaluated.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if ($null -eq $item -or -not $item.PSIsContainer) {
            $results.Add([pscustomobject]@{ Locator = $logsRelative; ItemType = ''; Extension = ''; Length = $null; Status = 'UnexpectedType'; Error = 'Expected a normal directory.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
        if (Test-LinkReparsePoint -Item $item) {
            $results.Add([pscustomobject]@{ Locator = $logsRelative; ItemType = 'Directory'; Extension = ''; Length = $null; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'; Attribution = 'unknown'; ContentsRead = $false })
            return $results.ToArray()
        }
    }

    $channels = @($channelNames | Select-Object -First $MaximumChannels)
    foreach ($channel in $channels) {
        $locator = $logsRelative + '\' + $channel
        $channelPath = Join-Path $logsDir $channel
        if (-not (Test-Path -LiteralPath $channelPath -PathType Leaf)) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.evtx'; Length = $null; Status = 'MissingOrInaccessible'; Error = 'Channel file not found; this is not proof the channel is disabled or empty.'; Attribution = 'unknown'; ContentsRead = $false })
            continue
        }
        try {
            $channelItem = Get-Item -LiteralPath $channelPath -Force -ErrorAction Stop
        }
        catch {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.evtx'; Length = $null; Status = 'EnumerationError'; Error = $_.Exception.GetType().FullName; Attribution = 'unknown'; ContentsRead = $false })
            continue
        }
        if (Test-LinkReparsePoint -Item $channelItem) {
            $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.evtx'; Length = $null; Status = 'SkippedReparsePoint'; Error = 'File link not followed or opened.'; Attribution = 'unknown'; ContentsRead = $false })
            continue
        }
        $results.Add([pscustomobject]@{ Locator = $locator; ItemType = 'File'; Extension = '.evtx'; Length = $channelItem.Length; Status = 'Present'; Error = ''; Attribution = 'unknown'; ContentsRead = $false; LastWriteUtc = $channelItem.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') })
    }
    return $results.ToArray()
}

function Get-OfflineStartupFolderInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $ImageRoot)

    if (-not (Test-Path -LiteralPath $ImageRoot -PathType Container)) {
        throw "Mounted image root does not exist: '$ImageRoot'."
    }
    $imageItem = Get-Item -LiteralPath $ImageRoot -Force -ErrorAction Stop
    if (Test-LinkReparsePoint -Item $imageItem) {
        throw "Mounted image root must not be a reparse point: '$ImageRoot'."
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    $startupRoots = New-Object 'System.Collections.Generic.List[object]'
    $commonStartup = Join-Path $ImageRoot 'ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    $startupRoots.Add([pscustomobject]@{ Profile = 'Common'; Path = $commonStartup })

    $usersRoot = Join-Path $ImageRoot 'Users'
    if (-not (Test-Path -LiteralPath $usersRoot -PathType Container)) {
        $results.Add([pscustomobject]@{
            Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
            Extension = ''; Status = 'ProfilesRootUnavailable'; Error = 'Not found or access could not be confirmed.'
        })
    }
    else {
        try {
            $usersItem = Get-Item -LiteralPath $usersRoot -Force -ErrorAction Stop
            if (Test-LinkReparsePoint -Item $usersItem) {
                $results.Add([pscustomobject]@{
                    Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                    Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Users root not traversed.'
                })
            }
            else {
                $profiles = @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop | Select-Object -First 513)
                if ($profiles.Count -gt 512) {
                    $results.Add([pscustomobject]@{
                        Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'ProfileLimitReached'; Error = 'Only the first 512 profile directories are inspected.'
                    })
                    $profiles = @($profiles | Select-Object -First 512)
                }
                foreach ($profileDirectory in $profiles) {
                    $profileStartup = Join-Path $profileDirectory.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
                    if (Test-LinkReparsePoint -Item $profileDirectory) {
                        $results.Add([pscustomobject]@{
                            Profile = $profileDirectory.Name; Path = $profileStartup; ItemType = 'Directory'; Length = $null
                            Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Profile root not traversed.'
                        })
                    }
                    else {
                        $startupRoots.Add([pscustomobject]@{ Profile = $profileDirectory.Name; Path = $profileStartup })
                    }
                }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                Profile = ''; Path = $usersRoot; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'ProfilesEnumerationError'; Error = $_.Exception.Message
            })
        }
    }

    $maximumEntries = 10000
    $maximumDepth = 32
    $itemsInspected = 0
    $limitReached = $false
    foreach ($startupRoot in $startupRoots) {
        if ($limitReached) { break }
        try {
            # Walk one component at a time. Checking only the final folder can
            # follow a junction in AppData/ProgramData ancestry before detecting it.
            $rootPrefix = $ImageRoot
            if ($rootPrefix.Length -gt 3) { $rootPrefix = $rootPrefix.TrimEnd('\') }
            $relativePath = $startupRoot.Path.Substring($rootPrefix.Length).TrimStart('\')
            $currentPath = $rootPrefix
            $rootItem = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
            $unsafePath = $false
            foreach ($component in $relativePath.Split([char]'\')) {
                $currentPath = Join-Path $currentPath $component
                if (-not (Test-Path -LiteralPath $currentPath -PathType Container)) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $startupRoot.Path; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'MissingOrInaccessible'; Error = 'Not found or access could not be confirmed.'
                    })
                    $unsafePath = $true
                    break
                }
                $rootItem = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
                if (Test-LinkReparsePoint -Item $rootItem) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $currentPath; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'SkippedReparsePoint'; Error = 'Path component not traversed.'
                    })
                    $unsafePath = $true
                    break
                }
            }
            if ($unsafePath) { continue }

            $results.Add([pscustomobject]@{
                Profile = $startupRoot.Profile; Path = $rootItem.FullName; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'FolderPresent'; Error = ''
            })
            $pending = New-Object 'System.Collections.Generic.Stack[object]'
            $pending.Push([pscustomobject]@{ Path = $rootItem.FullName; Depth = 0 })
            while ($pending.Count -gt 0) {
                $directoryState = $pending.Pop()
                $directory = $directoryState.Path
                try {
                    $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | Select-Object -First ($maximumEntries + 1))
                }
                catch {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'EnumerationError'; Error = $_.Exception.Message
                    })
                    continue
                }
                if ($children.Count -eq 0) {
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                        Extension = ''; Status = 'EmptyDirectory'; Error = ''
                    })
                }
                foreach ($child in $children) {
                    if ($itemsInspected -ge $maximumEntries) {
                        $results.Add([pscustomobject]@{
                            Profile = $startupRoot.Profile; Path = $directory; ItemType = 'Directory'; Length = $null
                            Extension = ''; Status = 'EntryLimitReached'; Error = "Stopped after $maximumEntries entries across the Startup inventory."
                        })
                        $limitReached = $true
                        break
                    }
                    $itemsInspected++
                    if (Test-LinkReparsePoint -Item $child) {
                        $results.Add([pscustomobject]@{
                            Profile = $startupRoot.Profile; Path = $child.FullName
                            ItemType = if ($child.PSIsContainer) { 'Directory' } else { 'File' }
                            Length = if ($child.PSIsContainer) { $null } else { $child.Length }
                            Extension = if ($child.PSIsContainer) { '' } else { [System.IO.Path]::GetExtension($child.Name) }
                            Status = 'SkippedReparsePoint'; Error = 'Not traversed; inspect target separately.'
                        })
                        continue
                    }
                    if ($child.PSIsContainer) {
                        if ($directoryState.Depth -ge $maximumDepth) {
                            $results.Add([pscustomobject]@{
                                Profile = $startupRoot.Profile; Path = $child.FullName; ItemType = 'Directory'; Length = $null
                                Extension = ''; Status = 'DepthLimitReached'; Error = "Maximum traversal depth is $maximumDepth."
                            })
                        }
                        else {
                            $pending.Push([pscustomobject]@{ Path = $child.FullName; Depth = ($directoryState.Depth + 1) })
                        }
                        continue
                    }
                    $results.Add([pscustomobject]@{
                        Profile = $startupRoot.Profile; Path = $child.FullName; ItemType = 'File'
                        Length = $child.Length; Extension = [System.IO.Path]::GetExtension($child.Name)
                        Status = 'File'; Error = ''
                    })
                }
                if ($limitReached) { break }
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                Profile = $startupRoot.Profile; Path = $startupRoot.Path; ItemType = 'Directory'; Length = $null
                Extension = ''; Status = 'RootError'; Error = $_.Exception.Message
            })
        }
    }

    return $results.ToArray()
}

function Test-OfflineHiveNamePresent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName)

    # OpenSubKey can return null on failure, not just when a key is absent.
    # Enumerate the parent instead; a failure must stop cleanup rather than
    # permit unmounting with a potentially loaded hive. This is not atomic
    # against other processes changing HKLM and does not prove hive identity.
    if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName -and $HiveName -ne $script:DefaultUserHiveName) {
        throw 'Unexpected hive name.'
    }
    return @([Microsoft.Win32.Registry]::LocalMachine.GetSubKeyNames()) -contains $HiveName
}

# ---------------------------------------------------------------------------
# Transaction journal (spec 10.3, TX-03). One JSON line per transition, flushed
# to disk beside the working copy. Intent is recorded before the operation and
# an outcome only after it is observed. It is device-specific run evidence, not
# part of the repository's engineering state.
# ---------------------------------------------------------------------------
function New-ServicingJournal {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $TransactionId,
        [Parameter(Mandatory = $true)][string] $OwningRunId,
        [Parameter(Mandatory = $true)][string] $SourcePath,
        [Parameter(Mandatory = $true)][string] $SourceSha256,
        [Parameter(Mandatory = $true)][string] $WorkingCopyPath,
        [Parameter(Mandatory = $true)][int] $Index
    )
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create the transaction journal')) { return $null }
    try { [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None).Dispose() }
    catch { throw "Transaction journal '$Path' was not created. An earlier run may have used this working-copy path: inspect the journal and 'dism /Get-MountedImageInfo' before retrying, or choose a new -WorkingCopyPath. $($_.Exception.Message)" }
    return @{
        Path           = $Path
        TransactionId  = $TransactionId
        OwningRunId    = $OwningRunId
        Hives          = @{}
        Sequence       = 0
        ConfirmedState = 'Validated'
        Started        = @{}
        Source         = @{ path = $SourcePath; sha256 = $SourceSha256 }
        WorkingCopy    = @{ path = $WorkingCopyPath; sha256 = $null }
        Index          = $Index
    }
}

function Add-ServicingJournalRecord {
    [CmdletBinding()]
    param(
        [AllowNull()][System.Collections.IDictionary] $Journal,
        [Parameter(Mandatory = $true)][string] $Operation,
        [Parameter(Mandatory = $true)][ValidateSet('IntentRecorded', 'ExecutionStarted', 'OutcomeObserved', 'PostconditionVerified', 'OutcomeCommitted')][string] $RecordType,
        [string] $Intended = '',
        [string] $Observed = '',
        [string[]] $Resources = @(),
        [string] $RecoveryBoundary = 'The source image is never mounted or modified; recover from it.',
        [AllowNull()][System.Collections.IDictionary] $Detail,
        [switch] $Required
    )
    if ($null -eq $Journal) { return }
    $now = [DateTime]::UtcNow.ToString('o')
    if ($RecordType -eq 'IntentRecorded') { $Journal['Started'][$Operation] = $now }
    $confirms = $RecordType -in @('OutcomeObserved', 'PostconditionVerified', 'OutcomeCommitted')
    $Journal['Sequence'] = [int]$Journal['Sequence'] + 1
    $record = [ordered]@{
        TransactionId          = $Journal['TransactionId']
        OwningRunId            = $Journal['OwningRunId']
        Sequence               = $Journal['Sequence']
        OperationIdentity      = $Operation
        RecordType             = $RecordType
        PreviousConfirmedState = $Journal['ConfirmedState']
        IntendedState          = $Intended
        ObservedState          = $Observed
        SourceIdentity         = $Journal['Source']
        WorkingCopyIdentity    = $Journal['WorkingCopy']
        IndexIdentity          = $Journal['Index']
        ResourceIdentities     = @($Resources)
        StartedAtUtc           = $Journal['Started'][$Operation]
        ConfirmedAtUtc         = if ($confirms) { $now } else { $null }
        EvidenceReferences     = @($Journal['Path'])
        RecoveryBoundary       = $RecoveryBoundary
        Detail                 = $Detail
    }
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $record -Compress -Depth 5) + "`n")
        $stream = [System.IO.File]::Open([string]$Journal['Path'], [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
        finally { $stream.Dispose() }
        if ($confirms -and $Observed) { $Journal['ConfirmedState'] = $Observed }
    }
    catch {
        # Intent must be durable before a change. After a change, a failed
        # record must not hide or undo the operation that already happened.
        if ($Required) { throw "Transaction journal write failed before '$Operation'; refusing to continue: $($_.Exception.Message)" }
        Write-StatusLog "Cleanup warning: journal record for '$Operation' was not written: $($_.Exception.Message)" -Level Warning
    }
}

function New-OfflineHiveOwnershipRecord {
    # TX-06 record; kept in the journal so unload updates the same fields.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $HiveFile
    )
    $hive = [ordered]@{
        HiveId        = if ($HiveName -eq $script:SystemHiveName) { 'SYSTEM' } elseif ($HiveName -eq $script:SoftwareHiveName) { 'SOFTWARE' } else { 'DEFAULT-USER' }
        OriginalPath  = $HiveFile
        TemporaryName = $HiveName
        LoadStatus    = 'NotLoaded'
        HandleStatus  = 'NotOpened'
        UnloadStatus  = 'NotRequired'
    }
    if ($null -ne $script:ServicingJournal) { $script:ServicingJournal['Hives'][$HiveName] = $hive }
    return $hive
}

function Mount-OfflineHive {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $true)]
        [string] $HiveFile
    )

    if (-not $PSCmdlet.ShouldProcess($HiveName, 'Load a script-owned offline hive')) { return }
    if (-not (Test-Path -LiteralPath $HiveFile -PathType Leaf)) {
        throw "Offline hive file not found: '$HiveFile'. The mounted image may be corrupt or the mount failed."
    }

    # Pre-check: hive must not already be loaded (stale load from an interrupted run).
    if (Test-OfflineHiveNamePresent -HiveName $HiveName) {
        throw "Registry key 'HKLM\$HiveName' already exists. Do not proceed or unload it automatically: inspect its ownership and state before recovery."
    }

    # The loaded flag is set only AFTER a successful reg.exe LOAD (F5 review fix): a failed
    # load must not leave a stale 'loaded' flag that would make cleanup attempt an UNLOAD of a
    # hive that was never loaded and emit a false 'hive residue' warning.
    $hive = New-OfflineHiveOwnershipRecord -HiveName $HiveName -HiveFile $HiveFile
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation "LoadHive $HiveName" -RecordType 'IntentRecorded' -Intended 'HiveLoaded' -Resources @("HKLM\$HiveName", $HiveFile) -Detail $hive -Required
    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('LOAD', "HKLM\$HiveName", "`"$HiveFile`"") -Description "reg.exe LOAD HKLM\$HiveName"
    if ($HiveName -eq $script:SystemHiveName) { $script:SystemHiveLoaded = $true }
    elseif ($HiveName -eq $script:SoftwareHiveName) { $script:SoftwareHiveLoaded = $true }
    elseif ($HiveName -eq $script:DefaultUserHiveName) { $script:DefaultUserHiveLoaded = $true }
    else { throw 'Unexpected hive name.' }
    $hive['LoadStatus'] = 'Loaded'
    $hive['HandleStatus'] = 'Unverified'
    $hive['UnloadStatus'] = 'Pending'
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation "LoadHive $HiveName" -RecordType 'OutcomeObserved' -Observed 'HiveLoaded' -Resources @("HKLM\$HiveName") -Detail $hive
    Write-StatusLog "Loaded offline hive HKLM\$HiveName from '$HiveFile'." -Level Success
}

function Dismount-OfflineHive {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [string] $HiveName,

        [Parameter(Mandatory = $false)]
        [switch] $AllowMissing
    )

    if (-not $PSCmdlet.ShouldProcess($HiveName, 'Unload a script-owned offline hive')) { return }
    # Only an observed absence permits AllowMissing. Enumeration errors throw,
    # preserving the loaded flag and leaving the mount for manual recovery.
    if (-not (Test-OfflineHiveNamePresent -HiveName $HiveName)) {
        if ($AllowMissing) {
            if ($HiveName -eq $script:SystemHiveName) { $script:SystemHiveLoaded = $false }
            elseif ($HiveName -eq $script:SoftwareHiveName) { $script:SoftwareHiveLoaded = $false }
            elseif ($HiveName -eq $script:DefaultUserHiveName) { $script:DefaultUserHiveLoaded = $false }
            Write-StatusLog "No HKLM\$HiveName key was observed (nothing to unload)." -Level Verbose
            return
        }
        throw "Expected HKLM\$HiveName, but no key was observed. Refusing to continue."
    }
    $hive = $null
    if ($null -ne $script:ServicingJournal) { $hive = $script:ServicingJournal['Hives'][$HiveName] }
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation "UnloadHive $HiveName" -RecordType 'IntentRecorded' -Intended 'HiveUnloaded' -Resources @("HKLM\$HiveName") -Detail $hive
    $lastError = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('UNLOAD', "HKLM\$HiveName") -Description "reg.exe UNLOAD HKLM\$HiveName"
            if ($HiveName -eq $script:SystemHiveName) { $script:SystemHiveLoaded = $false }
            elseif ($HiveName -eq $script:SoftwareHiveName) { $script:SoftwareHiveLoaded = $false }
            elseif ($HiveName -eq $script:DefaultUserHiveName) { $script:DefaultUserHiveLoaded = $false }
            # reg.exe UNLOAD refuses while handles are open, so success proves their release.
            if ($null -ne $hive) { $hive['HandleStatus'] = 'Released'; $hive['UnloadStatus'] = 'Unloaded' }
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation "UnloadHive $HiveName" -RecordType 'OutcomeObserved' -Observed 'HiveUnloaded' -Resources @("HKLM\$HiveName") -Detail $hive
            Write-StatusLog "Unloaded offline hive HKLM\$HiveName." -Level Success
            return
        }
        catch { $lastError = "reg.exe UNLOAD HKLM\$HiveName failed (attempt $attempt of 3): $($_.Exception.Message)" }
        if ($attempt -lt 3) {
            Write-StatusLog "$lastError Retrying after garbage collection ..." -Level Warning
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()
            Start-Sleep -Seconds 2
        }
    }

    if ($null -ne $hive) { $hive['HandleStatus'] = 'Unknown'; $hive['UnloadStatus'] = 'Failed' }
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation "UnloadHive $HiveName" -RecordType 'OutcomeObserved' -Observed 'UnloadFailed' -Resources @("HKLM\$HiveName") -Detail $hive
    throw "$lastError Hive handles may still be open (e.g. an open regedit/Explorer window on the hive). Close them and unload manually: reg.exe UNLOAD `"HKLM\$HiveName`"."
}

function Get-OfflineControlSet {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName)

    # Default is selected at the next normal startup; Current describes the last boot.
    $select = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\Select")
    if ($null -eq $select) { throw 'Offline SYSTEM Select key is missing.' }
    try {
        $number = $select.GetValue('Default', $null)
        if ($null -eq $number -or $select.GetValueKind('Default') -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $number -lt 1 -or $number -gt 999) {
            throw 'Offline SYSTEM Select\Default is missing or invalid.'
        }
    }
    finally { $select.Dispose() }
    $set = 'ControlSet{0:D3}' -f $number
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\$set\Control\Session Manager")
    if ($null -eq $key) { throw "Offline SYSTEM $set\Control\Session Manager is missing." }
    $key.Dispose()
    Write-StatusLog "Next default control set: $set. Recovery boot may select a different set." -Level Success
    return $set
}

function Add-OfflinePolicyValue {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $HiveName,
          [Parameter(Mandatory = $true)][hashtable] $Policy)
    if ($HiveName -ne $script:SystemHiveName -and $HiveName -ne $script:SoftwareHiveName -and $HiveName -ne $script:DefaultUserHiveName) { throw 'WS1 refuses live registry writes; only its unique offline hive aliases are permitted.' }
    if (-not $PSCmdlet.ShouldProcess("$HiveName\$($Policy.Path)\$($Policy.Name)", 'Write a policy into a script-owned offline hive')) { return }
    $path = "$HiveName\$($Policy.Path)"
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($path)
        if ($null -eq $key) { throw "Cannot open HKLM\$path for writing." }
        if ($Policy.Type -eq 'REG_DWORD') {
            $key.SetValue($Policy.Name, [int]$Policy.Data, [Microsoft.Win32.RegistryValueKind]::DWord)
        }
        elseif ($Policy.Type -eq 'REG_SZ') {
            $key.SetValue($Policy.Name, [string]$Policy.Data, [Microsoft.Win32.RegistryValueKind]::String)
        }
        else { throw "Unsupported registry type $($Policy.Type)." }
        $script:WriteSuccess++
        Write-StatusLog "Set HKLM\$path\$($Policy.Name) = $($Policy.Data) ($($Policy.Type))" -Level Verbose
    }
    catch { $script:WriteFailed++; throw }
    finally { if ($null -ne $key) { $key.Dispose() } }
}

function Test-PolicyValueData {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Type,
          [Parameter(Mandatory = $true)][Microsoft.Win32.RegistryValueKind] $ActualKind,
          [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object] $Actual,
          [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][object] $Expected)
    # Match the same coercions used by SetValue, then compare scalar data
    # explicitly. A case-sensitive PowerShell comparison is not necessarily
    # an ordinal (exact code-unit) string comparison.
    if ($Type -eq 'REG_DWORD') {
        return ($ActualKind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $Actual -is [int] -and $Actual -eq [int]$Expected)
    }
    if ($Type -eq 'REG_SZ') {
        return ($ActualKind -eq [Microsoft.Win32.RegistryValueKind]::String -and $Actual -is [string] -and [string]::Equals($Actual, [string]$Expected, [System.StringComparison]::Ordinal))
    }
    throw "Unsupported registry type $Type."
}

function Test-OfflinePolicyValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $HiveName,
          [Parameter(Mandatory = $true)][hashtable] $Policy)
    if ($Policy.Type -notin @('REG_DWORD', 'REG_SZ')) { throw "Unsupported registry type $($Policy.Type)." }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$HiveName\$($Policy.Path)")
    if ($null -eq $key) { return @{ Passed = $false; Actual = '<missing key>'; ActualKind = '<missing>' } }
    try {
        if ($key.GetValueNames() -notcontains $Policy.Name) {
            return @{ Passed = $false; Actual = '<missing value>'; ActualKind = '<missing>' }
        }
        $kind = $key.GetValueKind($Policy.Name)
        $actual = $key.GetValue($Policy.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $passed = Test-PolicyValueData -Type $Policy.Type -ActualKind $kind -Actual $actual -Expected $Policy.Data
        return @{ Passed = $passed; Actual = $actual; ActualKind = $kind }
    }
    finally { $key.Dispose() }
}

function Add-OfflineEgressBlockRule {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Rule,
        [Parameter(Mandatory = $true)][string] $RunId
    )
    if ($HiveName -ne $script:SystemHiveName) { throw 'WS1 refuses live registry writes; egress rules target only the script-owned offline SYSTEM hive alias.' }
    if ($ControlSet -notmatch '^ControlSet(?!000)[0-9]{3}$') { throw "Invalid selected control-set name '$ControlSet'." }
    $valueName = Get-EgressFirewallValueName -Rule $Rule
    $data = ConvertTo-EgressFirewallRuleString -Rule $Rule -RunId $RunId
    $keyPath = "$HiveName\$ControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    if (-not $PSCmdlet.ShouldProcess("$keyPath\$valueName", 'Write an outbound egress block rule into the offline SYSTEM hive')) { return $false }
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($keyPath)
        if ($null -eq $key) { throw "Cannot open HKLM\$keyPath for writing." }
        $key.SetValue($valueName, $data, [Microsoft.Win32.RegistryValueKind]::String)
        return $true
    }
    finally { if ($null -ne $key) { $key.Dispose() } }
}

function Test-OfflineEgressBlockRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][string] $ValueName,
        [Parameter(Mandatory = $true)][string] $ExpectedData,
        [switch] $NormalizeRunTag
    )
    $keyPath = "$HiveName\$ControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath)
    if ($null -eq $key) { return @{ Passed = $false; Actual = '<missing key>' } }
    try {
        if ($key.GetValueNames() -notcontains $ValueName) { return @{ Passed = $false; Actual = '<missing value>' } }
        $kind = $key.GetValueKind($ValueName)
        if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String) { return @{ Passed = $false; Actual = "<kind:$kind>" } }
        $actual = [string]$key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($NormalizeRunTag) {
            # A later phase invocation carries its own run id, so the run tag is
            # normalized on both sides; every other byte must still match.
            $normActual = [regex]::Replace($actual, '; run=[0-9a-f]{32}', '; run=<normalized>')
            $normExpected = [regex]::Replace($ExpectedData, '; run=[0-9a-f]{32}', '; run=<normalized>')
            $passed = [string]::Equals($normActual, $normExpected, [System.StringComparison]::Ordinal)
            return @{ Passed = $passed; Actual = $actual }
        }
        return @{ Passed = [string]::Equals($actual, $ExpectedData, [System.StringComparison]::Ordinal); Actual = $actual }
    }
    finally { $key.Dispose() }
}

function Get-DismMountedImageInfoText {
    [CmdletBinding()]
    param()

    $savedPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $mountedInfoLines = @(& $script:DismExe '/Get-MountedImageInfo' 2>&1 | ForEach-Object { $_.ToString() })
        $mountedInfoExitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    if ($null -eq $mountedInfoExitCode -or $mountedInfoExitCode -ne 0) {
        throw "DISM /Get-MountedImageInfo failed (exit $mountedInfoExitCode): $($mountedInfoLines -join "`n")"
    }
    return ($mountedInfoLines -join "`n")
}

function Test-LinkReparsePoint {
    # A mounted WIM presents its files, and under /Optimize the directories not
    # yet listed, as reparse points tagged IO_REPARSE_TAG_WIM. Those and
    # WOF-compressed files are image content. Every other tag (junction, symbolic
    # link) is a link that may leave the image and is never followed; a tag that
    # cannot be read counts as a link.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)] $Item)

    if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { return $false }
    if (-not ('WimServicerReparse' -as [type])) {
        $source = @"
using System;
using System.Runtime.InteropServices;
public static class WimServicerReparse {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FindData {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint SizeHigh, SizeLow, ReparseTag, Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string AlternateName;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string fileName, out FindData data);
    [DllImport("kernel32.dll")]
    private static extern bool FindClose(IntPtr handle);
    public static bool IsImageBacked(string path) {
        FindData data;
        IntPtr handle = FindFirstFileW(path, out data);
        if (handle == new IntPtr(-1)) { return false; }
        FindClose(handle);
        // A folder stops being a reparse point once it has been listed, and the
        // tag field is only defined while the attribute is set.
        if ((data.Attributes & 0x400u) == 0u) { return true; }
        switch (data.ReparseTag) {
            case 0x80000008u: // IO_REPARSE_TAG_WIM
            case 0x80000017u: // IO_REPARSE_TAG_WOF
                return true;
            default:
                return false;
        }
    }
}
"@
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
    }
    if ($null -eq $Item.PSObject.Properties['FullName']) { return $true }
    $path = ([string]$Item.FullName).TrimEnd('\')
    if ($path.Length -ge 248 -and -not $path.StartsWith('\\')) { $path = '\\?\' + $path }
    return -not [WimServicerReparse]::IsImageBacked($path)
}

function Assert-NoImageLinkPath {
    # Image links can point anywhere on the servicing host (a captured symbolic
    # link keeps its absolute target), so nothing is loaded or written through one.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $ImageRoot,
        [Parameter(Mandatory = $true)][string] $RelativePath
    )
    $cursor = $ImageRoot
    foreach ($part in @($RelativePath -split '[\\/]' | Where-Object { $_ })) {
        $cursor = Join-Path $cursor $part
        try { $attributes = [System.IO.File]::GetAttributes($cursor) }
        catch [System.IO.FileNotFoundException] { return }
        catch [System.IO.DirectoryNotFoundException] { return }
        if (Test-LinkReparsePoint -Item ([pscustomobject]@{ Attributes = $attributes; FullName = $cursor })) {
            throw "The image path '$RelativePath' goes through a link at '$cursor'; it is never followed. (ParamError)"
        }
    }
}

function Get-ImageTreeDeleteBlocker {
    # Why an image directory must not be deleted recursively, or ''. Windows
    # PowerShell 5.1 can delete through a junction, so every directory is listed;
    # a link anywhere, or a walk that cannot finish, blocks the delete.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [ValidateRange(1, 1048576)][int] $MaximumDirectories = 4096
    )
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($Path)
    $visited = 0
    while ($queue.Count -gt 0) {
        $visited++
        if ($visited -gt $MaximumDirectories) { return "more than $MaximumDirectories directories; cannot prove it holds no link" }
        $current = $queue.Dequeue()
        try { $children = @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop) }
        catch { return "'$current' could not be listed: $($_.Exception.Message)" }
        foreach ($child in $children) {
            if (Test-LinkReparsePoint -Item $child) { return "'$($child.FullName)' is a link; nothing is deleted through a link" }
            if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
        }
    }
    return ''
}

function Assert-NoReparsePointPath {
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Label)

    $pathCursor = [System.IO.Path]::GetFullPath($Path)
    $pathRoot = [System.IO.Path]::GetPathRoot($pathCursor)
    while (-not [string]::IsNullOrEmpty($pathCursor)) {
        if (Test-Path -LiteralPath $pathCursor) {
            $pathItem = Get-Item -LiteralPath $pathCursor -Force -ErrorAction Stop
            if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$Label path contains a reparse-point directory or file: '$pathCursor'. Choose a normal path; redirected paths are refused."
            }
        }
        if ([string]::Equals($pathCursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $nextPathCursor = Split-Path -Parent $pathCursor
        if ([string]::IsNullOrEmpty($nextPathCursor) -or [string]::Equals($nextPathCursor, $pathCursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $pathCursor = $nextPathCursor
    }
}

function Test-CatalogueRegistryPath {
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Path)

    # Relative to the offline SOFTWARE hive, or to the NTUSER.DAT root for user
    # rows (Software\Policies\Microsoft). Exception keys are deliberately
    # narrow (W1-0060..0062 Paint and W1-0155 Notepad). Never accept provider or
    # absolute paths, traversal segments or wildcard syntax.
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -cne $Path.Trim()) { return $false }
    if ($Path -notmatch '^[A-Za-z0-9_. -]+(?:\\[A-Za-z0-9_. -]+)*$') { return $false }
    $segments = $Path.Split([char]92)
    foreach ($segment in $segments) {
        if ($segment -eq '.' -or $segment -eq '..' -or $segment -cne $segment.Trim()) { return $false }
    }
    if ($Path -match '^Policies\\Microsoft(?:\\|$)') { return $true }
    if ($Path -match '^Software\\Policies\\Microsoft(?:\\|$)') { return $true }
    if ($Path -eq 'Policies\WindowsNotepad') { return $true }
    if ($Path -eq 'Microsoft\Windows\CurrentVersion\Policies\Paint') { return $true }
    return $false
}

function Read-OfflineCatalogueSnapshot {
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Path)

    # Default to the reviewed adjacent catalogue. An explicit path is operator input,
    # not a trust decision: every row still passes the same schema and path allow-list.
    if (-not [string]::IsNullOrEmpty($Path) -and [string]::IsNullOrWhiteSpace($Path)) { throw 'CataloguePath must not contain only whitespace.' }
    $catalogueFile = if ([string]::IsNullOrEmpty($Path)) { Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json' } else { $Path }
    $catalogueFile = Get-FileSystemProviderPath -Path $catalogueFile
    $catalogueFile = [System.IO.Path]::GetFullPath($catalogueFile)
    if ([System.IO.Path]::GetExtension($catalogueFile) -ine '.json') { throw "CataloguePath must name a .json file: '$catalogueFile'." }
    if (-not (Test-Path -LiteralPath $catalogueFile -PathType Leaf)) { throw "Offline-policy catalogue not found: '$catalogueFile'. Supply an existing JSON catalogue; the default is adjacent to WIM-Servicer-2.0.0.ps1." }
    Assert-NoReparsePointPath -Path $catalogueFile -Label 'CataloguePath'
    $bytes = [System.IO.File]::ReadAllBytes($catalogueFile)
    if ($bytes.Length -eq 0) { throw "Offline-policy catalogue is empty: '$catalogueFile'." }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash($bytes) }
    finally { $sha.Dispose() }
    $hash = ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $offset = 3 }
    $utf8 = [System.Text.UTF8Encoding]::new($true, $true)
    try { $text = $utf8.GetString($bytes, $offset, $bytes.Length - $offset) }
    catch { throw "Offline-policy catalogue '$catalogueFile' is not valid UTF-8: $($_.Exception.Message)" }
    $trimmedText = $text.TrimStart()
    if ($trimmedText.Length -eq 0 -or $trimmedText[0] -ne '{') { throw "Offline-policy catalogue '$catalogueFile' must be a JSON object." }
    try { $catalogueJson = $text | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Offline-policy catalogue '$catalogueFile' is not valid JSON: $($_.Exception.Message)" }
    if ($null -eq $catalogueJson -or $catalogueJson -isnot [pscustomobject]) { throw "Offline-policy catalogue '$catalogueFile' must be a JSON object." }
    $schema = if ($catalogueJson.PSObject.Properties.Name -contains 'schema_version') { [string]$catalogueJson.schema_version } else { $null }
    return [pscustomobject]@{ Path = $catalogueFile; Sha256 = $hash; SchemaVersion = $schema; Text = $text; Document = $catalogueJson }
}

function Get-PolicyCatalog {
    [CmdletBinding()]
    param(
        [object] $Snapshot,
        [AllowEmptyString()][string] $CataloguePath
    )

    # Structured catalog: static rows are data-driven (WIM-Servicer-Catalogue.json
    # alongside this script, schema_version 1); param-driven rows (AllowTelemetry /
    # DODownloadMode / DeferFeatureUpdatesPeriodInDays / DeferQualityUpdatesPeriodInDays)
    # and the optional TargetReleaseVersion pin remain code-side because their data
    # depends on operator-supplied parameters. WPBT (SYSTEM hive) is handled separately
    # in main; it is NOT part of this catalogue.
    # This function is called more than once per run (plan/preview, then the SOFTWARE-hive
    # section). Reset the accumulators first, otherwise the disclosure counts would double.
    $script:CatalogueUnverifiedRows.Clear()
    $script:CatalogueRowsRequiringBeforeFirstBoot = 0
    $script:CatalogueRowsWithRuntimeGate = 0
    if ($null -eq $Snapshot) {
        if ($null -ne $script:CatalogueSnapshot -and [string]::IsNullOrEmpty($CataloguePath)) { $Snapshot = $script:CatalogueSnapshot }
        else { $Snapshot = Read-OfflineCatalogueSnapshot -Path $CataloguePath }
    }
    $catalogueFile = $Snapshot.Path
    $catalogueJson = $Snapshot.Document
    # Schema pin. The Python contract test asserts schema_version 1, but the product must
    # refuse an older/newer document at runtime too, otherwise a hand-edited catalogue
    # could be applied under semantics this script does not implement.
    if ($catalogueJson.PSObject.Properties.Name -notcontains 'schema_version') {
        throw "Offline-policy catalogue '$catalogueFile' is missing 'schema_version'."
    }
    if ($catalogueJson.schema_version -isnot [int] -and $catalogueJson.schema_version -isnot [long]) {
        throw "Offline-policy catalogue '$catalogueFile' declares a non-integer schema_version."
    }
    if ([int]$catalogueJson.schema_version -ne 1) {
        throw "Offline-policy catalogue '$catalogueFile' declares schema_version $($catalogueJson.schema_version); this script implements schema_version 1 only."
    }
    if ($catalogueJson.PSObject.Properties.Name -notcontains 'settings') {
        throw "Offline-policy catalogue '$catalogueFile' is missing 'settings'."
    }
    if ($null -eq $catalogueJson.settings -or $catalogueJson.settings -isnot [array]) {
        throw "Offline-policy catalogue '$catalogueFile' 'settings' must be an array."
    }
    $catalogueRows = @($catalogueJson.settings)
    if ($catalogueRows.Count -lt 1) {
        throw "Offline-policy catalogue '$catalogueFile' has no 'settings' rows."
    }

    # Param-driven rows, merged at their exact original positions (0-based original
    # index in the pre-refactor catalog array).
    # These rows stay in code because their value is a parameter, not catalogue data. They
    # still carry the same provenance shape as catalogue rows so the evidence manifest never
    # shows a written value with no reviewable origin: the label states that the VALUE is an
    # operator parameter and only the path/policy identity is the documented part.
    $paramProvenance = @{ Label = 'SOURCED'; Role = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'on'; RequiresBeforeFirstBoot = $false; Tier = 'A'; Window = 'W1' }
    $paramByPosition = @{
        81  = @{ Name = 'AllowTelemetry'; Path = 'Policies\Microsoft\Windows\DataCollection'; Data = $AllowTelemetryValue; Category = 'Privacy'; OriginalLine = 135; CatalogueId = 'PARAM-ALLOWTELEMETRY'; Claims = @('WS1-CATALOGUE-PRIVACY-001'); RuntimeValidation = 'R7 human gate: confirm effective diagnostic level on a booted image; the OS may ignore 0.' }
        87  = @{ Name = 'DODownloadMode'; Path = 'Policies\Microsoft\Windows\DeliveryOptimization'; Data = $DODownloadMode; Category = 'Privacy'; OriginalLine = 141; CatalogueId = 'PARAM-DODOWNLOADMODE'; Claims = @('WS1-CATALOGUE-PRIVACY-001'); RuntimeValidation = 'R7 human gate: confirm Delivery Optimization behavior on a booted image.' }
        159 = @{ Name = 'DeferFeatureUpdatesPeriodInDays'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Data = $DeferFeatureDays; Category = 'WindowsUpdate'; OriginalLine = 0; CatalogueId = 'PARAM-DEFERFEATURE'; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001'); RuntimeValidation = 'R7 human gate: confirm deferral behavior; the service enforces its own maximum.' }
        160 = @{ Name = 'DeferQualityUpdatesPeriodInDays'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; Data = $DeferQualityDays; Category = 'WindowsUpdate'; OriginalLine = 0; CatalogueId = 'PARAM-DEFERQUALITY'; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001'); RuntimeValidation = 'R7 human gate: confirm deferral behavior; the service enforces its own maximum.' }
    }

    # Static rows carry their original position; the merged catalog must be contiguous
    # (0..count-1) so the applied order matches the pre-refactor script.
    # Documented-row contract. Every row must state the goal it serves, the scope and
    # registry role it occupies, the mechanism, the impact, the paths it does NOT cover,
    # how it is validated offline and at runtime, whether it must land before first boot,
    # and its default. The Python schema test enforces the same shape, but the product must
    # refuse an under-documented row at runtime too: an undocumented row cannot be reviewed,
    # and silently applying it would make the catalogue the single unreviewable authority.
    $documentedFields = @('goal', 'scope', 'role', 'purpose', 'mechanism', 'skip_switch', 'default_state', 'impact', 'uncovered', 'offline_validation', 'runtime_validation', 'requires_before_first_boot', 'applicability', 'tier', 'window')
    $documentedGoals = @('G1', 'G2', 'G3', 'G4', 'G5', 'G6', 'G7', 'G8', 'G9')
    $documentedDefaults = @('on', 'off', 'opt-in')
    $documentedTiers = @('A', 'B', 'C')
    $documentedWindows = @('W1', 'W2', 'W3')
    # Longest prefixes are listed first so a specific label cannot be shadowed. OPERATOR-PARAM
    # is reserved for the code-side rows whose VALUE comes from a parameter (not catalogue data).
    $documentedLabels = @('SOURCED-THIRD-PARTY', 'VERIFIED-LOCAL', 'OPERATOR-PARAM', 'CONFIRMED', 'UNVERIFIED', 'SOURCED', 'INFERRED')
    $staticByPosition = @{}
    # Unique hive+path+value-name. The Python schema validator enforces this and the
    # operator runbook documents it, so the product must enforce it at runtime as well:
    # two rows targeting the same value would otherwise write it twice and make the
    # evidence manifest ambiguous about which desired value actually won.
    $seenTargets = @{}
    foreach ($setting in $catalogueRows) {
        if ($null -eq $setting.position) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' is missing 'position'."
        }
        $pos = [int]$setting.position
        if ($staticByPosition.ContainsKey($pos)) {
            throw "Offline-policy catalogue has a duplicate position $pos."
        }
        $rowId = [string]$setting.id
        foreach ($field in $documentedFields) {
            if ($setting.PSObject.Properties.Name -notcontains $field) {
                throw "Offline-policy catalogue row '$rowId' is missing documented field '$field'. Every row must state its goal, scope, mechanism, impact, uncovered paths and validation so it can be reviewed."
            }
            if ($field -ne 'requires_before_first_boot' -and [string]::IsNullOrWhiteSpace([string]$setting.$field)) {
                throw "Offline-policy catalogue row '$rowId' has an empty documented field '$field'."
            }
        }
        $requiresFirstBoot = $setting.requires_before_first_boot
        if ($requiresFirstBoot -isnot [bool]) {
            throw "Offline-policy catalogue row '$rowId' has a non-boolean 'requires_before_first_boot'."
        }
        if ($documentedGoals -notcontains [string]$setting.goal) {
            throw "Offline-policy catalogue row '$rowId' declares goal '$([string]$setting.goal)'; expected G1-G9."
        }
        if ($documentedDefaults -notcontains [string]$setting.default_state) {
            throw "Offline-policy catalogue row '$rowId' declares default_state '$([string]$setting.default_state)'; expected on, off or opt-in."
        }
        if ($documentedTiers -notcontains [string]$setting.tier) {
            throw "Offline-policy catalogue row '$rowId' declares tier '$([string]$setting.tier)'; expected A, B or C."
        }
        if ($documentedWindows -notcontains [string]$setting.window) {
            throw "Offline-policy catalogue row '$rowId' declares window '$([string]$setting.window)'; expected W1, W2 or W3."
        }
        $rowLabel = [string]$setting.label
        if ($rowLabel -eq 'SOURCED' -and ($setting.PSObject.Properties.Name -notcontains 'source_mapping' -or $null -eq $setting.source_mapping -or -not @($setting.source_mapping.PSObject.Properties.Name).Count)) {
            throw "Offline-policy catalogue row '$rowId' is SOURCED but has no source_mapping."
        }
        if ([string]$setting.default_state -eq 'on' -and $rowLabel -ne 'SOURCED') {
            throw "Offline-policy catalogue row '$rowId' is default-on but is not SOURCED; default writes require primary-source mapping."
        }
        $labelRecognised = $false
        foreach ($knownLabel in $documentedLabels) {
            if ($rowLabel.StartsWith($knownLabel, [System.StringComparison]::Ordinal)) { $labelRecognised = $true; break }
        }
        if (-not $labelRecognised) {
            throw "Offline-policy catalogue row '$rowId' carries evidence label '$rowLabel'; expected one of $($documentedLabels -join ', ')."
        }
        # Every row must carry at least one claim anchor. WS1 does not require the
        # state directory, so it validates the SHAPE here; the repository test suite
        # proves each id actually resolves to a provenance row. WS2 Plan and Apply,
        # which already require state\COVERAGE.json, also check claim expiry.
        $rowClaims = @($setting.claims)
        if ($rowClaims.Count -lt 1) {
            throw "Offline-policy catalogue row '$rowId' carries no claim anchor; every row must name at least one state/CLAIMS.csv id."
        }
        foreach ($claimId in $rowClaims) {
            if ([string]$claimId -notmatch '^[A-Z0-9][A-Za-z0-9-]+$') {
                throw "Offline-policy catalogue row '$rowId' carries a malformed claim id '$([string]$claimId)'."
            }
        }
        if ([string]::IsNullOrWhiteSpace([string]$setting.runtime_validation) -or [string]$setting.runtime_validation -notmatch 'R7|human gate|booted') {
            throw "Offline-policy catalogue row '$rowId' must state runtime validation (the R7 human gate); an offline write never proves enforced behaviour."
        }
        if ($requiresFirstBoot) { $script:CatalogueRowsRequiringBeforeFirstBoot++ }
        $script:CatalogueRowsWithRuntimeGate++
        $staticByPosition[$pos] = $setting
        $targetKey = ([string]$setting.hive) + '|' + ([string]$setting.path) + '|' + ([string]$setting.name)
        if ($seenTargets.ContainsKey($targetKey)) {
            throw "Offline-policy catalogue has a duplicate hive+path+name target: $targetKey (rows '$($seenTargets[$targetKey])' and '$([string]$setting.id)')."
        }
        $seenTargets[$targetKey] = [string]$setting.id
    }
    foreach ($key in $paramByPosition.Keys) {
        if ($staticByPosition.ContainsKey($key)) {
            throw "Offline-policy catalogue position $key is used by both a static row and a param-driven row."
        }
    }
    $allPositions = @()
    foreach ($key in $staticByPosition.Keys) { $allPositions += [int]$key }
    foreach ($key in $paramByPosition.Keys) { $allPositions += [int]$key }
    $sortedPositions = @($allPositions | Sort-Object)
    for ($i = 0; $i -lt $sortedPositions.Count; $i++) {
        if ($sortedPositions[$i] -ne $i) {
            throw "Offline-policy catalogue positions are not contiguous (expected $i at sorted position $i)."
        }
    }

    $catalog = [System.Collections.ArrayList]::new()
    foreach ($position in $sortedPositions) {
        if ($paramByPosition.ContainsKey($position)) {
            $row = $paramByPosition[$position]
            $null = $catalog.Add(@{
                Hive = 'SOFTWARE'
                Path = $row.Path
                Name = $row.Name
                Type = 'REG_DWORD'
                Data = $row.Data
                Category = $row.Category
                OriginalLine = $row.OriginalLine
                CatalogueId = $row.CatalogueId
                Claims = @($row.Claims + @('WS1-PARAM-ADMX-MAPPING-001'))
                Label = $paramProvenance.Label
                ProvenanceRole = $paramProvenance.Role
                Goal = $paramProvenance.Goal
                Scope = $paramProvenance.Scope
                DefaultState = $paramProvenance.DefaultState
                Applicability = 'OPERATOR-PARAM: policy identity sourced; exact target and operator value require R7.'
                BlockedReason = ''
                RuntimeValidation = $row.RuntimeValidation
                RequiresBeforeFirstBoot = $paramProvenance.RequiresBeforeFirstBoot
            })
            $script:CatalogueRowsWithRuntimeGate++
            continue
        }
        $setting = $staticByPosition[$position]
        $type = [string]$setting.type
        $path = [string]$setting.path
        $name = [string]$setting.name
        if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($name)) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' is missing path or name."
        }
        if (-not (Test-CatalogueRegistryPath -Path $path)) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' has an unsafe registry path '$path'."
        }
        $rowHive = [string]$setting.hive
        if ($rowHive -notin @('SOFTWARE', 'HKCU')) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' targets unsupported hive '$rowHive'."
        }
        # Hive and scope are one decision: SOFTWARE rows are machine-scope; HKCU rows
        # target the default-user NTUSER.DAT template (the user-scope write path).
        $rowScope = [string]$setting.scope
        if ($rowHive -eq 'SOFTWARE' -and $rowScope -ne 'machine') {
            throw "Offline-policy catalogue row '$([string]$setting.id)' pairs hive SOFTWARE with scope '$rowScope'; expected 'machine'."
        }
        if ($rowHive -eq 'HKCU' -and $rowScope -ne 'default-user') {
            throw "Offline-policy catalogue row '$([string]$setting.id)' pairs hive HKCU with scope '$rowScope'; expected 'default-user'."
        }
        if (($rowHive -eq 'HKCU') -ne $path.StartsWith('Software\', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' has path '$path' for hive $rowHive; only HKCU rows start with Software\."
        }
        if ($type -notin @('REG_DWORD', 'REG_SZ')) {
            throw "Offline-policy catalogue row '$([string]$setting.id)' has unsupported type '$type'."
        }
        if ($type -eq 'REG_DWORD') {
            if ($setting.data -isnot [int] -and $setting.data -isnot [long]) {
                throw "Offline-policy catalogue row '$([string]$setting.id)' has non-integer REG_DWORD data."
            }
            $data = [int]$setting.data
        }
        else {
            if ($setting.data -isnot [string]) {
                throw "Offline-policy catalogue row '$([string]$setting.id)' has non-string REG_SZ data."
            }
            $data = [string]$setting.data
        }
        # Assign to $null so the Add() return value (the index int) is not emitted
        # into the function's output stream (PowerShell emits method return values).
        $null = $catalog.Add(@{
            Hive = [string]$setting.hive
            Path = $path
            Name = $name
            Type = $type
            Data = $data
            Category = [string]$setting.category
            OriginalLine = [int]$setting.original_line
            # Provenance travels with the value so every written byte can be traced to a
            # catalogue id, a CLAIMS.csv claim and an evidence label in the manifest.
            CatalogueId = [string]$setting.id
            Claims = @($setting.claims)
            Label = [string]$setting.label
            Goal = [string]$setting.goal
            Scope = [string]$setting.scope
            DefaultState = [string]$setting.default_state
            Applicability = [string]$setting.applicability
            ProvenanceRole = 'STATIC-CATALOGUE'
            BlockedReason = if ($setting.PSObject.Properties.Name -contains 'blocked_reason') { [string]$setting.blocked_reason } else { '' }
            RuntimeValidation = [string]$setting.runtime_validation
            RequiresBeforeFirstBoot = [bool]$setting.requires_before_first_boot
        })
    }

    # Optional TargetReleaseVersion pin (opt-in only; never hardcode into a reference image blindly).
    if (-not [string]::IsNullOrEmpty($TargetReleaseVersionInfo)) {
        $releasePinProvenance = @{ Label = 'SOURCED'; Role = 'OPERATOR-PARAM'; Goal = 'G5'; Scope = 'machine'; DefaultState = 'opt-in'; RequiresBeforeFirstBoot = $false; Claims = @('WS1-CATALOGUE-WINDOWS-UPDATE-001', 'WS1-PARAM-ADMX-MAPPING-001'); RuntimeValidation = 'R7 human gate: confirm the pinned release is installed and the pin blocks an unwanted feature update.' }
        foreach ($releasePinRow in @(
            @{ Name = 'ProductVersion'; Type = 'REG_SZ'; Data = 'Windows 11'; CatalogueId = 'PARAM-TRV-PRODUCTVERSION' },
            @{ Name = 'TargetReleaseVersion'; Type = 'REG_DWORD'; Data = 1; CatalogueId = 'PARAM-TRV-TARGETRELEASEVERSION' },
            @{ Name = 'TargetReleaseVersionInfo'; Type = 'REG_SZ'; Data = $TargetReleaseVersionInfo; CatalogueId = 'PARAM-TRV-INFO' }
        )) {
            # $catalog is an ArrayList here; Add() keeps its element semantics (the +=
            # operator would rebind it to an Object[] and mix element containers).
            $null = $catalog.Add(@{
                Hive = 'SOFTWARE'; Path = 'Policies\Microsoft\Windows\WindowsUpdate'; OriginalLine = 0; Category = 'WindowsUpdate'
                Name = $releasePinRow.Name; Type = $releasePinRow.Type; Data = $releasePinRow.Data; CatalogueId = $releasePinRow.CatalogueId
                Claims = @($releasePinProvenance.Claims); Label = $releasePinProvenance.Label; Goal = $releasePinProvenance.Goal
                Scope = $releasePinProvenance.Scope; DefaultState = $releasePinProvenance.DefaultState
                Applicability = 'OPERATOR-PARAM: release pin requires target build and servicing validation (R7).'
                BlockedReason = ''
                ProvenanceRole = $releasePinProvenance.Role
                RuntimeValidation = $releasePinProvenance.RuntimeValidation; RequiresBeforeFirstBoot = $releasePinProvenance.RequiresBeforeFirstBoot
            })
        }
    }

    # UNVERIFIED catalogue rows are never written by default. W1-0157 requires its
    # own explicit opt-in; this does not assert runtime effect.
    if (-not $EnableUnverifiedWorkplaceJoinValue) {
        $catalog = @($catalog | Where-Object { $_.CatalogueId -ne 'W1-0157' })
    }

    # Honour catalogue defaults. Unsourced rows are opt-in, not implicitly written.
    $catalog = @($catalog | Where-Object {
        if ($_.CatalogueId -eq 'W1-0152') { $EnableStoreAutoUpdateRestriction }
        elseif ($_.CatalogueId -eq 'W1-0161') { $EnableNetworkProtection }
        # Default-off catalogue gates (repository review P3): explicit opt-in per
        # group; without the switch the row stays out of the catalogue entirely.
        elseif ($_.CatalogueId -eq 'W1-0095') { $EnableBlockNtlm }
        elseif ($_.CatalogueId -eq 'W1-0149' -or $_.CatalogueId -eq 'W1-0057') { $EnableCompatibilityPolicies }
        elseif ($_.CatalogueId -eq 'W1-0002') { $EnableBiometricPolicy }
        elseif ($_.CatalogueId -eq 'W1-0131') { $EnableNoAutoReboot }
        elseif ($_.Category -eq 'RemoteManagement') { $EnableRemoteManagementWinRM }
        elseif ($_.BlockedReason) { $false }
        elseif ($_.DefaultState -eq 'on') { $true }
        elseif ($_.DefaultState -eq 'off' -and $_.Label -eq 'VERIFIED-LOCAL') { $EnableUnsourcedCatalogueRows }
        elseif ($_.DefaultState -eq 'opt-in' -and ($_.CatalogueId -eq 'W1-0157' -or $_.CatalogueId -like 'PARAM-TRV-*')) { $true }
        else { $false }
    })

    # Apply -Skip* filters; omission never deletes a prior value.
    $skip = @()
    if ($SkipEdge) { $skip += 'Edge' }
    if ($SkipWindowsAI) { $skip += 'WindowsAI' }
    if ($SkipPrivacy) { $skip += 'Privacy' }
    if ($SkipAntiMDM) { $skip += 'AntiMDM' }
    if ($SkipHardening) { $skip += 'Hardening' }
    if ($SkipWindowsUpdate) { $skip += 'WindowsUpdate' }

    if ($skip.Count -gt 0) {
        $catalog = @($catalog | Where-Object { $skip -notcontains $_.Category })
    }
    if ($SkipStoreAutoUpdate) {
        # Omission is not deletion: an existing AutoDownload policy survives.
        $catalog = @($catalog | Where-Object {
            -not ($_.Hive -eq 'SOFTWARE' -and $_.Path -eq 'Policies\Microsoft\WindowsStore' -and $_.Name -eq 'AutoDownload')
        })
    }

    # Record only UNVERIFIED entries that survived explicit opt-in and category
    # filters. Preview and manifests must describe the effective plan, not merely
    # rows present in the raw source catalogue.
    foreach ($effectiveRow in $catalog) {
        if ([string]$effectiveRow.Label -like 'UNVERIFIED*') {
            $null = $script:CatalogueUnverifiedRows.Add([pscustomobject]@{
                Id = [string]$effectiveRow.CatalogueId
                Category = [string]$effectiveRow.Category
                Path = [string]$effectiveRow.Path
                Name = [string]$effectiveRow.Name
                Uncovered = 'No runtime-effect claim; see catalogue row.'
            })
        }
    }

    # The second load (apply) must retain the effective selection count used by
    # offline verification; unlike disclosure accumulators, this is not additive.
    # The runtime-gate disclosure count must describe the EFFECTIVE plan too:
    # every row that survives opt-in/category filtering carries a runtime gate
    # (enforced at load), so recount here instead of trusting the pre-filter
    # tallies - the manifest must not count rows this run will not write.
    $script:CatalogueRowsWithRuntimeGate = $catalog.Count
    $script:CatalogueSelectedCount = $catalog.Count
    return $catalog
}

# ---------------------------------------------------------------------------
# WS2 shared helper and registry adapter: canonical production implementations.
# The separate src/ modules are compatibility/test forwarding shims only.
# Run identifier
# ---------------------------------------------------------------------------
function New-HardeningRunId {
    [CmdletBinding()]
    param()
    $stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $suffix = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
    return "RUN-$stamp-$suffix"
}

# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# WhatIf-safe file hashing
# ---------------------------------------------------------------------------
#
# Get-FileHash is a ShouldProcess cmdlet: it honours -WhatIf (including an inherited
# $WhatIfPreference) and emits NOTHING, so `(Get-FileHash ...).Hash` throws
# "The property 'Hash' cannot be found on this object" during a preview.
#
# That is not a hypothetical: it broke the WS1 preview gate on a real -WhatIf run
# (CI run 49078609624) because a preview still has to read the source image to know
# what it is looking at. Hashing is a READ, so it must happen even in preview;
# -WhatIf means "write nothing", not "read nothing".
#
# These helpers compute the digest directly with the .NET crypto stack, so they are
# immune to ShouldProcess state while returning the same uppercase hex as
# Get-FileHash -Algorithm SHA256.
function Read-ClassRegistrySnapshot {
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Path)

    # Component-class registry (spec section 8): schema classes/1, one row per
    # class (C01..Cnn). Same capture discipline as the settings catalogue: raw
    # bytes once, SHA-256 from those bytes, strict UTF-8 parse of the same
    # snapshot. The hash is recorded in the evidence manifest so a later plan
    # can refuse a registry that differs from the one this run reviewed. This
    # reader validates structure only; evidence labels and CLAIMS resolution
    # are repository-side contracts (tests/test_class_registry.py).
    if (-not [string]::IsNullOrEmpty($Path) -and [string]::IsNullOrWhiteSpace($Path)) { throw 'ClassRegistryPath must not contain only whitespace.' }
    $registryFile = if ([string]::IsNullOrEmpty($Path)) { Join-Path $PSScriptRoot 'catalog\classes.json' } else { $Path }
    $registryFile = Get-FileSystemProviderPath -Path $registryFile
    $registryFile = [System.IO.Path]::GetFullPath($registryFile)
    if ([System.IO.Path]::GetExtension($registryFile) -ine '.json') { throw "ClassRegistryPath must name a .json file: '$registryFile'." }
    if (-not (Test-Path -LiteralPath $registryFile -PathType Leaf)) { throw "Component-class registry not found: '$registryFile'. Supply an existing JSON registry; the default is catalog\classes.json next to WIM-Servicer-2.0.0.ps1." }
    Assert-NoReparsePointPath -Path $registryFile -Label 'ClassRegistryPath'
    $bytes = [System.IO.File]::ReadAllBytes($registryFile)
    if ($bytes.Length -eq 0) { throw "Component-class registry is empty: '$registryFile'." }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash($bytes) }
    finally { $sha.Dispose() }
    $hash = ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $offset = 3 }
    $utf8 = [System.Text.UTF8Encoding]::new($true, $true)
    try { $text = $utf8.GetString($bytes, $offset, $bytes.Length - $offset) }
    catch { throw "Component-class registry '$registryFile' is not valid UTF-8: $($_.Exception.Message)" }
    $trimmedText = $text.TrimStart()
    if ($trimmedText.Length -eq 0 -or $trimmedText[0] -ne '{') { throw "Component-class registry '$registryFile' must be a JSON object." }
    try { $registryJson = $text | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Component-class registry '$registryFile' is not valid JSON: $($_.Exception.Message)" }
    if ($null -eq $registryJson -or $registryJson -isnot [pscustomobject]) { throw "Component-class registry '$registryFile' must be a JSON object." }
    if ($registryJson.PSObject.Properties.Name -notcontains 'schema') { throw "Component-class registry '$registryFile' is missing 'schema'." }
    if ([string]$registryJson.schema -cne 'classes/1') { throw "Component-class registry '$registryFile' declares schema '$([string]$registryJson.schema)'; this script implements 'classes/1' only." }
    if ($registryJson.PSObject.Properties.Name -notcontains 'classes') { throw "Component-class registry '$registryFile' is missing 'classes'." }
    if ($null -eq $registryJson.classes -or $registryJson.classes -isnot [array]) { throw "Component-class registry '$registryFile' 'classes' must be an array." }
    $registryRows = @($registryJson.classes)
    if ($registryRows.Count -eq 0) { throw "Component-class registry '$registryFile' contains no class rows." }
    $requiredFields = @('Id', 'Name', 'Locators', 'Enumeration', 'LinkagePredicate', 'Disposition', 'Tier', 'Window', 'SafetyClass', 'Evidence', 'ClaimsId', 'SkipHow', 'Limitations')
    $allowedDispositions = @('remove', 'set', 'retain', 'retain-unless-linked', 'inventory-only')
    $allowedTiers = @('A', 'B', 'C')
    $allowedWindows = @('W1', 'W2', 'W3', 'n/a')
    $allowedSafety = @('boot-critical', 'security', 'functional', 'cosmetic')
    $seenIds = @{}
    foreach ($row in $registryRows) {
        if ($null -eq $row -or $row -isnot [pscustomobject]) { throw "Component-class registry '$registryFile' contains a non-object class row." }
        foreach ($field in $requiredFields) {
            if ($row.PSObject.Properties.Name -notcontains $field) { throw "Component-class registry '$registryFile' class row is missing required field '$field'." }
        }
        $rowId = [string]$row.Id
        if ($rowId -cnotmatch '^C\d{2}$') { throw "Component-class registry '$registryFile' class row Id '$rowId' must match Cnn." }
        if ($seenIds.ContainsKey($rowId)) { throw "Component-class registry '$registryFile' carries a duplicate class Id '$rowId'." }
        $seenIds[$rowId] = $true
        if (-not $allowedDispositions.Contains([string]$row.Disposition)) { throw "Component-class registry '$registryFile' class '$rowId' has an invalid Disposition '$([string]$row.Disposition)'." }
        if (-not $allowedTiers.Contains([string]$row.Tier)) { throw "Component-class registry '$registryFile' class '$rowId' has an invalid Tier '$([string]$row.Tier)'." }
        if (-not $allowedWindows.Contains([string]$row.Window)) { throw "Component-class registry '$registryFile' class '$rowId' has an invalid Window '$([string]$row.Window)'." }
        if (-not $allowedSafety.Contains([string]$row.SafetyClass)) { throw "Component-class registry '$registryFile' class '$rowId' has an invalid SafetyClass '$([string]$row.SafetyClass)'." }
        if ([string]::IsNullOrWhiteSpace([string]$row.Name) -or [string]::IsNullOrWhiteSpace([string]$row.Enumeration) -or [string]::IsNullOrWhiteSpace([string]$row.LinkagePredicate) -or [string]::IsNullOrWhiteSpace([string]$row.SkipHow)) {
            throw "Component-class registry '$registryFile' class '$rowId' has an empty Name/Enumeration/LinkagePredicate/SkipHow."
        }
        if ($row.Locators -isnot [array] -or @($row.Locators).Count -eq 0) { throw "Component-class registry '$registryFile' class '$rowId' Locators must be a non-empty array." }
        if ($row.Limitations -isnot [array] -or @($row.Limitations).Count -eq 0) { throw "Component-class registry '$registryFile' class '$rowId' Limitations must be a non-empty array." }
        foreach ($side in @('locator', 'disposition')) {
            if ($row.Evidence.PSObject.Properties.Name -notcontains $side -or [string]::IsNullOrWhiteSpace([string]$row.Evidence.$side)) { throw "Component-class registry '$registryFile' class '$rowId' Evidence.$side is required." }
            if ($row.ClaimsId.PSObject.Properties.Name -notcontains $side -or [string]::IsNullOrWhiteSpace([string]$row.ClaimsId.$side)) { throw "Component-class registry '$registryFile' class '$rowId' ClaimsId.$side is required." }
        }
    }
    return [pscustomobject]@{ Path = $registryFile; Sha256 = $hash; SchemaVersion = 'classes/1'; RowCount = $registryRows.Count; Document = $registryJson }
}

function Assert-VersionDeclarationAgreement {
    [CmdletBinding()]
    param()

    # Version contract (spec section 1): the file name, $Script:Version, the
    # evidence-manifest script_version and the emitted payload banner must all
    # carry the same version, or the run aborts before any work with exit 1.
    # The manifest field is checked by source inspection because it must
    # reference the $Script:Version constant rather than a literal. Read-only:
    # it reads this script's own bytes and performs no write in -WhatIf.
    $problems = @()
    $scriptPath = [string]$PSCommandPath
    if ([string]::IsNullOrWhiteSpace($scriptPath)) { $scriptPath = [string]$MyInvocation.MyCommand.Path }
    if ([string]::IsNullOrWhiteSpace($scriptPath)) {
        throw 'Version declaration agreement cannot be verified: the script path is unknown.'
    }
    $expectedFile = 'WIM-Servicer-' + $Script:Version + '.ps1'
    $actualFile = [System.IO.Path]::GetFileName($scriptPath)
    if ($actualFile -cne $expectedFile) { $problems += "file name '$actualFile' does not match `$Script:Version '$Script:Version' (expected '$expectedFile')" }
    $source = [System.IO.File]::ReadAllText($scriptPath)
    $helpMatch = [regex]::Match($source, '(?m)^\.VERSION[ \t]+(\d+\.\d+\.\d+)[ \t]*$')
    if (-not $helpMatch.Success) { $problems += 'comment-based help .VERSION line not found' }
    elseif ($helpMatch.Groups[1].Value -cne $Script:Version) { $problems += ".VERSION '$($helpMatch.Groups[1].Value)' does not match `$Script:Version '$Script:Version'" }
    $payloadMatch = [regex]::Match($source, "(?m)^\`$script:PayloadVersion[ \t]+=[ \t]+'(\d+\.\d+\.\d+)'[ \t]*$")
    if (-not $payloadMatch.Success) { $problems += '$script:PayloadVersion assignment not found' }
    elseif ($payloadMatch.Groups[1].Value -cne $Script:Version) { $problems += "payload version '$($payloadMatch.Groups[1].Value)' does not match `$Script:Version '$Script:Version'" }
    $bannerMatch = [regex]::Match($source, 'Emitted by WIM-Servicer-(\d+\.\d+\.\d+)\.ps1')
    if (-not $bannerMatch.Success) { $problems += 'payload banner version not found' }
    elseif ($bannerMatch.Groups[1].Value -cne $Script:Version) { $problems += "payload banner version '$($bannerMatch.Groups[1].Value)' does not match `$Script:Version '$Script:Version'" }
    if ($source -notmatch 'script_version[ \t]+=[ \t]+\$Script:Version') { $problems += 'evidence-manifest script_version does not reference $Script:Version' }
    if ($problems.Count -gt 0) { throw ('Version declaration sites disagree: ' + ($problems -join '; ') + '.') }
}

function Get-FileHashSha256Hex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Get-FileHashSha256Hex: path not found: $Path"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $digest = $sha.ComputeHash($stream)
        }
        finally {
            $sha.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
    return ([System.BitConverter]::ToString($digest) -replace '-', '').ToUpperInvariant()
}

function Get-Sha256FileHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    # Delegates to the WhatIf-safe implementation: a preview must be able to hash.
    return (Get-FileHashSha256Hex -Path $Path).ToLowerInvariant()
}

function Get-Sha256StringHex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Text
    )
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $algo = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $algo.ComputeHash($bytes)
    }
    finally {
        if ($algo -is [System.IDisposable]) { $algo.Dispose() }
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $digest) { [void]$sb.Append($b.ToString('x2')) }
    return $sb.ToString()
}

# ---------------------------------------------------------------------------
# Deterministic, BOM-free file appends (UTF-8 without signature)
# ---------------------------------------------------------------------------
function Add-FileLine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Line
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Append an operator-selected evidence line')) { return }
    # UTF-8 without BOM keeps JSON Lines and transcripts diff-friendly.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText($Path, $Line + [char]10, $utf8NoBom)
}

function Write-JsonEventLogLine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $LogPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Event
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($LogPath, 'Append a structured evidence event')) { return }
    $record = $Event.Clone()
    if (-not $record.ContainsKey('ts_utc')) {
        $record['ts_utc'] = [datetime]::UtcNow.ToString('o')
    }
    $line = $record | ConvertTo-Json -Compress -Depth 8
    Add-FileLine -Path $LogPath -Line $line -Confirm:$false
}

function Write-HumanTranscriptLine {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Append a human-readable evidence line')) { return }
    $stamp = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-FileLine -Path $Path -Line ("$stamp  $Message") -Confirm:$false
}

# ---------------------------------------------------------------------------
# Evidence manifest
# ---------------------------------------------------------------------------
function Export-EvidenceManifest {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ManifestPath,

        [Parameter(Mandatory = $true)]
        [hashtable] $Manifest
    )
    if ($WhatIfPreference) { return }
    if (-not $PSCmdlet.ShouldProcess($ManifestPath, 'Create a new evidence manifest without overwriting')) { return }
    $Manifest['generated_utc'] = [datetime]::UtcNow.ToString('o')
    $json = $Manifest | ConvertTo-Json -Depth 10
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($json)
    $stream = [System.IO.File]::Open($ManifestPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}

# ---------------------------------------------------------------------------
# Settings catalogue loader (data-driven rows for both workstreams)
# ---------------------------------------------------------------------------
function Import-SettingsCatalogue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Import-SettingsCatalogue: catalogue not found: $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path)
    $data = $raw | ConvertFrom-Json
    if (-not (Get-Member -InputObject $data -Name 'settings' -MemberType Properties)) {
        throw "Import-SettingsCatalogue: catalogue missing 'settings' member"
    }
    if (-not ($data.settings -is [System.Array])) {
        throw "Import-SettingsCatalogue: 'settings' must be an array"
    }
    return $data
}

# ---------------------------------------------------------------------------
# Reversible registry-value snapshot planning (pure; performs no registry I/O)
# ---------------------------------------------------------------------------
function ConvertTo-RegistryValueSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool] $KeyExisted,
        [Parameter(Mandatory = $true)][bool] $ValueExisted,
        [string] $Kind,
        [object] $Data
    )

    $supportedKinds = @('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')
    if ($ValueExisted -and -not $KeyExisted) { throw 'An existing registry value requires an existing key.' }
    if ($ValueExisted) {
        if ($Kind -notin $supportedKinds) { throw "Unsupported registry value kind for reversible snapshot: '$Kind'." }
        switch ($Kind) {
            'String' { if ($Data -isnot [string]) { throw 'String registry data must be a string.' } }
            'ExpandString' { if ($Data -isnot [string]) { throw 'ExpandString registry data must be a string.' } }
            'Binary' {
                if ($Data -is [byte[]]) { $Data = [Convert]::ToBase64String($Data) }
                if ($Data -isnot [string]) { throw 'Binary registry data must be byte[] or base64 text.' }
                try { $null = [Convert]::FromBase64String($Data) } catch { throw 'Binary registry data is not valid base64.' }
            }
            'DWord' { if ($Data -isnot [int] -and $Data -isnot [long]) { throw 'DWord registry data must be an integer.' }; if ([long]$Data -lt 0 -or [long]$Data -gt 4294967295) { throw 'DWord registry data is out of range.' }; $Data = [long]$Data }
            'QWord' { if ($Data -isnot [long] -and $Data -isnot [int]) { throw 'QWord registry data must be an integer.' }; $Data = [long]$Data }
            'MultiString' { if ($Data -isnot [string[]] -and $Data -isnot [object[]]) { throw 'MultiString registry data must be a string array.' }; foreach ($entry in $Data) { if ($entry -isnot [string]) { throw 'MultiString registry entries must be strings.' } }; $Data = @($Data) }
        }
    }
    else {
        # Test what the CALLER supplied, not whether the variable is non-null. An unbound
        # [string] parameter is null but binds as an empty string in some hosts, and an
        # explicitly-passed $null must still count as 'not specified'. Comparing against
        # $null alone made a legitimate absent-value snapshot throw in the R4 gate.
        $kindSupplied = $PSBoundParameters.ContainsKey('Kind') -and -not [string]::IsNullOrEmpty($Kind)
        $dataSupplied = $PSBoundParameters.ContainsKey('Data') -and $null -ne $Data
        if ($kindSupplied -or $dataSupplied) { throw 'Absent registry values must not specify Kind or Data.' }
    }

    return @{
        schema = 1
        key_existed = $KeyExisted
        value_existed = $ValueExisted
        kind = if ($ValueExisted) { $Kind } else { $null }
        data = if ($ValueExisted) { $Data } else { $null }
    }
}

function Get-RegistryValueRestorePlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable] $Snapshot,
        [Parameter(Mandatory = $true)][hashtable] $CurrentState
    )

    if ($Snapshot.schema -ne 1 -or $null -eq $Snapshot.key_existed -or $null -eq $Snapshot.value_existed) {
        throw 'Registry snapshot schema is invalid.'
    }
    if ($Snapshot.value_existed -and $Snapshot.kind -notin @('String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')) {
        throw 'Registry snapshot has an unsupported value kind.'
    }

    $valueMatches = $false
    if ($Snapshot.value_existed -and $CurrentState.value_existed -and $Snapshot.kind -eq $CurrentState.kind) {
        $snapshotData = $Snapshot.data
        $currentData = $CurrentState.data
        if ($Snapshot.kind -eq 'Binary') {
            if ($snapshotData -is [byte[]]) { $snapshotData = [Convert]::ToBase64String($snapshotData) }
            if ($currentData -is [byte[]]) { $currentData = [Convert]::ToBase64String($currentData) }
        }
        $snapshotJson = ConvertTo-Json -InputObject $snapshotData -Compress -Depth 6
        $currentJson = ConvertTo-Json -InputObject $currentData -Compress -Depth 6
        $valueMatches = $snapshotJson -ceq $currentJson
    }
    elseif (-not $Snapshot.value_existed -and -not $CurrentState.value_existed) {
        $valueMatches = $true
    }

    if ($valueMatches) {
        $removeEmptyNewKey = [bool](-not $Snapshot.key_existed -and $CurrentState.key_existed -and -not $Snapshot.value_existed)
        return [ordered]@{ operation = 'NoOp'; remove_key_if_empty = $removeEmptyNewKey; kind = $null; data = $null }
    }
    if ($Snapshot.value_existed) {
        return [ordered]@{ operation = 'RestoreValue'; remove_key_if_empty = $false; kind = $Snapshot.kind; data = $Snapshot.data }
    }
    return [ordered]@{
        operation = if ($CurrentState.value_existed) { 'RemoveValue' } else { 'NoOp' }
        remove_key_if_empty = [bool](-not $Snapshot.key_existed -and $CurrentState.key_existed)
        kind = $null
        data = $null
    }
}

# ---------------------------------------------------------------------------

# WS2 registry adapter allow-list. Writes remain restricted to researched policy values.
$script:AllowedPolicyValues = @{
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' = @('AutoEnrollMDM', 'DisableRegistration')
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin' = @('BlockAADWorkplaceJoin')
}

function Assert-AllowListedPolicyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name
    )
    if (-not $script:AllowedPolicyValues.ContainsKey($Path) -or $Name -notin $script:AllowedPolicyValues[$Path]) {
        throw 'Registry adapter refused a path/value outside its WS2 policy allow-list.'
    }
}

function Resolve-RegistrySubPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)
    if ($Path -notmatch '^HKLM:\\(.+)$') { throw 'Only HKLM policy paths are permitted.' }
    return $Matches[1].Replace('/', '\')
}

function Read-RegistryPolicyValueState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $false)
    if ($null -eq $key) {
        return @{ key_existed = $false; value_existed = $false; kind = $null; data = $null }
    }
    try {
        $names = @($key.GetValueNames())
        if ($Name -notin $names) {
            return @{ key_existed = $true; value_existed = $false; kind = $null; data = $null }
        }
        $kind = $key.GetValueKind($Name).ToString()
        $data = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($kind -eq 'Binary') { $data = [Convert]::ToBase64String([byte[]]$data) }
        return @{ key_existed = $true; value_existed = $true; kind = $kind; data = $data }
    }
    finally { $key.Dispose() }
}

function Save-RegistryPolicyValueSnapshot {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $SnapshotPath
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    $parent = Split-Path -Parent $SnapshotPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Snapshot parent directory must already exist.' }
    if (Test-Path -LiteralPath $SnapshotPath) { throw 'Snapshot destination already exists; refusing overwrite.' }
    $prior = Read-RegistryPolicyValueState -Path $Path -Name $Name
    if ($prior.value_existed -and $prior.kind -ne 'DWord') {
        throw 'Existing policy value is not REG_DWORD; refusing to snapshot or overwrite an unexpected type.'
    }
    $normalized = ConvertTo-RegistryValueSnapshot -KeyExisted ([bool]$prior.key_existed) `
        -ValueExisted ([bool]$prior.value_existed) -Kind $prior.kind -Data $prior.data
    $document = @{
        schema = 1
        path = $Path
        name = $Name
        state = $normalized
        generated_utc = [datetime]::UtcNow.ToString('o')
    }
    $json = ConvertTo-Json -InputObject $document -Depth 8
    if (-not $PSCmdlet.ShouldProcess($SnapshotPath, 'Create registry-value state snapshot')) {
        return @{ Outcome = 'WhatIf'; SnapshotPath = $SnapshotPath }
    }
    $encoding = New-Object System.Text.UTF8Encoding($false)
    $stream = [System.IO.File]::Open($SnapshotPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $bytes = $encoding.GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    return @{ Outcome = 'Saved'; SnapshotPath = $SnapshotPath; Sha256 = Get-Sha256FileHex -Path $SnapshotPath }
}

function ConvertFrom-SnapshotDocument {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $SnapshotPath, [Parameter(Mandatory = $true)][string] $ExpectedSha256)
    if (-not (Test-Path -LiteralPath $SnapshotPath -PathType Leaf)) { throw 'Registry snapshot file is missing.' }
    $bytes = [System.IO.File]::ReadAllBytes($SnapshotPath)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $algorithm.ComputeHash($bytes)
    }
    finally { $algorithm.Dispose() }
    $builder = New-Object System.Text.StringBuilder
    foreach ($byte in $digest) { [void]$builder.Append($byte.ToString('x2')) }
    if ($builder.ToString() -ne $ExpectedSha256.ToLowerInvariant()) { throw 'Registry snapshot hash mismatch; refusing restore.' }
    $encoding = New-Object System.Text.UTF8Encoding($false, $true)
    $json = $encoding.GetString($bytes)
    $doc = $json | ConvertFrom-Json
    if ($doc.schema -isnot [int] -and $doc.schema -isnot [long]) { throw 'Registry snapshot schema must be an integer.' }
    if ($doc.schema -ne 1) { throw 'Unsupported registry snapshot schema.' }
    if ([string]::IsNullOrEmpty([string]$doc.path) -or [string]::IsNullOrEmpty([string]$doc.name) -or $null -eq $doc.state) {
        throw 'Registry snapshot document is missing required fields.'
    }
    Assert-AllowListedPolicyValue -Path ([string]$doc.path) -Name ([string]$doc.name)
    if ($null -eq $doc.state.schema -or $null -eq $doc.state.key_existed -or $null -eq $doc.state.value_existed) {
        throw 'Registry snapshot state is missing required schema fields.'
    }
    if (($doc.state.key_existed -isnot [bool]) -or ($doc.state.value_existed -isnot [bool])) {
        throw 'Registry snapshot existence fields must be JSON booleans.'
    }
    $kind = if ($null -ne $doc.state.kind) { [string]$doc.state.kind } else { $null }
    $data = $doc.state.data
    if ([bool]$doc.state.value_existed -and $kind -ne 'DWord') {
        throw 'Registry snapshot contains an unsupported policy value kind.'
    }
    $state = ConvertTo-RegistryValueSnapshot -KeyExisted ([bool]$doc.state.key_existed) `
        -ValueExisted ([bool]$doc.state.value_existed) -Kind $kind -Data $data
    if ([int]$doc.state.schema -ne 1) { throw 'Unsupported registry value state schema.' }
    return @{ Document = $doc; State = $state }
}

function Set-RegistryPolicyValueState {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $Kind,
        [Parameter(Mandatory = $true)][object] $Data
    )
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    if ($Kind -ne 'DWord') { throw 'Only REG_DWORD policy values are supported by this adapter.' }
    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", 'Set allow-listed registry policy DWORD')) { return }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($subPath)
    if ($null -eq $key) { throw 'Unable to create or open the allow-listed policy key.' }
    try {
        $registryKind = [Microsoft.Win32.RegistryValueKind][System.Enum]::Parse([Microsoft.Win32.RegistryValueKind], $Kind)
        $unsigned = [Convert]::ToUInt32($Data)
        $value = [BitConverter]::ToInt32([BitConverter]::GetBytes($unsigned), 0)
        $key.SetValue($Name, $value, $registryKind)
    }
    finally { $key.Dispose() }
}

function Remove-RegistryPolicyValueState {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Name)
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", 'Remove allow-listed registry policy value')) { return }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $true)
    if ($null -eq $key) { return }
    try { $key.DeleteValue($Name, $false) }
    finally { $key.Dispose() }
}

function Remove-NewEmptyRegistryPolicyKey {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $Path)
    if (-not $script:AllowedPolicyValues.ContainsKey($Path)) { throw 'Key is not allow-listed.' }
    $subPath = Resolve-RegistrySubPath -Path $Path
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $false)
    if ($null -eq $key) { return $false }
    try {
        if ($key.GetValueNames().Length -ne 0 -or $key.GetSubKeyNames().Length -ne 0) { return $false }
    }
    finally { $key.Dispose() }
    $separator = $subPath.LastIndexOf('\')
    if ($separator -lt 1) { return $false }
    $parentPath = $subPath.Substring(0, $separator)
    $leafName = $subPath.Substring($separator + 1)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Remove newly created empty policy key')) { return $false }
    $parent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($parentPath, $true)
    if ($null -eq $parent) { return $false }
    try { $parent.DeleteSubKey($leafName, $false); return $true }
    finally { $parent.Dispose() }
}

function Restore-RegistryPolicyValueSnapshot {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $SnapshotPath,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string] $ExpectedSha256
    )
    $loaded = ConvertFrom-SnapshotDocument -SnapshotPath $SnapshotPath -ExpectedSha256 $ExpectedSha256
    $doc = $loaded.Document
    $prior = $loaded.State
    $current = Read-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name)
    $restorePlan = Get-RegistryValueRestorePlan -Snapshot $prior -CurrentState $current
    if ($restorePlan.operation -eq 'NoOp' -and -not $restorePlan.remove_key_if_empty) {
        return @{ Outcome = 'AlreadyRestored'; Path = $doc.path; Name = $doc.name }
    }
    if (-not $PSCmdlet.ShouldProcess("$($doc.path)\$($doc.name)", 'Restore captured registry policy value state')) {
        return @{ Outcome = 'WhatIf'; Path = $doc.path; Name = $doc.name; Plan = $restorePlan }
    }
    if ($restorePlan.operation -eq 'RestoreValue') {
        Set-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name) -Kind ([string]$restorePlan.kind) -Data $restorePlan.data -Confirm:$false
    }
    elseif ($restorePlan.operation -eq 'RemoveValue') {
        Remove-RegistryPolicyValueState -Path ([string]$doc.path) -Name ([string]$doc.name) -Confirm:$false
    }
    if ($restorePlan.remove_key_if_empty) {
        $removedKey = Remove-NewEmptyRegistryPolicyKey -Path ([string]$doc.path) -Confirm:$false
    }
    else { $removedKey = $false }
    return @{ Outcome = 'Restored'; Path = $doc.path; Name = $doc.name; Operation = $restorePlan.operation; RemovedEmptyKey = $removedKey }
}

# WS2 mounted-image safety and output-path checks. Live endpoint remediation is not exposed.
function Assert-NotWs1Parameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $BoundParameters
    )
    # Reachability of the meta-switch entries (review P6-25, verified): an
    # OfflineImage-only parameter (-KitchenSink/-Force) combined with a set-less
    # parameter such as -Phase binds the OfflineImage parameter set, so both names
    # can reach this check and must stay in the list.
    $ws1Keys = @(
        'ImageFile', 'Index', 'MountDir', 'ScratchDir', 'Backup', 'Discard',
        'SkipEdge', 'SkipWindowsAI', 'SkipPrivacy', 'SkipAntiMDM', 'SkipHardening',
        'SkipWindowsUpdate', 'SkipStoreAutoUpdate', 'AllowTelemetryValue', 'DODownloadMode',
        'DeferFeatureDays', 'DeferQualityDays', 'TargetReleaseVersionInfo', 'SkipVerification', 'EnableUnverifiedWpbtValue', 'EnableUnverifiedWorkplaceJoinValue', 'EnableWorkplacePageHide', 'EnableUnsourcedCatalogueRows', 'EnableStoreAutoUpdateRestriction', 'EnableNetworkProtection', 'EnableBlockNtlm', 'EnableCompatibilityPolicies', 'EnableBiometricPolicy', 'EnableRemoteManagementWinRM', 'DisableRemoteManagementServices', 'SetOobeUnattendAnswers', 'DisableEnrollmentTasks', 'ExportCompressedCopy', 'EnableNoAutoReboot', 'DisableMdmPlatformServices', 'RemoveCompanyPortalAppx', 'DisableEnrollmentUriHandler', 'RemoveEnrollmentResidue', 'RemoveMdmEnrollmentCertificates', 'RemoveLegacyMdmResidue', 'RemoveDeviceJoinIdentity', 'RemoveAutopilotProfileResidue', 'RemoveIntuneManagementExtension', 'RemoveNetworkResidue', 'RemoveProvisioningPackages', 'RemovePolicyTattoo', 'RemoveEnrollmentTaskCache', 'RemoveTokenCache', 'WorkingCopyPath', 'ReferenceSha256', 'EvidenceManifestPath', 'CataloguePath', 'CatalogPath', 'ClassRegistryPath', 'StageFirstBootPayload', 'NvramMode', 'VerificationEvidencePath', 'VerificationReportPath', 'KitchenSink', 'Force'
    )
    foreach ($key in $ws1Keys) {
        if ($BoundParameters.ContainsKey($key)) {
            throw "WS2 refuses WS1 parameter '-$key'. Use WIM-Servicer-2.0.0.ps1 for offline image servicing. (ParamError)"
        }
    }
}

# WS2 evidence and plan paths must stay outside the mounted image and source image files.
function Assert-NotMountedImagePath {
    [CmdletBinding()]
    param(
        [string] $Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if ($Path -match '\.(wim|esd|swm)$') { throw "WS2 refuses to operate on an image file path: $Path" }
    $resolved = $null
    try {
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        # Resolve the syntax even when the operator-selected output does not exist yet.
        $provider = $null; $drive = $null
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
        if ($null -eq $provider -or $provider.Name -ne 'FileSystem') { throw 'WS2 evidence paths must use the FileSystem provider.' }
    }
    if ($resolved) {
        if ($resolved.Provider.Name -ne 'FileSystem') { throw 'WS2 evidence paths must use the FileSystem provider.' }
        $full = $resolved.ProviderPath
    }
    if ($full -match '\.wim$|\.esd$|\.swm$') {
        throw "WS2 refuses to operate on an image file path: $full"
    }
    if ($full -match '\\Windows\\servicing\\.*\.(wim|esd)$') {
        throw "WS2 refuses to operate on a mounted image servicing path: $full"
    }
    # Check the supplied directory/file and its ancestors: a mounted-image subdirectory
    # must not evade the root check. Refusing paths under a live Windows root is conservative.
    $cursor = if (Test-Path -LiteralPath $full -PathType Container) { $full } else { Split-Path -Parent $full }
    $pathRoot = [System.IO.Path]::GetPathRoot($full)
    while (-not [string]::IsNullOrWhiteSpace($cursor)) {
        if ([string]::Equals($cursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($full, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        if (Test-Path -LiteralPath (Join-Path $cursor 'Windows\System32') -ErrorAction SilentlyContinue) {
            throw "WS2 refuses to operate on a path that looks like a mounted Windows image: $full"
        }
        $parent = Split-Path -Parent $cursor
        if ([string]::Equals($parent, $cursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $cursor = $parent
    }
}

# ---------------------------------------------------------------------------
# IR warning banner (always shown; scope is mounted-image-only)
# ---------------------------------------------------------------------------
function Show-IrWarning {
    [CmdletBinding()]
    param()
    $lines = @(
        '================================================================================'
        ' WS2 MOUNTED-IMAGE CONFIGURATION - DEFENSIVE INCIDENT RESPONSE SUPPORT ONLY'
        ' This is not a complete APT response. Use an authorized incident-response plan,'
        ' qualified forensic preservation before cleanup, out-of-band communications, and credential/secret rotation.'
        ' Local inventory may be incomplete or deceived because the endpoint OS may be untrustworthy.'
        ' For suspected nation-state compromise, professional IR escalation and reimaging from trusted media are the'
        ' default recommendation. In-place remediation is a containment stopgap.'
        ' Scope: this script only services an offline image copy that it mounts itself; it does not remediate a live endpoint.'
        ' This script NEVER contacts, authenticates to, probes, or modifies tenant/attacker infrastructure. No counter-actions.'
        '================================================================================'
    )
    foreach ($line in $lines) { Write-Host $line }
}

# ---------------------------------------------------------------------------
# Precondition checks (read-only; do not mutate system state)
# ---------------------------------------------------------------------------
function Get-WS2OfflineRiskGateSummary {
    [CmdletBinding()]
    param(
        [switch] $OfflineRecoverySourceAvailable,
        [switch] $RiskGateOverride,
        [string] $RiskGateOverrideReason,
        [switch] $Enforce
    )
    if ($RiskGateOverride -and [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)) {
        throw 'RiskGateOverride requires -RiskGateOverrideReason from the supported reason categories.'
    }
    $overrideAcknowledged = [bool]$RiskGateOverride -and -not [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)
    if ($Enforce -and -not ($OfflineRecoverySourceAvailable -or $overrideAcknowledged)) {
        throw 'Offline Apply blocked by risk gate: acknowledge an independent image recovery source with -OfflineRecoverySourceAvailable, or use an explicit categorized -RiskGateOverride. Live sign-in, management, network, and EDR risk cannot be assessed offline.'
    }
    $state = 'preview-unacknowledged'
    if ($OfflineRecoverySourceAvailable) { $state = 'recovery-source-acknowledged' }
    elseif ($overrideAcknowledged) { $state = 'operator-override' }
    return [ordered]@{
        state = $state
        target = 'mounted-image'
        image_recovery_source_available = [bool]$OfflineRecoverySourceAvailable
        override_acknowledged = $overrideAcknowledged
        override_reason_category = if ($overrideAcknowledged) { $RiskGateOverrideReason } else { $null }
        offline_checks = @('source-copy integrity', 'mount and hive cleanup', 'commit/discard state', 'verified working-copy recovery')
        deferred_runtime_risks = @(
            'NVRAM deletion risk including boot-critical variables',
            'WMI repository rebuild cost',
            'certificate removal effects on TLS and applications',
            'management and update loss',
            'sign-in and account-lockout exposure',
            'BitLocker recovery availability',
            'network reachability of operator future tenant',
            'EDR coverage loss'
        )
        live_risk_assessable = $false
        secret_material_collected = $false
    }
}

# ---------------------------------------------------------------------------
# INVENTORY (read-only)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Egress block list parsing and v2.30 rule rendering (pure; no hive or file I/O).
# The v2.30 field vocabulary is SOURCED-THIRD-PARTY only (claim C-0022): community
# rule exports and GPO policy strings agree on Action/Active/Dir/Profile/RA4/RA6/
# Name/Desc/EmbedCtxt, but Microsoft publishes no format contract. These strings
# ship opt-in behind -EgressBlockListPath; byte presence is proven offline, BFE
# parsing and enforcement stay an R7 runtime gate.
# ---------------------------------------------------------------------------

function Get-EgressBlockSanitizedText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory = $true)][int] $MaxLength
    )
    $clean = $Text -replace '[|\r\n\t]', ' '
    $clean = ($clean -replace '\s+', ' ').Trim()
    if ($clean.Length -gt $MaxLength) { $clean = $clean.Substring(0, $MaxLength) }
    return $clean
}

function Test-EgressBlockAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Address)
    # Bare addresses only: no CIDR, no hostnames, no keywords. A slash, space or
    # other stray character is refused so nothing outside RA4/RA6 literals can be
    # emitted; colons are allowed because IPv6 literals need them. Parsing is
    # done by hand: IPAddress::TryParse with a [ref] out parameter throws
    # "Argument types do not match" under the strict parser context, and the
    # manual checks stay stricter (four decimal octets, hex-and-colon groups).
    if ($Address -match '[/\\*?\"<>|\s]') { return $false }
    if ($Address -match '^\d{1,3}(\.\d{1,3}){3}$') {
        foreach ($octet in $Address.Split('.')) {
            if ([int]::Parse($octet) -gt 255) { return $false }
        }
        return $true
    }
    if ($Address.IndexOf(':') -ge 0) {
        if ($Address.Length -gt 45) { return $false }
        if ($Address -notmatch '^[0-9A-Fa-f:]+$') { return $false }
        if ($Address -notmatch '[0-9A-Fa-f]') { return $false }
        $firstDouble = $Address.IndexOf('::')
        if ($firstDouble -ge 0 -and $Address.IndexOf('::', $firstDouble + 1) -ge 0) { return $false }
        foreach ($group in $Address.Split(':')) {
            if ($group.Length -gt 4) { return $false }
        }
        return $true
    }
    return $false
}

function Get-EgressBlockRulesFromList {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $ListPath)
    if ([string]::IsNullOrWhiteSpace($ListPath)) { throw 'EgressBlockListPath is empty.' }
    if (-not (Test-Path -LiteralPath $ListPath -PathType Leaf)) { throw "Egress block list not found: '$ListPath'." }
    $raw = Get-Content -LiteralPath $ListPath -Raw -ErrorAction Stop
    try { $parsed = ConvertFrom-Json -InputObject $raw -ErrorAction Stop }
    catch { throw "Egress block list is not valid JSON: $($_.Exception.Message)" }
    $ruleList = $null
    if ($parsed -is [System.Array]) { $ruleList = @($parsed) }
    elseif ($parsed.PSObject.Properties['id'] -and $parsed.PSObject.Properties['remote_addresses']) {
        # PS 5.1 can hand back a single-element top-level rule array unwrapped;
        # a lone rule object is accepted as a one-rule list and still fully validated.
        $ruleList = @($parsed)
    }
    elseif ($parsed.PSObject.Properties['schema'] -or $parsed.PSObject.Properties['rules']) {
        if ($parsed.PSObject.Properties['schema'] -and [string]$parsed.schema -ne 'wimservicer-egressblock-v1') {
            throw "Egress block list schema must be 'wimservicer-egressblock-v1' (ParamError)."
        }
        if (-not $parsed.PSObject.Properties['rules']) { throw 'Egress block list object is missing the rules array.' }
        $ruleList = @($parsed.rules)
    }
    else { throw 'Egress block list must be a JSON array of rules or an object with schema and rules.' }
    if ($ruleList.Count -lt 1) { throw 'Egress block list contains no rules.' }
    if ($ruleList.Count -gt 64) { throw "Egress block list holds $($ruleList.Count) rules; the limit is 64." }
    $seenIds = @{}
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $index = 0
    foreach ($rule in $ruleList) {
        $index++
        if ($null -eq $rule) { throw "Egress rule $index is null." }
        # StrictMode forbids direct access to absent properties, so every
        # optional field goes through the PSObject property bag first.
        $idProp = $rule.PSObject.Properties['id']
        $id = if ($null -ne $idProp) { [string]$idProp.Value } else { '' }
        if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw "Egress rule $index has an invalid id '$id' (allowed: letters, digits, dot, underscore, dash; max 64) (ParamError)." }
        if ($seenIds.ContainsKey($id)) { throw "Egress rule id '$id' appears more than once." }
        $seenIds[$id] = $true
        $addressProp = $rule.PSObject.Properties['remote_addresses']
        # Assigned inside the if block on purpose: returning @() through an
        # if-expression unwraps a single address to a scalar string, and
        # scalar .Count throws under Set-StrictMode -Version Latest.
        $addresses = @()
        if ($null -ne $addressProp -and $null -ne $addressProp.Value) {
            $addresses = @($addressProp.Value)
        }
        if ($addresses.Count -lt 1 -or $addresses.Count -gt 16) { throw "Egress rule '$id' must list 1 to 16 remote_addresses." }
        foreach ($address in $addresses) {
            $addressText = [string]$address
            if (-not (Test-EgressBlockAddress -Address $addressText)) {
                throw "Egress rule '$id' remote address '$addressText' is not a bare IPv4 or IPv6 literal; hostnames, CIDR ranges and keywords are refused offline (ParamError)."
            }
        }
        $evidenceProp = $rule.PSObject.Properties['evidence']
        $evidence = if ($null -ne $evidenceProp) { [string]$evidenceProp.Value } else { '' }
        if ([string]::IsNullOrWhiteSpace($evidence)) { throw "Egress rule '$id' is missing the required evidence field (local evidence or authoritative intelligence reference)." }
        if ($evidence.Length -gt 512) { throw "Egress rule '$id' evidence exceeds 512 characters." }
        $description = ''
        if ($rule.PSObject.Properties['description'] -and -not [string]::IsNullOrWhiteSpace([string]$rule.description)) {
            $description = [string]$rule.description
            if ($description.Length -gt 200) { throw "Egress rule '$id' description exceeds 200 characters." }
        }
        $rules.Add([ordered]@{
            id = $id
            remote_addresses = @($addresses | ForEach-Object { [string]$_ })
            evidence = $evidence
            description = $description
        })
    }
    # ToArray() instead of @(): the array subexpression over this List threw
    # "Argument types do not match" on the first validated list in R4.
    return $rules.ToArray()
}

function Get-EgressFirewallRuleKey {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary] $Rule)
    $sorted = @($Rule.remote_addresses | Sort-Object -CaseSensitive)
    return ('wimservicer-egress|' + [string]$Rule.id + '|' + [string]::Join(',', $sorted))
}

function Get-EgressFirewallValueName {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary] $Rule)
    # Deterministic value name from run-invariant rule content, so re-applying the
    # same target updates one value instead of accumulating duplicates.
    $key = Get-EgressFirewallRuleKey -Rule $Rule
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($key)) }
    finally { $sha.Dispose() }
    $guidBytes = New-Object byte[] 16
    [Array]::Copy($bytes, $guidBytes, 16)
    $guidBytes[6] = [byte](($guidBytes[6] -band 0x0F) -bor 0x50)
    $guidBytes[8] = [byte](($guidBytes[8] -band 0x3F) -bor 0x80)
    $hex = ([System.BitConverter]::ToString($guidBytes) -replace '-', '').ToLowerInvariant()
    return ('{' + $hex.Substring(0, 8) + '-' + $hex.Substring(8, 4) + '-' + $hex.Substring(12, 4) + '-' + $hex.Substring(16, 4) + '-' + $hex.Substring(20, 12) + '}')
}

function ConvertTo-EgressFirewallRuleString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Rule,
        [Parameter(Mandatory = $true)][string] $RunId
    )
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $parts.Add('v2.30')
    $parts.Add('Action=Block')
    $parts.Add('Active=TRUE')
    $parts.Add('Dir=Out')
    $parts.Add('Profile=Domain')
    $parts.Add('Profile=Private')
    $parts.Add('Profile=Public')
    foreach ($address in @($Rule.remote_addresses | Sort-Object -CaseSensitive)) {
        if ($address -match ':') { $parts.Add(('RA6=' + $address)) }
        else { $parts.Add(('RA4=' + $address)) }
    }
    $safeId = Get-EgressBlockSanitizedText -Text ([string]$Rule.id) -MaxLength 64
    $parts.Add(('Name=WimServicer egress block ' + $safeId))
    $desc = Get-EgressBlockSanitizedText -Text ([string]$Rule.description) -MaxLength 200
    $evidence = Get-EgressBlockSanitizedText -Text ([string]$Rule.evidence) -MaxLength 512
    $descLine = 'WimServicer egress block'
    if (-not [string]::IsNullOrEmpty($desc)) { $descLine = $descLine + '; ' + $desc }
    $descLine = $descLine + '; evidence=' + $evidence + '; run=' + $runId
    $parts.Add(('Desc=' + $descLine))
    $parts.Add('EmbedCtxt=WimServicer')
    return [string]::Join('|', $parts)
}

# ---------------------------------------------------------------------------
# Built-in AntiMDM file/policy actions (WS1). The Automatic-Device-Join disable
# is default-on behind -SkipAntiMDM: Microsoft Learn documents that this task
# re-initiates device registration (C-0019) and that a disabled task cannot run
# (C-0020). Readback proves Enabled=false bytes in the image; runtime
# non-execution remains an R7 observation.
# ---------------------------------------------------------------------------

function Get-Ws1EvidenceDirectory {
    [CmdletBinding()]
    param()
    if (-not [string]::IsNullOrEmpty([string]$script:ManifestPathResolved)) {
        return (Split-Path -Parent ([string]$script:ManifestPathResolved))
    }
    if (-not [string]::IsNullOrEmpty([string]$script:LogPathResolved)) {
        return (Split-Path -Parent ([string]$script:LogPathResolved))
    }
    return $null
}

function Disable-OfflineDeviceJoinTask {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $ImageRoot,
        [Parameter(Mandatory = $true)][string] $RunId,
        [AllowNull()][string] $EvidenceDirectory,
        [Parameter(Mandatory = $true)][string] $TaskRelativePath
    )
    $taskFile = Join-Path $ImageRoot $TaskRelativePath
    $result = [ordered]@{
        task = 'Microsoft\Windows\Workplace Join\Automatic-Device-Join'
        claim = 'C-0019'
        run_id = $RunId
        file = $taskFile
        result = ''
        reason = ''
        before_sha256 = $null
        after_sha256 = $null
        backup_path = $null
        passed = $null
    }
    try { Assert-NoImageLinkPath -ImageRoot $ImageRoot -RelativePath $TaskRelativePath }
    catch {
        $result['result'] = 'Blocked'
        $result['reason'] = $_.Exception.Message
        return [pscustomobject]$result
    }
    if (-not (Test-Path -LiteralPath $taskFile -PathType Leaf)) {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Automatic-Device-Join task file is not present in this image.'
        return [pscustomobject]$result
    }
    $originalBytes = [System.IO.File]::ReadAllBytes($taskFile)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $beforeHash = ([System.BitConverter]::ToString($sha.ComputeHash($originalBytes)) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $result['before_sha256'] = $beforeHash
    $bomPrefix = @()
    if ($originalBytes.Length -ge 2 -and $originalBytes[0] -eq 0xFF -and $originalBytes[1] -eq 0xFE) {
        $encoding = [System.Text.Encoding]::Unicode
        $bomPrefix = @(0xFF, 0xFE)
    }
    elseif ($originalBytes.Length -ge 3 -and $originalBytes[0] -eq 0xEF -and $originalBytes[1] -eq 0xBB -and $originalBytes[2] -eq 0xBF) {
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bomPrefix = @(0xEF, 0xBB, 0xBF)
    }
    else { $encoding = New-Object System.Text.UTF8Encoding($false) }
    $xmlText = $encoding.GetString($originalBytes)
    if ($bomPrefix.Count -gt 0) { $xmlText = $xmlText.Substring(1) }
    $settingsPattern = '(?s)(<Settings>[\s\S]*?<Enabled>)(true|false)(</Enabled>)'
    $matchesFound = [regex]::Matches($xmlText, $settingsPattern)
    if ($matchesFound.Count -lt 1) {
        $result['result'] = 'Blocked'
        $result['reason'] = 'Task XML has no Settings/Enabled element; refusing to guess where a disabled state belongs.'
        return [pscustomobject]$result
    }
    if ($matchesFound.Count -gt 1) {
        $result['result'] = 'Blocked'
        $result['reason'] = "Task XML has $($matchesFound.Count) Settings/Enabled elements; expected exactly one."
        return [pscustomobject]$result
    }
    if ($matchesFound[0].Groups[2].Value -eq 'false') {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Automatic-Device-Join task is already disabled in this image.'
        $result['after_sha256'] = $beforeHash
        $result['passed'] = $true
        return [pscustomobject]$result
    }
    $newText = [regex]::Replace($xmlText, $settingsPattern, '$1false$3')
    $bodyBytes = $encoding.GetBytes($newText)
    $probeBytes = New-Object byte[] ($bomPrefix.Count + $bodyBytes.Length)
    for ($bomIndex = 0; $bomIndex -lt $bomPrefix.Count; $bomIndex++) {
        $probeBytes[$bomIndex] = [byte]$bomPrefix[$bomIndex]
    }
    [Array]::Copy($bodyBytes, 0, $probeBytes, $bomPrefix.Count, $bodyBytes.Length)
    try {
        $settings = New-Object System.Xml.XmlReaderSettings
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $memory = New-Object System.IO.MemoryStream(,$probeBytes)
        try {
            $reader = [System.Xml.XmlReader]::Create($memory, $settings)
            $document = New-Object System.Xml.XmlDocument
            $document.XmlResolver = $null
            $document.Load($reader)
            if ($null -eq $document.DocumentElement -or $document.DocumentElement.LocalName -ne 'Task') { throw 'XML document root is not a Task element.' }
        }
        finally { $memory.Dispose() }
    }
    catch {
        $result['result'] = 'Blocked'
        $result['reason'] = "Edited task XML failed validation: $($_.Exception.Message)"
        return [pscustomobject]$result
    }
    if ($WhatIfPreference) {
        $result['result'] = 'Planned'
        $result['reason'] = 'WhatIf preview; task file not read for write and not modified.'
        return [pscustomobject]$result
    }
    if ([string]::IsNullOrWhiteSpace($EvidenceDirectory)) {
        $result['result'] = 'Blocked'
        $result['reason'] = 'No evidence directory: set -EvidenceManifestPath or -LogPath so the original task XML can be backed up before it is changed.'
        return [pscustomobject]$result
    }
    if (-not (Test-Path -LiteralPath $EvidenceDirectory -PathType Container)) {
        $result['result'] = 'Blocked'
        $result['reason'] = "Evidence directory does not exist: '$EvidenceDirectory'."
        return [pscustomobject]$result
    }
    $backupName = 'Automatic-Device-Join.xml.bak-' + $beforeHash.Substring(0, 12)
    $backupPath = Join-Path $EvidenceDirectory $backupName
    if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
        $existingBackup = [System.IO.File]::ReadAllBytes($backupPath)
        $shaB = [System.Security.Cryptography.SHA256]::Create()
        try { $existingHash = ([System.BitConverter]::ToString($shaB.ComputeHash($existingBackup)) -replace '-', '').ToLowerInvariant() }
        finally { $shaB.Dispose() }
        if ($existingHash -ne $beforeHash) {
            $result['result'] = 'Blocked'
            $result['reason'] = "Backup '$backupPath' exists with different content; refusing to overwrite evidence."
            return [pscustomobject]$result
        }
    }
    elseif ($PSCmdlet.ShouldProcess($taskFile, 'Back up the original Automatic-Device-Join task XML, then set Settings/Enabled to false')) {
        [System.IO.File]::WriteAllBytes($backupPath, $originalBytes)
    }
    else {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Backup declined by ShouldProcess; task file left unchanged.'
        return [pscustomobject]$result
    }
    $result['backup_path'] = $backupPath
    [System.IO.File]::WriteAllBytes($taskFile, $probeBytes)
    $verifyBytes = [System.IO.File]::ReadAllBytes($taskFile)
    $shaV = [System.Security.Cryptography.SHA256]::Create()
    try { $afterHash = ([System.BitConverter]::ToString($shaV.ComputeHash($verifyBytes)) -replace '-', '').ToLowerInvariant() }
    finally { $shaV.Dispose() }
    $result['after_sha256'] = $afterHash
    $verifyText = $encoding.GetString($verifyBytes)
    if ($bomPrefix.Count -gt 0) { $verifyText = $verifyText.Substring(1) }
    $verifyMatch = [regex]::Match($verifyText, $settingsPattern)
    $result['passed'] = ($verifyMatch.Success -and $verifyMatch.Groups[2].Value -eq 'false')
    if ($result['passed']) {
        $result['result'] = 'AppliedOffline'
        $result['reason'] = 'Settings/Enabled flipped to false; original XML backed up beside the evidence manifest or log.'
    }
    else {
        $result['result'] = 'Blocked'
        $result['reason'] = 'Task XML readback does not show Settings/Enabled=false; image must not commit on this state.'
    }
    return [pscustomobject]$result
}

function Get-OfflineTaskEnabledState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $TaskFile)
    if (-not (Test-Path -LiteralPath $TaskFile -PathType Leaf)) { return 'missing' }
    try {
        $bytes = [System.IO.File]::ReadAllBytes($TaskFile)
        $encoding = $null
        $stripBom = $false
        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            $encoding = [System.Text.Encoding]::Unicode
            $stripBom = $true
        }
        elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            $encoding = New-Object System.Text.UTF8Encoding($false)
            $stripBom = $true
        }
        else { $encoding = New-Object System.Text.UTF8Encoding($false) }
        $text = $encoding.GetString($bytes)
        if ($stripBom) { $text = $text.Substring(1) }
        $match = [regex]::Match($text, '(?s)(<Settings>[\s\S]*?<Enabled>)(true|false)(</Enabled>)')
        if (-not $match.Success) { return 'no-enabled-element' }
        return $match.Groups[2].Value
    }
    catch { return 'unreadable' }
}

function Get-WorkplacePageHideDecision {
    [CmdletBinding()]
    # Untyped on purpose: a [string] parameter would coerce the $null "no value
    # yet" signal to '' and every fresh machine would be judged a Conflict.
    param([AllowNull()][AllowEmptyString()][object] $ExistingValue)
    if ($null -eq $ExistingValue) { return 'Write' }
    if ($ExistingValue -match 'hide:ms-settings:workplace') { return 'AlreadyPresent' }
    return 'Conflict'
}

function Get-WS2ReEnrollmentPolicyRows {
    [CmdletBinding()]
    param()
    # Curated, researched Policies rows shared by the mounted-image WS2 reduction.
    # No tenant operation, firmware operation or blanket network block is implemented.
    return @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'AutoEnrollMDM'; Data = 0; Claim = 'C-0014' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'; Name = 'DisableRegistration'; Data = 1; Claim = 'C-0015' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin'; Name = 'BlockAADWorkplaceJoin'; Data = 1; Claim = 'C-0017' }
    )
}

# Read-only, deterministic image-shape classifier (Sections 1 & 7 step 6).
# Decides 'golden', 'captured' or 'indeterminate' from inspected offline indicators;
# never emits tenant/device/UPN values, subkey names, or raw secrets.
function Get-OfflineImageShapeClassification {
    [CmdletBinding()]
    param(
        [object[]] $EnrollmentInventory = @(),
        [object[]] $ScheduledTaskInventory = @(),
        [object[]] $ProvisioningPackageInventory = @(),
        [object[]] $ProgramDataProvisioningInventory = @(),
        [object[]] $TokenBrokerInventory = @(),
        [object[]] $EventLogInventory = @(),
        [string] $SoftwareHiveName = '',
        [string] $SystemHiveName = '',
        [string] $ControlSet = '',
        [scriptblock] $SubKeyReader = $null
    )
    $evidence = New-Object 'System.Collections.Generic.List[string]'
    $readWarnings = 0

    foreach ($row in @($EnrollmentInventory)) {
        if ($null -eq $row) { continue }
        $stProp = $row.PSObject.Properties['Status']
        $cntProp = $row.PSObject.Properties['EntryCount']
        $st = if ($null -ne $stProp) { [string]$stProp.Value } else { '' }
        if ($st -in @('ReadError', 'NoSnapshot')) { $readWarnings++; continue }
        if ($st -eq 'Read' -and $null -ne $cntProp -and $null -ne $cntProp.Value -and [int]$cntProp.Value -gt 0) {
            $evidence.Add('enrollment-subkeys-present')
        }
    }

    foreach ($row in @($ProvisioningPackageInventory)) {
        if ($null -eq $row) { continue }
        $stProp = $row.PSObject.Properties['Status']
        $st = if ($null -ne $stProp) { [string]$stProp.Value } else { '' }
        if ($st -eq 'EnumerationError') { $readWarnings++; continue }
        if ($st -eq 'PackagePresent') {
            if (-not $evidence.Contains('provisioning-package-present')) {
                $evidence.Add('provisioning-package-present')
            }
        }
    }

    foreach ($row in @($ProgramDataProvisioningInventory)) {
        if ($null -eq $row) { continue }
        $stProp = $row.PSObject.Properties['Status']
        $st = if ($null -ne $stProp) { [string]$stProp.Value } else { '' }
        if ($st -in @('EnumerationError', 'ReadError')) { $readWarnings++; continue }
        if ($st -eq 'PackagePresent') {
            if (-not $evidence.Contains('programdata-provisioning-package-present')) {
                $evidence.Add('programdata-provisioning-package-present')
            }
        }
    }

    foreach ($row in @($TokenBrokerInventory)) {
        if ($null -eq $row) { continue }
        $stProp = $row.PSObject.Properties['Status']
        $st = if ($null -ne $stProp) { [string]$stProp.Value } else { '' }
        if ($st -in @('EnumerationError', 'ReadError')) { $readWarnings++; continue }
        if ($st -eq 'Present') {
            if (-not $evidence.Contains('tokenbroker-surface-present')) {
                $evidence.Add('tokenbroker-surface-present')
            }
        }
    }

    foreach ($row in @($EventLogInventory)) {
        if ($null -eq $row) { continue }
        $stProp = $row.PSObject.Properties['Status']
        $st = if ($null -ne $stProp) { [string]$stProp.Value } else { '' }
        if ($st -in @('EnumerationError', 'ReadError')) { $readWarnings++; continue }
        if ($st -eq 'Present') {
            if (-not $evidence.Contains('mdm-eventlog-channel-present')) {
                $evidence.Add('mdm-eventlog-channel-present')
            }
        }
    }

    foreach ($row in @($ScheduledTaskInventory)) {
        if ($null -eq $row) { continue }
        $tfProp = $row.PSObject.Properties['TaskFile']
        $tuProp = $row.PSObject.Properties['TaskUri']
        $tf = if ($null -ne $tfProp) { [string]$tfProp.Value } else { '' }
        $tu = if ($null -ne $tuProp) { [string]$tuProp.Value } else { '' }
        if ($tf -imatch '\\EnterpriseMgmt\\' -or $tu -imatch '\\EnterpriseMgmt\\') {
            if (-not $evidence.Contains('enterprisemgmt-task-present')) {
                $evidence.Add('enterprisemgmt-task-present')
            }
        }
    }

    if ($null -ne $SubKeyReader) {
        $probeTargets = New-Object 'System.Collections.Generic.List[object]'
        if (-not [string]::IsNullOrWhiteSpace($SoftwareHiveName)) {
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Windows\CurrentVersion\CDJ\AAD'; Label = 'cdj-aad-subkeys-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Windows\CurrentVersion\WorkplaceJoin'; Label = 'workplacejoin-subkeys-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Windows\Provisioning\OMADM\Accounts'; Label = 'omadm-accounts-subkeys-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Provisioning\AutopilotSettings'; Label = 'autopilot-settings-subkeys-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Windows\Autopilot\EnrollmentStatusTracking'; Label = 'autopilot-esp-tracking-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Provisioning\Diagnostics\AutoPilot'; Label = 'autopilot-diagnostics-present' })
            $probeTargets.Add(@{ Hive = $SoftwareHiveName; Key = 'Microsoft\Provisioning\AutopilotSettings\TSM'; Label = 'autopilot-tsm-present' })
        }
        if (-not [string]::IsNullOrWhiteSpace($SystemHiveName) -and -not [string]::IsNullOrWhiteSpace($ControlSet)) {
            $probeTargets.Add(@{ Hive = $SystemHiveName; Key = ($ControlSet + '\Control\CloudDomainJoin\JoinInfo'); Label = 'cloud-domain-joininfo-present' })
        }
        foreach ($probe in $probeTargets) {
            try {
                $snaps = @(& $SubKeyReader -HiveName $probe.Hive -KeyPath $probe.Key -MaximumSubKeys 8)
                $hasRead = (@($snaps | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'Read' }).Count -gt 0)
                if ($hasRead) {
                    if (-not $evidence.Contains($probe.Label)) { $evidence.Add($probe.Label) }
                }
                else {
                    $hasErr = (@($snaps | Where-Object { $null -ne $_ -and [string]$_.Status -in @('ReadError', 'NoSnapshot') }).Count -gt 0)
                    if ($hasErr) { $readWarnings++ }
                }
            }
            catch {
                $readWarnings++
            }
        }
    }

    $evidenceArray = @($evidence.ToArray())
    $shape = if ($evidenceArray.Count -gt 0) { 'captured' } elseif ($readWarnings -gt 0) { 'indeterminate' } else { 'golden' }
    $confidence = if ($shape -eq 'captured') {
        'indicator-present'
    }
    elseif ($readWarnings -gt 0) {
        'low-read-warnings'
    }
    else {
        'no-indicators-found'
    }
    $note = if ($shape -eq 'captured') {
        'Per-device or enrollment-shaped indicators detected across inspected offline surfaces; treat as captured and verify linkage before any Tier A mutation. No tenant/device/UPN value was read or emitted.'
    }
    elseif ($readWarnings -gt 0) {
        'No indicators found, but one or more inspected surfaces raised read warnings, so the image is not classified golden. Treat it like a captured image.'
    }
    else {
        'No per-device or enrollment-shaped indicators observed across the finite inspected offline surfaces; valid evidenced golden-image result (not absolute proof of absence on uninspected surfaces).'
    }

    return [ordered]@{
        Shape            = $shape
        SignalCount      = $evidenceArray.Count
        Evidence         = $evidenceArray
        Confidence       = $confidence
        ReadWarningCount = $readWarnings
        Note             = $note
    }
}

# Nested WS2 phases recorded by WS1 while its mount is live (the outer-stream
# contract): every phase returns a truthful result - AppliedOffline,
# StagedFirstBoot, Inventoried, Planned, NotApplicable, DeferredBlocked or
# Blocked - with a reason and evidence; a phase is never silently skipped.
function Add-Ws1NestedPhaseRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.ArrayList] $Sink,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $Phase,
        [Parameter(Mandatory = $true)][ValidateSet('AppliedOffline', 'StagedFirstBoot', 'Inventoried', 'Planned', 'Eligible', 'NotApplicable', 'DeferredBlocked', 'Blocked')][string] $Result,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $Reason,
        $Evidence
    )
    $record = [ordered]@{
        phase    = $Phase
        result   = $Result
        reason   = $Reason
        evidence = $Evidence
    }
    $null = $Sink.Add($record)
    Write-StatusLog ("Nested WS2 offline phase: " + ($record | ConvertTo-Json -Compress -Depth 6))
}

function Invoke-Ws1NestedWs2Phases {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Context,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.ArrayList] $PhaseSink
    )
    $mountDir = [string]$Context.MountDir
    $whatif = [bool]$Context.WhatIf
    $discard = [bool]$Context.Discard

    # Phase Inventory: WS1 already ran the read-only inventories against this mount.
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'Inventory' -Result 'Inventoried' -Reason 'WS1 read-only offline inventories captured against the live mount before any policy write' -Evidence ([ordered]@{ image_root = $mountDir; enrollment_records = [int]$Context.EnrollmentInventoryCount; certificate_records = [int]$Context.CertificateInventoryCount; scheduled_task_records = [int]$Context.ScheduledTaskInventoryCount; provisioning_package_records = [int]$Context.ProvisioningPackageCount; note = 'presence/count metadata only; no enrollment state changed or removed' })

    # Phase Plan: the shared curated WS2 subset, hashed for evidence.
    $ws2Rows = @(Get-WS2ReEnrollmentPolicyRows)
    $planJson = ($ws2Rows | ConvertTo-Json -Depth 6)
    $shaAlgo = [System.Security.Cryptography.SHA256]::Create()
    try {
        $planBytes = [System.Text.Encoding]::UTF8.GetBytes([string]$planJson)
        $planSha = ([System.BitConverter]::ToString($shaAlgo.ComputeHash($planBytes)) -replace '-', '').ToLowerInvariant()
    }
    finally { $shaAlgo.Dispose() }
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'Plan' -Result 'Planned' -Reason 'curated WS2 re-enrollment policy plan computed from the shared catalogue subset (no incident identifiers)' -Evidence ([ordered]@{ plan_rows = $ws2Rows.Count; plan_sha256 = $planSha; claims = @($ws2Rows | ForEach-Object { $_.Claim }) })

    # Phase RiskGate: summary computed for this mount; WS1 keeps its own
    # Backup/verification commit contract and never silently enforces this gate.
    $offlineRecoveryOk = $false
    if ($Context.Contains('OfflineRecoverySourceAvailable')) { $offlineRecoveryOk = [bool]$Context.OfflineRecoverySourceAvailable }
    $gate = Get-WS2OfflineRiskGateSummary -OfflineRecoverySourceAvailable:$offlineRecoveryOk
    $riskResult = if ($offlineRecoveryOk) { 'Eligible' } else { 'Blocked' }
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'RiskGate' -Result $riskResult -Reason ('recovery source verified=' + $offlineRecoveryOk + ' (state=' + [string]$gate.state + '); WS1 commit gating remains its own Backup/verification contract') -Evidence $gate

    # Phase Apply + Re-enrollment reduction: the three researched rows, judged
    # from the WS1 evidence rows actually written and readback-verified.
    $applyJudgements = @()
    $anyBlocked = $false
    $anyApplied = $false
    $anyPlanned = $false
    $anyDeferred = $false
    $allMissing = $true
    foreach ($row in $ws2Rows) {
        $match = $null
        foreach ($evidenceRow in $Context.EvidenceRows) {
            if ([string]$evidenceRow.Path -eq [string]$row.Path -and [string]$evidenceRow.Name -eq [string]$row.Name) { $match = $evidenceRow; break }
        }
        $entry = [ordered]@{ path = $row.Path; name = $row.Name; claim = $row.Claim }
        if ($null -eq $match) {
            $entry['result'] = 'NotApplicable'
            $entry['reason'] = 'row not selected in this run (category skipped or filtered)'
        }
        elseif ($whatif) {
            $entry['result'] = 'Planned'
            $entry['reason'] = 'WhatIf preview; no write performed'
            $anyPlanned = $true
            $allMissing = $false
        }
        elseif ($match.Passed -eq $true) {
            $entry['result'] = 'AppliedOffline'
            $entry['reason'] = 'written to the mounted SOFTWARE hive and typed readback verified'
            $anyApplied = $true
            $allMissing = $false
        }
        elseif ($match.Passed -eq $false) {
            $entry['result'] = 'Blocked'
            $entry['reason'] = 'readback verification failed for this row'
            $anyBlocked = $true
            $allMissing = $false
        }
        else {
            $entry['result'] = 'DeferredBlocked'
            $entry['reason'] = 'written but verification did not run; value not confirmed'
            $anyDeferred = $true
            $allMissing = $false
        }
        $applyJudgements += $entry
    }
    $applyResult = 'NotApplicable'
    if ($anyBlocked) { $applyResult = 'Blocked' }
    elseif ($anyPlanned) { $applyResult = 'Planned' }
    elseif ($anyApplied) { $applyResult = 'AppliedOffline' }
    elseif ($anyDeferred) { $applyResult = 'DeferredBlocked' }
    $applyReason = 'WS2 policy rows assessed from WS1 evidence: ' + (($applyJudgements | ForEach-Object { $_.name + '=' + $_.result }) -join ', ')
    $auxTaskResult = 'not-recorded'
    if ($Context.Contains('DeviceJoinTaskResult') -and $null -ne $Context['DeviceJoinTaskResult']) { $auxTaskResult = [string]$Context['DeviceJoinTaskResult'].result }
    $auxEgress = @()
    if ($Context.Contains('EgressResults')) { $auxEgress = @($Context['EgressResults']) }
    $auxPageHide = 'not-requested'
    if ($Context.Contains('WorkplacePageHideEvidence') -and $null -ne $Context['WorkplacePageHideEvidence']) { $auxPageHide = [string]$Context['WorkplacePageHideEvidence'].decision }
    $applyReason = $applyReason + '; auxiliary: device-join-task=' + $auxTaskResult + ', egress-rules=' + $auxEgress.Count + ', page-hide=' + $auxPageHide
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'Apply' -Result $applyResult -Reason $applyReason -Evidence ([ordered]@{
        rows = $applyJudgements
        device_join_task = $Context['DeviceJoinTaskResult']
        egress_block = $auxEgress
        egress_prestate = if ($Context.Contains('EgressPrestatePath')) { $Context['EgressPrestatePath'] } else { $null }
        workplace_page_hide = $Context['WorkplacePageHideEvidence']
    })
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'Re-enrollment reduction' -Result $applyResult -Reason 'AutoEnrollMDM/DisableRegistration/BlockAADWorkplaceJoin are the WS1 AntiMDM catalogue subset; reduction outcome mirrors Apply' -Evidence ([ordered]@{ rows = $applyJudgements })

    # Phase Verify
    $verifyResult = 'Planned'
    $verifyReason = ''
    if ([string]$Context.VerifyState -eq 'ran') {
        if ([int]$Context.VerifyFailed -gt 0) {
            $verifyResult = 'Blocked'
            $verifyReason = 'typed readback verification failed for ' + [int]$Context.VerifyFailed + ' row(s); commit is refused'
        }
        else {
            $verifyResult = 'AppliedOffline'
            $verifyReason = 'typed readback verification passed for ' + [int]$Context.VerifyPassed + ' row(s)'
        }
    }
    elseif ([string]$Context.VerifyState -eq 'skipped') {
        $verifyReason = 'verification skipped via -SkipVerification by the operator'
    }
    else {
        $verifyReason = 'verification not applicable on this path (WhatIf preview never mounts)'
    }
    Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'Verify' -Result $verifyResult -Reason $verifyReason -Evidence ([ordered]@{ verify_state = [string]$Context.VerifyState; verify_passed = [int]$Context.VerifyPassed; verify_failed = [int]$Context.VerifyFailed })

    # Tier B: emit the first-boot payload into the live mount on operator request.
    if ($discard) {
        Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'NotApplicable' -Reason 'run discards image changes; a payload staged now would be discarded with them' -Evidence ([ordered]@{ stage_requested = [bool]$Context.StageRequested; nvram_mode = [string]$Context.NvramMode })
    }
    elseif (-not [bool]$Context.StageRequested) {
        Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'NotApplicable' -Reason 'operator did not request first-boot staging (-StageFirstBootPayload not set)' -Evidence ([ordered]@{ stage_requested = $false; nvram_mode = [string]$Context.NvramMode })
    }
    else {
        try {
            # Every registry value this run applied. WS2 rows count only when the
            # matching WS1 row was written, so skipped categories are not expected.
            $verifyValues = @($Context.EvidenceRows)
            if ($Context.Contains('AdditionalVerifyValues')) { $verifyValues += @($Context.AdditionalVerifyValues) }
            $emitParams = @{
                ImageRoot = $mountDir
                NvramMode = [string]$Context.NvramMode
                VerifyValues = $verifyValues
                RunId = [string]$Context.RunId
                Confirm = $false
            }
            if ($whatif) { $emitParams['WhatIf'] = $true }
            $emit = New-WimServicerFirstBootPayload @emitParams
            if ($null -eq $emit -or ($emit.PSObject.Properties['Result'] -and [string]$emit.Result -eq 'Planned')) {
                Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'Planned' -Reason 'WhatIf preview: emission plan printed, nothing staged' -Evidence ([ordered]@{ stage_requested = $true; nvram_mode = [string]$Context.NvramMode })
            }
            elseif ($emit.PSObject.Properties['Result'] -and [string]$emit.Result -eq 'Declined') {
                Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'NotApplicable' -Reason 'first-boot payload emission declined by ShouldProcess; nothing staged' -Evidence $emit
            }
            else {
                $stageVerb = if ($emit.PSObject.Properties['Result'] -and [string]$emit.Result -eq 'AlreadyStaged') { 'already staged' } else { 'staged' }
                Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'StagedFirstBoot' -Reason ('post-setup verification kit ' + $stageVerb + ' in the mounted image; auto-run DeferredBlocked (no compliant execution method): run Verify-AfterSetup.cmd after setup') -Evidence $emit
            }
        }
        catch {
            Add-Ws1NestedPhaseRecord -Sink $PhaseSink -Phase 'First-boot staging' -Result 'Blocked' -Reason ('emission refused: ' + $_.Exception.Message) -Evidence ([ordered]@{ stage_requested = $true; nvram_mode = [string]$Context.NvramMode })
        }
    }
}

function Get-WS2PlanRegistryBinding {
    [CmdletBinding()]
    param()

    # Spec section 8/13: every WS2 plan binds the component-class registry and the
    # coverage record by SHA-256 so Apply can refuse either file changing after
    # review. Both files ship adjacent to the script; a missing file refuses the
    # Plan phase (PlanFailed) instead of writing an unbound plan. Read-only: bytes
    # are hashed, never modified. (Slice CLASS-REGISTRY-PLANBIND-002.)
    $classRegistryFile = Join-Path $PSScriptRoot 'catalog\classes.json'
    $coverageFile = Join-Path $PSScriptRoot 'state\COVERAGE.json'
    $firmwareCatalogFile = Join-Path $PSScriptRoot 'catalog\firmware.json'
    $catalogueFile = Join-Path $PSScriptRoot 'WIM-Servicer-Catalogue.json'
    if (-not (Test-Path -LiteralPath $classRegistryFile -PathType Leaf)) {
        throw "Offline WS2 Plan: component-class registry not found: '$classRegistryFile'. (PlanFailed)"
    }
    if (-not (Test-Path -LiteralPath $coverageFile -PathType Leaf)) {
        throw "Offline WS2 Plan: coverage artifact not found: '$coverageFile'. (PlanFailed)"
    }
    if (-not (Test-Path -LiteralPath $firmwareCatalogFile -PathType Leaf)) {
        throw "Offline WS2 Plan: firmware catalogue not found: '$firmwareCatalogFile'. (PlanFailed)"
    }
    if (-not (Test-Path -LiteralPath $catalogueFile -PathType Leaf)) {
        throw "Offline WS2 Plan: settings catalogue not found: '$catalogueFile'. (PlanFailed)"
    }
    return [pscustomobject]@{
        CataloguePath = $catalogueFile
        CatalogueSha256 = (Get-Sha256FileHex -Path $catalogueFile)
        ClassRegistryPath = $classRegistryFile
        ClassRegistrySha256 = (Get-Sha256FileHex -Path $classRegistryFile)
        CoveragePath = $coverageFile
        CoverageSha256 = (Get-Sha256FileHex -Path $coverageFile)
        FirmwareCataloguePath = $firmwareCatalogFile
        FirmwareCatalogueSha256 = (Get-Sha256FileHex -Path $firmwareCatalogFile)
    }
}

function Assert-WS2PlanRegistryBinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $ReviewedPlan
    )

    # Spec section 8: refuse to run against a registry (or coverage record) whose
    # hash differs from the reviewed plan's binding, and refuse a plan that carries
    # no binding at all (an older plan cannot skip the check by omitting the field).
    # Every failure is a PhaseGate-class refusal; the caller runs this before any
    # hive is loaded, so a changed file never reaches Apply. (Slice
    # CLASS-REGISTRY-PLANBIND-002.)
    $planRegistry = $null
    $planCoverage = $null
    if ($ReviewedPlan.PSObject.Properties['ClassRegistrySha256']) { $planRegistry = [string]$ReviewedPlan.ClassRegistrySha256 }
    if ($ReviewedPlan.PSObject.Properties['CoverageSha256']) { $planCoverage = [string]$ReviewedPlan.CoverageSha256 }
    if ([string]::IsNullOrWhiteSpace($planRegistry)) {
        throw 'Offline WS2 Apply refused: reviewed Plan carries no ClassRegistrySha256 binding (re-run Plan with this build). (PhaseGate)'
    }
    if ([string]::IsNullOrWhiteSpace($planCoverage)) {
        throw 'Offline WS2 Apply refused: reviewed Plan carries no CoverageSha256 binding (re-run Plan with this build). (PhaseGate)'
    }
    $current = Get-WS2PlanRegistryBinding
    if ($planRegistry -ine $current.ClassRegistrySha256) {
        throw "Offline WS2 Apply refused: component-class registry hash differs from the reviewed Plan (plan $planRegistry, current $($current.ClassRegistrySha256)). Re-run Plan. (PhaseGate)"
    }
    if ($planCoverage -ine $current.CoverageSha256) {
        throw "Offline WS2 Apply refused: coverage artifact hash differs from the reviewed Plan (plan $planCoverage, current $($current.CoverageSha256)). Re-run Plan. (PhaseGate)"
    }
    $planFirmware = $null
    if ($ReviewedPlan.PSObject.Properties['FirmwareCatalogueSha256']) { $planFirmware = [string]$ReviewedPlan.FirmwareCatalogueSha256 }
    if ([string]::IsNullOrWhiteSpace($planFirmware)) {
        throw 'Offline WS2 Apply refused: reviewed Plan carries no FirmwareCatalogueSha256 binding (re-run Plan with this build). (PhaseGate)'
    }
    if ($planFirmware -ine $current.FirmwareCatalogueSha256) {
        throw "Offline WS2 Apply refused: firmware catalogue hash differs from the reviewed Plan (plan $planFirmware, current $($current.FirmwareCatalogueSha256)). Re-run Plan. (PhaseGate)"
    }
}

# ---------------------------------------------------------------------------
# Approval chain (spec 2.2, 14.4-14.6): PlanCore -> PlanCoreDigest ->
# RiskDecision -> ExecutionAuthorization -> ApprovedPlanEnvelope. The operator
# authorizes with -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite;
# -Confirm is only confirmation. Only the OfflineWorkingCopy domain is issued.
# ---------------------------------------------------------------------------
function Get-WS2RecordDigest {
    # Digest of the parsed JSON form, so a record read back from a file and a
    # freshly built one serialize identically.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][psobject] $Record)
    $parsed = (ConvertTo-Json -InputObject $Record -Depth 12 -Compress) | ConvertFrom-Json
    return Get-Sha256StringHex -Text (ConvertTo-Json -InputObject $parsed -Depth 12 -Compress)
}

function ConvertFrom-WS2UtcText {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Text)
    return [datetime]::Parse($Text, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
}

function Get-WS2ConfigurationDigest {
    # Everything besides the plan that decides what Apply does; a change
    # invalidates the authority already issued.
    [CmdletBinding()]
    param()
    $binding = Get-WS2PlanRegistryBinding
    $probes = Join-Path $PSScriptRoot 'catalog\probes.json'
    return Get-WS2RecordDigest -Record ([ordered]@{
            Script = Get-Sha256FileHex -Path $PSCommandPath
            Catalogue = $binding.CatalogueSha256
            ClassRegistry = $binding.ClassRegistrySha256
            Probes = Get-Sha256FileHex -Path $probes
            FirmwareCatalogue = $binding.FirmwareCatalogueSha256
            Coverage = $binding.CoverageSha256
        })
}

function Get-WS2ClaimRevisions {
    # PlanCore.ApplicableClaimRevisions; an expired claim authorizes nothing.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]] $ClaimId,
        [Parameter(Mandatory = $true)][datetime] $AsOfUtc,
        [string] $Path
    )
    if (-not $Path) { $Path = Join-Path $PSScriptRoot 'state\CLAIMS.csv' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "claims record not found: '$Path'." }
    $rows = @{}
    foreach ($row in @(Import-Csv -LiteralPath $Path -Encoding UTF8)) { $rows[[string]$row.id] = $row }
    foreach ($id in @($ClaimId | Sort-Object -Unique)) {
        $row = $rows[$id]
        if ($null -eq $row) { throw "claim $id is not recorded in '$Path'." }
        $recheck = [string]$row.recheck_by
        if ($recheck) {
            $due = [datetime]::ParseExact($recheck, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            if ($due -lt $AsOfUtc.Date) { throw "claim $id expired on $recheck; recheck it before it can authorize a change." }
        }
        [ordered]@{ ClaimId = $id; Revision = [string]$row.date; Label = [string]$row.label; RecheckBy = $recheck }
    }
}

function Get-WS2PlanObservedBefore {
    # What each planned action would change, read from the mounted image.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object[]] $Policies,
        [AllowEmptyCollection()][object[]] $EgressRules = @(),
        [Parameter(Mandatory = $true)][object[]] $TaskActions,
        [Parameter(Mandatory = $true)][string] $ImageRoot,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader
    )
    $before = @{}
    foreach ($policy in $Policies) {
        $current = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
        $before["policy:$($policy.Path)\$($policy.Name)"] = if ([string]$current.ActualKind -eq '<missing>') { 'absent' } else { "$($current.ActualKind) $($current.Actual)" }
    }
    if (@($EgressRules).Count -gt 0) {
        $rows = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $ControlSet -KeyReader $KeyReader)
        $unreadable = @($rows | Where-Object { @('ReadError', 'NoSnapshot', 'LimitReached') -contains $_.Status }).Count -gt 0
        foreach ($rule in $EgressRules) {
            $name = Get-EgressFirewallValueName -Rule $rule
            $existing = @($rows | Where-Object { [string]$_.ValueName -eq $name })
            $before["egress:$name"] = if ($existing.Count -gt 0) { [string]$existing[0].Data } elseif ($unreadable) { 'unreadable' } else { 'absent' }
        }
    }
    foreach ($task in $TaskActions) {
        $relative = [string]$task.relative_path
        try {
            Assert-NoImageLinkPath -ImageRoot $ImageRoot -RelativePath $relative
            $state = Get-OfflineTaskEnabledState -TaskFile (Join-Path $ImageRoot $relative)
        }
        catch { $state = 'link' }
        $before["task:$relative"] = $state
    }
    return $before
}

function New-WS2PlanActionSet {
    # One record per change Apply may make (spec 14.4). WS2 removes nothing, so
    # no action depends on removal linkage.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object[]] $Policies,
        [AllowEmptyCollection()][object[]] $EgressRules = @(),
        [Parameter(Mandatory = $true)][object[]] $TaskActions,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Before
    )
    $record = {
        param($Id, $ClassId, $SettingId, $Claims, $Evidence, $Risks, $ExpectedBefore, $ExpectedAfter, $Impact, $Verification)
        [ordered]@{
            ActionId = $Id; MemberId = 'not-applicable'; ClassId = $ClassId; SettingId = $SettingId
            Tier = 'A'; Window = 'W1'
            EvidenceIds = @($Evidence); ClaimIds = @($Claims); RiskRefs = @($Risks)
            Prerequisites = @('reviewed PlanCore', 'OfflineWorkingCopy authorization', 'recovery source acknowledged', 'bit-identical working copy')
            Dependencies = @(); ApprovalRequirement = 'ExecutionAuthorization'
            ExpectedBefore = [string]$ExpectedBefore; ExpectedAfter = [string]$ExpectedAfter; Impact = $Impact
            Backup = 'the source image is never written; Apply records the prior value'
            Recovery = 'discard the working copy, or rebuild it from the source image'
            Verification = $Verification
        }
    }
    foreach ($policy in $Policies) {
        & $record "ACT-05:$($policy.CatalogueId):$($policy.Name)" 'C02' ([string]$policy.CatalogueId) $policy.Claims $policy.Claims @('SignInContinuity', 'ReRegistrationUncertainty', 'ImageRecoverySource') $Before["policy:$($policy.Path)\$($policy.Name)"] "DWord $($policy.Data)" 'the booted image refuses this enrollment or registration path' 'type and data reread before commit and by -Phase Verify'
    }
    foreach ($rule in $EgressRules) {
        $name = Get-EgressFirewallValueName -Rule $rule
        $addresses = @($rule.remote_addresses | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive) -join ','
        & $record "ACT-05:egress:$($rule.id)" 'C22' "FirewallRules\$name" 'C-0022' ([string]$rule.evidence) @('NetworkAvailability', 'UpdateAvailability', 'ImageRecoverySource') $Before["egress:$name"] "outbound block of $addresses" 'the booted image cannot reach these addresses' 'value reread before commit and by -Phase Verify'
    }
    foreach ($task in $TaskActions) {
        $relative = [string]$task.relative_path
        $state = [string]$Before["task:$relative"]
        $after = if ($state -eq 'missing') { 'not-applicable' } else { 'Enabled false' }
        & $record ('ACT-05:task:' + @($relative -split '\\')[-1]) 'C07' $relative ([string]$task.claim) ([string]$task.claim) @('ReRegistrationUncertainty', 'ImageRecoverySource') $state $after 'the booted image does not run this registration task' 'task XML reread before commit and by -Phase Verify'
    }
}

function New-WS2PlanCore {
    # Deterministic: no run id, path or timestamp.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $SourceSha256,
        [Parameter(Mandatory = $true)][int] $Index,
        [Parameter(Mandatory = $true)][string] $InventoryHash,
        [Parameter(Mandatory = $true)][string] $CoverageHash,
        [Parameter(Mandatory = $true)][psobject] $Binding,
        [Parameter(Mandatory = $true)][string] $ProbeCatalogSha256,
        [Parameter(Mandatory = $true)][object[]] $ClaimRevisions,
        [Parameter(Mandatory = $true)][object[]] $Actions
    )
    return [pscustomobject][ordered]@{
        schema = 'ws2-plan-core/1'
        SourceIdentity = "sha256:$SourceSha256"
        WorkingCopyBaselineIdentity = "sha256:$SourceSha256"
        TargetIdentity = "offline-image:sha256:$SourceSha256/index:$Index"
        IndexIdentity = $Index
        InventoryHash = $InventoryHash
        CoverageHash = $CoverageHash
        RegistryHash = $Binding.ClassRegistrySha256
        CatalogueHash = $Binding.CatalogueSha256
        ProbeCatalogHash = $ProbeCatalogSha256
        FirmwareCatalogueHash = $Binding.FirmwareCatalogueSha256
        CoverageRecordHash = $Binding.CoverageSha256
        PolicyVersion = "WIM-Servicer/$($Script:Version) ws2-policy/1"
        ApplicableClaimRevisions = @($ClaimRevisions)
        RequestedScope = [ordered]@{ Phase = 'Apply'; Target = 'mounted-image'; ActionIds = @($Actions | ForEach-Object { $_.ActionId }) }
        Actions = @($Actions)
    }
}

function New-WS2RiskDecision {
    # Spec 14.5: what the offline gate establishes and what only the booted
    # image can show. No recovery secret is collected.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $PlanCore,
        [Parameter(Mandatory = $true)][string] $PlanCoreDigest,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Gate,
        [switch] $Discard,
        [Parameter(Mandatory = $true)][datetime] $DecidedAtUtc
    )
    $egress = @($PlanCore.Actions | Where-Object { [string]$_.ActionId -like 'ACT-05:egress:*' }).Count -gt 0
    $network = if ($egress) { 'deferred-runtime' } else { 'not-applicable' }
    $recovery = switch ([string]$Gate['state']) {
        'recovery-source-acknowledged' { 'acknowledged' }
        'operator-override' { 'overridden' }
        default { 'blocked' }
    }
    $rows = @(
        @('SourceAndWorkingCopyIntegrity', 'enforced', 'source SHA-256 bound; the working copy must be bit-identical'),
        @('MountOwnership', 'enforced', 'run-owned mount recorded in the transaction journal'),
        @('HiveCleanup', 'enforced', 'no commit unless both hives unload'),
        @('CommitDiscardConsequences', 'met', $(if ($Discard) { 'discard: nothing persists' } else { 'commit changes only the working copy' })),
        @('Bootability', 'not-applicable', 'no boot configuration, driver or service change'),
        @('SignInContinuity', 'deferred-runtime', 'enrollment and registration blocks act at first boot'),
        @('BreakGlassAdministrativeAccess', 'deferred-runtime', 'not observable in an offline image'),
        @('BitLockerRecoveryAvailability', 'not-applicable', 'no encrypted volume is touched'),
        @('CertificateAndTlsImpact', 'not-applicable', 'no certificate change'),
        @('PackageDependencies', 'not-applicable', 'no package change'),
        @('ServiceDependencies', 'not-applicable', 'no service change'),
        @('WmiHealth', 'deferred-runtime', 'not observable offline'),
        @('NetworkAvailability', $network, 'outbound block rules, if planned, act at first boot'),
        @('UpdateAvailability', $network, 'blocked addresses could include update endpoints'),
        @('EndpointSecurityCoverage', 'not-applicable', 'no security product change'),
        @('AdministrativeOwnership', 'acknowledged', 'operator authorization switches'),
        @('FirmwareVisibility', 'not-applicable', 'no firmware operation'),
        @('FirmwareRecoveryFeasibility', 'not-applicable', 'no firmware operation'),
        @('ReRegistrationUncertainty', 'deferred-runtime', 'server-side records are outside the image'),
        @('RuntimeWindowAvailability', 'not-applicable', 'offline window only'),
        @('ImageRecoverySource', $recovery, [string]$Gate['state'])
    )
    return [ordered]@{
        schema = 'ws2-risk-decision/1'
        RiskDecisionId = 'RISK-' + (Get-Sha256StringHex -Text "$PlanCoreDigest|$($Gate['state'])|$($Gate['override_reason_category'])|$($DecidedAtUtc.ToString('o'))").Substring(0, 16)
        PlanCoreDigest = $PlanCoreDigest
        Decision = if ($recovery -eq 'blocked') { 'Blocked' } else { 'Approved' }
        Checks = @(foreach ($row in $rows) { [ordered]@{ Name = $row[0]; Status = $row[1]; Basis = $row[2] } })
        Gate = $Gate
        DecidedAtUtc = $DecidedAtUtc.ToString('o')
    }
}

function New-WS2ExecutionAuthorization {
    # The AUTH-01 record. The authorization id is derived from the reviewed
    # plan, so every run from one plan presents the same authorization, which
    # allows one commit attempt.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $PlanCore,
        [Parameter(Mandatory = $true)][string] $PlanCoreDigest,
        [Parameter(Mandatory = $true)][string] $PlanSha256,
        [Parameter(Mandatory = $true)][string] $ConfigurationDigest,
        [Parameter(Mandatory = $true)][psobject] $RiskDecision,
        [switch] $Discard,
        [Parameter(Mandatory = $true)][datetime] $IssuedAtUtc,
        [Parameter(Mandatory = $true)][datetime] $PlanExpiresAtUtc
    )
    $expires = $IssuedAtUtc.AddHours($script:WS2AuthorizationLifetimeHours)
    if ($expires -gt $PlanExpiresAtUtc) { $expires = $PlanExpiresAtUtc }
    $actionIds = @($PlanCore.Actions | ForEach-Object { [string]$_.ActionId })
    $finish = if ($Discard) { 'the working copy is discarded' } else { 'the working copy is committed' }
    return [ordered]@{
        AuthorizationId = 'AUTH-' + (Get-Sha256StringHex -Text "$PlanCoreDigest|$PlanSha256|OfflineWorkingCopy|ApplyOfflineRemediation").Substring(0, 32)
        Domain = 'OfflineWorkingCopy'
        Action = 'ApplyOfflineRemediation'
        TargetIdentity = [string]$PlanCore.TargetIdentity
        SourceIdentity = [string]$PlanCore.SourceIdentity
        WorkingCopyIdentity = [string]$PlanCore.WorkingCopyBaselineIdentity
        IndexIdentity = [int]$PlanCore.IndexIdentity
        PlanCoreDigest = $PlanCoreDigest
        ConfigurationDigest = $ConfigurationDigest
        Scope = $actionIds
        PermittedEnvironment = 'elevated 64-bit Windows PowerShell 5.1 servicing host; offline mounted image only'
        IssuedAtUtc = $IssuedAtUtc.ToString('o')
        ExpiresAtUtc = $expires.ToString('o')
        Validity = 'one commit attempt before ExpiresAtUtc while every bound identity is unchanged'
        Constraints = @('no artifact is deleted', 'no firmware, tenant or live-host operation', 'the source image is never written')
        Consequences = @("changes: $($actionIds -join ', ')", $finish)
        RecoveryRequirement = [string]$RiskDecision.Gate['state']
        EvidenceReference = "plan sha256:$PlanSha256; risk decision $($RiskDecision.RiskDecisionId)"
        ReplayPolicy = 'SingleCommit'
    }
}

function New-WS2ApprovedPlanEnvelope {
    # Wraps the reviewed PlanCore with the decision and authorization; nothing in
    # the envelope goes back into PlanCore.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $ReviewedPlan,
        [Parameter(Mandatory = $true)][string] $PlanSha256,
        [Parameter(Mandatory = $true)][string] $ConfigurationDigest,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Gate,
        [switch] $Discard,
        [Parameter(Mandatory = $true)][datetime] $IssuedAtUtc
    )
    $core = $ReviewedPlan.PlanCore
    $digest = Get-WS2RecordDigest -Record $core
    $risk = New-WS2RiskDecision -PlanCore $core -PlanCoreDigest $digest -Gate $Gate -Discard:$Discard -DecidedAtUtc $IssuedAtUtc
    $authorization = New-WS2ExecutionAuthorization -PlanCore $core -PlanCoreDigest $digest -PlanSha256 $PlanSha256 -ConfigurationDigest $ConfigurationDigest `
        -RiskDecision $risk -Discard:$Discard -IssuedAtUtc $IssuedAtUtc -PlanExpiresAtUtc (ConvertFrom-WS2UtcText -Text ([string]$ReviewedPlan.ExpiresAtUtc))
    return [ordered]@{
        schema = 'ws2-approved-plan/1'
        PlanCoreDigest = $digest
        PlanSha256 = $PlanSha256
        RiskDecisionReference = $risk.RiskDecisionId
        RiskDecisionDigest = Get-WS2RecordDigest -Record $risk
        AuthorizationReferences = @($authorization.AuthorizationId)
        ApplicableConstraints = @($authorization.Constraints)
        PlanCore = $core
        RiskDecision = $risk
        Authorizations = @($authorization)
    }
}

function Assert-WS2ApprovedPlanEnvelope {
    # Spec 14.4/14.6: refuse a stale, invalid, mismatched, unauthorized, expired
    # or replayed approval. Runs before the copy and again before the commit.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Envelope,
        [Parameter(Mandatory = $true)][string] $PlanSha256,
        [Parameter(Mandatory = $true)][string] $ConfigurationDigest,
        [Parameter(Mandatory = $true)][datetime] $NowUtc,
        [Parameter(Mandatory = $true)][string[]] $ConsumptionPath
    )
    $refuse = { param($Reason) throw "Offline WS2 Apply refused: $Reason. (PhaseGate)" }
    $core = $Envelope.PlanCore
    $digest = Get-WS2RecordDigest -Record $core
    if ([string]$Envelope.PlanCoreDigest -cne $digest) { & $refuse 'the approved PlanCore does not match its digest' }
    if ([string]$Envelope.PlanSha256 -cne $PlanSha256) { & $refuse 'the reviewed plan file changed after approval' }
    $risk = $Envelope.RiskDecision
    if ((Get-WS2RecordDigest -Record $risk) -cne [string]$Envelope.RiskDecisionDigest -or [string]$risk.PlanCoreDigest -cne $digest) { & $refuse 'the risk decision does not belong to this PlanCore' }
    if ([string]$risk.Decision -cne 'Approved') { & $refuse 'the risk decision is not Approved' }
    $matching = @($Envelope.Authorizations | Where-Object { [string]$_.Domain -ceq 'OfflineWorkingCopy' -and [string]$_.Action -ceq 'ApplyOfflineRemediation' })
    if ($matching.Count -ne 1) { & $refuse 'no authorization for OfflineWorkingCopy ApplyOfflineRemediation' }
    $authorization = $matching[0]
    $expected = [ordered]@{
        PlanCoreDigest = $digest; ConfigurationDigest = $ConfigurationDigest
        TargetIdentity = $core.TargetIdentity; SourceIdentity = $core.SourceIdentity
        WorkingCopyIdentity = $core.WorkingCopyBaselineIdentity; IndexIdentity = $core.IndexIdentity
    }
    foreach ($field in @($expected.Keys)) {
        if ([string]$authorization.$field -cne [string]$expected[$field]) { & $refuse "the authorization's $field does not match" }
    }
    $outside = @($core.Actions | Where-Object { @($authorization.Scope) -cnotcontains [string]$_.ActionId })
    if ($outside.Count -gt 0) { & $refuse 'a planned action is outside the authorized scope' }
    if ($NowUtc -lt (ConvertFrom-WS2UtcText -Text ([string]$authorization.IssuedAtUtc)) -or $NowUtc -ge (ConvertFrom-WS2UtcText -Text ([string]$authorization.ExpiresAtUtc))) {
        & $refuse "authorization $($authorization.AuthorizationId) is not valid at $($NowUtc.ToString('o'))"
    }
    foreach ($path in $ConsumptionPath) {
        if (Test-Path -LiteralPath $path) {
            & $refuse "authorization $($authorization.AuthorizationId) was already used to commit (record '$path'); run Plan again"
        }
    }
    return $authorization
}

function Get-WS2ConsumptionRecordPath {
    # Where one commit per reviewed Plan is recorded. The record beside the plan
    # travels with it to another host; the ProgramData record catches a copy of
    # the plan on this one. Both key on what Plan wrote, not on the file bytes.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $ReviewedPlan,
        [Parameter(Mandatory = $true)][string] $PlanFile,
        [string] $LedgerDirectory
    )
    if ([string]::IsNullOrEmpty($LedgerDirectory)) {
        # The known folder rather than $env:ProgramData, which the caller can redirect.
        $programData = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::CommonApplicationData)
        if ([string]::IsNullOrEmpty($programData)) { throw 'Offline WS2 Apply refused: the ProgramData folder is unavailable, so use of the plan cannot be recorded. (PhaseGate)' }
        $LedgerDirectory = Join-Path $programData 'WimServicer\ws2-consumed'
    }
    Assert-NoReparsePointPath -Path $LedgerDirectory -Label 'Authorization record'
    $identity = Get-Sha256StringHex -Text ('{0}|{1}|{2}' -f $ReviewedPlan.PlanCoreDigest, $ReviewedPlan.RunId, $ReviewedPlan.IssuedAtUtc)
    return @(($PlanFile + '.consumed.json'), (Join-Path $LedgerDirectory ($identity + '.consumed.json')))
}

function Write-WS2AuthorizationConsumption {
    # One commit per reviewed Plan: every record is create-new, so a second use fails.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]] $Path,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Record
    )
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $Record -Depth 4))
    foreach ($target in $Path) {
        try {
            [System.IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
            $stream = [System.IO.File]::Open($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
            finally { $stream.Dispose() }
        }
        catch { throw "Offline WS2 Apply refused: the authorization could not be recorded as used in '$target' (already used, or the folder is not writable), so nothing was committed: $($_.Exception.Message) (PhaseGate)" }
    }
}

# ---------------------------------------------------------------------------
# Class sweep (spec 11-12, 14.3): a read-only inventory of every declared
# locator of the 36 component classes, with coverage per class. Nothing here
# writes; a locator that cannot be observed is a residual, never an empty result.
# ---------------------------------------------------------------------------
function Read-ClassProbeCatalog {
    # How each declared locator is evaluated (catalog\probes.json): probes, or
    # the reason it is not observed offline. One entry per locator, in order.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Registry,
        [AllowEmptyString()][string] $Path
    )

    $catalogFile = if ([string]::IsNullOrEmpty($Path)) { Join-Path $PSScriptRoot 'catalog\probes.json' } else { $Path }
    $catalogFile = [System.IO.Path]::GetFullPath((Get-FileSystemProviderPath -Path $catalogFile))
    if (-not (Test-Path -LiteralPath $catalogFile -PathType Leaf)) { throw "Probe catalogue not found: '$catalogFile'. The default is catalog\probes.json next to WIM-Servicer-2.0.0.ps1." }
    Assert-NoReparsePointPath -Path $catalogFile -Label 'ProbeCatalogPath'
    $bytes = [System.IO.File]::ReadAllBytes($catalogFile)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToUpperInvariant() }
    finally { $sha.Dispose() }
    $offset = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $offset = 3 }
    $document = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes, $offset, $bytes.Length - $offset) | ConvertFrom-Json -ErrorAction Stop
    if ([string]$document.schema -cne 'probes/1') { throw "Probe catalogue '$catalogFile' must declare schema 'probes/1'." }

    $byClass = @{}
    foreach ($entry in @($document.classes)) {
        if ($byClass.ContainsKey([string]$entry.Id)) { throw "Probe catalogue '$catalogFile' repeats class $($entry.Id)." }
        $byClass[[string]$entry.Id] = $entry
    }
    foreach ($row in @($Registry.Document.classes)) {
        $id = [string]$row.Id
        $mapped = @()
        if ($byClass.ContainsKey($id)) { $mapped = @($byClass[$id].Locators | ForEach-Object { [string]$_.Locator }) }
        if ([string]::Join("`n", @($row.Locators)) -cne [string]::Join("`n", $mapped)) {
            throw "Probe catalogue '$catalogFile' does not map the declared locators of class $id one to one."
        }
        foreach ($locatorEntry in @($byClass[$id].Locators)) {
            if ([bool]$locatorEntry.PSObject.Properties['Probes'] -eq [bool]$locatorEntry.PSObject.Properties['Gap']) {
                throw "Probe catalogue '$catalogFile' class $id needs probes or a gap reason, not both, for '$($locatorEntry.Locator)'."
            }
        }
    }
    return [pscustomobject]@{ Path = $catalogFile; Sha256 = $hash; Classes = $byClass }
}

function Get-SweepSetting {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Probe,
        [Parameter(Mandatory = $true)][string] $Name,
        $Default = $null
    )
    $property = $Probe.PSObject.Properties[$Name]
    if ($null -eq $property) { return $Default }
    return $property.Value
}

function Get-SweepKeyValueMap {
    # Values of one offline key, or $null when the key is absent. Throws when the
    # key cannot be read completely, so a partial read is never taken as empty.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath
    )
    $map = [ordered]@{}
    foreach ($record in @(& $KeyReader -HiveName $HiveName -KeyPath $KeyPath -MaximumValues 8192)) {
        $status = [string]$record.Status
        if ($status -eq 'Read') { $map[[string]$record.ValueName] = $record }
        elseif ($status -eq 'MissingOrInaccessible') { return $null }
        elseif ($status -eq 'LimitReached') { throw 'truncated' }
        elseif ($status -ne 'KeyEmpty') { throw 'unreadable' }
    }
    return $map
}

function Get-SweepReasonCode {
    # Residuals go into the plan hash and the report, so they are fixed codes,
    # never exception text.
    param([string] $Message)
    if ($Message -like '*goes through a link*') { return 'link' }
    if (@('unreadable', 'truncated', 'dism-failed', 'needs-provisioned-inventory', 'unknown-probe') -ccontains $Message) { return $Message }
    return 'probe-error'
}
function Get-SweepChildMap {
    # One key below a listed one: a key this run cannot read is a residual, and
    # the rest of the probe still runs.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath
    )
    try { return [pscustomobject]@{ Map = (Get-SweepKeyValueMap -KeyReader $KeyReader -HiveName $HiveName -KeyPath $KeyPath); Problem = '' } }
    catch { return [pscustomobject]@{ Map = $null; Problem = Get-SweepReasonCode -Message $_.Exception.Message } }
}

function Get-SweepSubKeyName {
    # Sorted immediate subkey names, or $null when the key is absent.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][string] $HiveName,
        [Parameter(Mandatory = $true)][string] $KeyPath
    )
    $names = New-Object 'System.Collections.Generic.List[string]'
    $truncated = $false
    foreach ($record in @(& $SubKeyReader -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys 65536)) {
        $status = [string]$record.Status
        if ($status -eq 'Read') { $names.Add([string]$record.SubKeyName) }
        elseif ($status -eq 'MissingOrInaccessible') { return $null }
        elseif ($status -eq 'LimitReached') { $truncated = $true }
        elseif ($status -ne 'KeyEmpty') { throw 'unreadable' }
    }
    $names.Sort([System.StringComparer]::OrdinalIgnoreCase)
    return [pscustomobject]@{ Names = $names.ToArray(); Truncated = $truncated }
}

function Get-SweepIdentifier {
    # GUIDs in a local name or value, normalized: the basis for linkage.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string[]] $Text)
    foreach ($value in $Text) {
        if ($value) {
            foreach ($match in [regex]::Matches($value, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')) {
                $identifier = $match.Value.ToLowerInvariant()
                if ($identifier -ne '00000000-0000-0000-0000-000000000000') { $identifier }
            }
        }
    }
}

function Protect-SweepName {
    # Account, tenant and device identifiers are pseudonymized; other text stays.
    # A GUID is hashed lower-case and unbraced, so it reads the same everywhere.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Name,
        [switch] $Always
    )
    if (-not $Name) { return $Name }
    if ($Always) { return Get-RedactedIdentifierValue -Value $Name.ToLowerInvariant() -Kind 'Id' }
    if ($Name -match '^[0-9a-fA-F]{32,}$|@|^S-1-(5-21|12-1)-') { return Get-RedactedIdentifierValue -Value $Name.ToLowerInvariant() -Kind 'Id' }
    $pattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    return [regex]::Replace($Name, $pattern, [System.Text.RegularExpressions.MatchEvaluator] { param($m) Get-RedactedIdentifierValue -Value $m.Value.ToLowerInvariant() -Kind 'Id' })
}

function Protect-SweepText {
    # Profile folder names inside recorded paths are personal; pseudonymize them.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    if (-not $Text) { return '' }
    $pattern = '(?i)(?<=(^|\\)Users\\)(?!(Default|Public|All Users|Default User)(\\|"|;|,|$))[^\\";,]+'
    return [regex]::Replace($Text, $pattern, [System.Text.RegularExpressions.MatchEvaluator] { param($m) Get-RedactedIdentifierValue -Value $m.Value -Kind 'Id' })
}

function Protect-SweepPrincipal {
    # Well-known principals stay readable; accounts are pseudonymized.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Principal)
    if (-not $Principal) { return '' }
    if ($Principal -match '(?i)^(S-1-5-(4|11|18|19|20|32-\d+)|((NT AUTHORITY|BUILTIN)\\)?(SYSTEM|LOCAL ?SERVICE|NETWORK ?SERVICE|LocalSystem|Users|Administrators|INTERACTIVE|Authenticated Users|Everyone)|InteractiveToken|ServiceAccount|Password|S4U|Group)$') { return $Principal }
    return Get-RedactedIdentifierValue -Value $Principal -Kind 'Id'
}

function Get-SweepCommandLeaf {
    # The program a command line starts, without arguments (they can hold secrets).
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $CommandLine)
    if ($CommandLine -match '^\s*"([^"]+)"' -or $CommandLine -match '^\s*(.+?\.(exe|com|cmd|bat|ps1|vbs|js|dll|sys))(?=\s|,|$)' -or $CommandLine -match '^\s*(\S+)') {
        return ($Matches[1] -split '[\\/]')[-1]
    }
    return ''
}

function Get-SweepCommandPath {
    # The program path of a command line, without arguments, profile names redacted.
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $CommandLine)
    if ($CommandLine -match '^\s*"([^"]+)"' -or $CommandLine -match '^\s*(.+?\.(exe|com|cmd|bat|ps1|vbs|js|dll|sys))(?=\s|,|$)' -or $CommandLine -match '^\s*(\S+)') {
        return Protect-SweepText -Text $Matches[1]
    }
    return ''
}

function ConvertTo-SweepValueText {
    [CmdletBinding()]
    param([AllowNull()] $Data)
    if ($Data -is [byte[]]) { return "<binary $($Data.Length) bytes>" }
    if ($Data -is [array]) { return (@($Data | ForEach-Object { ([string]$_).TrimEnd([char]0) }) -join ';') }
    return ([string]$Data).TrimEnd([char]0)
}

function Get-SweepRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Type,
        [Parameter(Mandatory = $true)][string] $Raw,
        [Parameter(Mandatory = $true)][string] $Shown,
        [System.Collections.IDictionary] $Metadata,
        [string[]] $Identifier,
        [string[]] $Ownership,
        [string[]] $Dependency,
        [string[]] $Tenant,
        [switch] $Anchor,
        [switch] $WeakAnchor
    )
    if ($null -eq $Metadata) { $Metadata = [ordered]@{} }
    return [pscustomobject]@{
        Type = $Type; Raw = $Raw; Shown = $Shown; Metadata = $Metadata; Anchor = [bool]$Anchor; WeakAnchor = [bool]$WeakAnchor
        Identifiers = @($Identifier | Where-Object { $_ } | Select-Object -Unique)
        Ownership = @($Ownership | Where-Object { $_ }); Dependencies = @($Dependency | Where-Object { $_ })
        Tenants = @($Tenant | Where-Object { $_ } | Select-Object -Unique)
        Evidence = ''; ClassId = ''; MemberId = ''; Attribution = 'unknown'; Linkage = @()
    }
}

function Get-SweepTenant {
    # Tenant identifiers a record names, for conflicting-attribution evidence.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $ValueName,
        [AllowNull()] $Data
    )
    if ($ValueName -match '^(AAD|AzureAD|CloudAssigned)?TenantID$') { Get-SweepIdentifier (ConvertTo-SweepValueText -Data $Data) }
}

function Invoke-SweepRegistryProbe {
    # Values, ValueTree, ClassKeys and SubKeys probes. Returns records and '' or
    # the reason the probe is incomplete.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Probe,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Context
    )
    $kind = [string]$Probe.Kind
    $fromSystem = [string](Get-SweepSetting $Probe 'Hive' 'SOFTWARE') -eq 'SYSTEM'
    $key = [string](Get-SweepSetting $Probe 'Key' 'Classes')
    $hive = if ($fromSystem) { $Context.SystemHiveName } else { $Context.SoftwareHiveName }
    $root = if ($fromSystem) { "$($Context.ControlSet)\$key" } else { $key }
    $shownRoot = if ($fromSystem) { "SYSTEM\$root" } else { "SOFTWARE\$root" }
    $redact = [bool](Get-SweepSetting $Probe 'Redact' $false)
    $explicitDepth = $null -ne $Probe.PSObject.Properties['Depth']
    $depth = [int](Get-SweepSetting $Probe 'Depth' 1)
    $names = @(Get-SweepSetting $Probe 'Names' @() | Where-Object { $_ })
    $records = New-Object 'System.Collections.Generic.List[object]'
    $reason = ''

    if ($kind -eq 'Values') {
        $values = Get-SweepKeyValueMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath $root
        if ($null -eq $values) { return [pscustomobject]@{ Records = @(); Reason = '' } }
        $dataNames = @(Get-SweepSetting $Probe 'Data' @() | Where-Object { $_ })
        $hidden = @(Get-SweepSetting $Probe 'RedactData' @() | Where-Object { $_ })
        $identify = @(Get-SweepSetting $Probe 'IdentifyData' @() | Where-Object { $_ })
        $anchorAll = [bool](Get-SweepSetting $Probe 'Anchor' $false)
        foreach ($name in @($values.Keys)) {
            if ($names.Count -gt 0 -and $names -notcontains $name) { continue }
            $metadata = [ordered]@{ Kind = [string]$values[$name].Kind }
            if ([bool](Get-SweepSetting $Probe 'FirewallRule' $false)) {
                foreach ($field in ([string]$values[$name].Data -split '\|')) {
                    if ($field -match '^(Action|Active|Dir)=(.*)$') { $metadata[$Matches[1]] = $Matches[2] }
                }
            }
            $text = ''
            if ($dataNames -contains '*' -or $dataNames -contains $name) {
                $text = ConvertTo-SweepValueText -Data $values[$name].Data
                $metadata['Data'] = if ($hidden -contains $name) { Protect-SweepName -Name $text -Always } else { Protect-SweepText -Text $text }
            }
            $shownName = if ($redact) { Protect-SweepName -Name $name } else { Protect-SweepText -Text $name }
            $identifiers = @(Get-SweepIdentifier $name, $text)
            if ($identify -contains '*' -or $identify -contains $name) { $identifiers += @(Get-SweepIdentifier (ConvertTo-SweepValueText -Data $values[$name].Data)) }
            $tenants = @(Get-SweepTenant -ValueName $name -Data $values[$name].Data)
            $records.Add((Get-SweepRecord -Type 'RegistryValue' -Raw "$shownRoot!$name" -Shown "$shownRoot!$shownName" -Metadata $metadata -Identifier $identifiers -Tenant $tenants -Anchor:$anchorAll))
        }
        return [pscustomobject]@{ Records = $records.ToArray(); Reason = '' }
    }

    if ($kind -eq 'ValueTree') {
        $queue = New-Object 'System.Collections.Generic.Queue[object]'
        $queue.Enqueue([pscustomobject]@{ Path = $root; Raw = $shownRoot; Shown = $shownRoot; Level = 0 })
        while ($queue.Count -gt 0) {
            $node = $queue.Dequeue()
            $read = Get-SweepChildMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath $node.Path
            if ($read.Problem) { $reason = $read.Problem }
            $values = $read.Map
            if ($null -eq $values) { continue }
            foreach ($name in @($values.Keys)) {
                if ($records.Count -ge $Context.Maximum) { return [pscustomobject]@{ Records = $records.ToArray(); Reason = 'truncated' } }
                $shownName = Protect-SweepText -Text $name
                $records.Add((Get-SweepRecord -Type 'RegistryValue' -Raw "$($node.Raw)!$name" -Shown "$($node.Shown)!$shownName" -Metadata ([ordered]@{ Kind = [string]$values[$name].Kind }) -Identifier @(Get-SweepIdentifier $node.Raw, $name) -Tenant @(Get-SweepTenant -ValueName $name -Data $values[$name].Data)))
            }
            try { $children = Get-SweepSubKeyName -SubKeyReader $Context.SubKeyReader -HiveName $hive -KeyPath $node.Path }
            catch { $reason = Get-SweepReasonCode -Message $_.Exception.Message; continue }
            if ($null -eq $children) { continue }
            if ($children.Truncated) { $reason = 'truncated' }
            if ($node.Level -ge $depth) {
                if ($children.Names.Count -gt 0) { $reason = 'depth-limit' }
                continue
            }
            foreach ($child in $children.Names) {
                $shownChild = if ($redact) { Protect-SweepName -Name $child } else { Protect-SweepText -Text $child }
                $queue.Enqueue([pscustomobject]@{ Path = "$($node.Path)\$child"; Raw = "$($node.Raw)\$child"; Shown = "$($node.Shown)\$shownChild"; Level = $node.Level + 1 })
            }
        }
        return [pscustomobject]@{ Records = $records.ToArray(); Reason = $reason }
    }

    if ($kind -eq 'ClassKeys') {
        $children = Get-SweepSubKeyName -SubKeyReader $Context.SubKeyReader -HiveName $hive -KeyPath $root
        if ($null -eq $children) { return [pscustomobject]@{ Records = @(); Reason = '' } }
        if ($children.Truncated) { $reason = 'truncated' }
        $pattern = [string](Get-SweepSetting $Probe 'NamePattern' '*')
        $require = [string]$Probe.Require
        foreach ($child in $children.Names) {
            if ($child -notlike $pattern) { continue }
            $metadata = [ordered]@{}
            $commandKey = "$root\$child\$require"
            if ($require -eq 'URL Protocol') {
                $read = Get-SweepChildMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath "$root\$child"
                if ($read.Problem) { $reason = $read.Problem }
                if ($null -eq $read.Map -or -not $read.Map.Contains('URL Protocol')) { continue }
                $commandKey = "$root\$child\shell\open\command"
            }
            $read = Get-SweepChildMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath $commandKey
            if ($read.Problem) { $reason = $read.Problem }
            $command = $read.Map
            if ($require -ne 'URL Protocol' -and $null -eq $command) { continue }
            if ($require -eq 'OpenWithProgids') {
                $metadata['ProgIds'] = @($command.Keys | Where-Object { $_ } | Sort-Object)
            }
            elseif ($null -ne $command -and $command.Contains('')) {
                $metadata['Program'] = Get-SweepCommandLeaf -CommandLine (ConvertTo-SweepValueText -Data $command[''].Data)
            }
            if ($records.Count -ge $Context.Maximum) { return [pscustomobject]@{ Records = $records.ToArray(); Reason = 'truncated' } }
            $records.Add((Get-SweepRecord -Type 'RegistryKey' -Raw "$shownRoot\$child" -Shown "$shownRoot\$child" -Metadata $metadata -Identifier @(Get-SweepIdentifier $child)))
        }
        return [pscustomobject]@{ Records = $records.ToArray(); Reason = $reason }
    }

    # SubKeys
    $wanted = @(Get-SweepSetting $Probe 'Values' @() | Where-Object { $_ })
    $presence = @(Get-SweepSetting $Probe 'Present' @() | Where-Object { $_ })
    $filterSpec = Get-SweepSetting $Probe 'Where'
    $childSpec = Get-SweepSetting $Probe 'Child'
    $anchorAll = [bool](Get-SweepSetting $Probe 'Anchor' $false)
    $anchorValues = @(Get-SweepSetting $Probe 'AnchorValues' @() | Where-Object { $_ })
    $anchorEquals = Get-SweepSetting $Probe 'AnchorEquals'
    $weakAnchorSpec = Get-SweepSetting $Probe 'WeakAnchor'
    $anchorName = [string](Get-SweepSetting $Probe 'AnchorName' '')
    $identify = @(Get-SweepSetting $Probe 'IdentifyData' @() | Where-Object { $_ })
    $listNames = [bool](Get-SweepSetting $Probe 'ValueNames' $false)
    $protectBoot = [bool](Get-SweepSetting $Probe 'ProtectBootStart' $false)
    $needsValues = $null -ne $filterSpec -or $wanted.Count -gt 0 -or $presence.Count -gt 0 -or $anchorValues.Count -gt 0 -or $null -ne $anchorEquals -or $null -ne $weakAnchorSpec -or $identify.Count -gt 0 -or $listNames
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue([pscustomobject]@{ Path = $root; Raw = $shownRoot; Shown = $shownRoot; Level = 1 })
    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        try { $children = Get-SweepSubKeyName -SubKeyReader $Context.SubKeyReader -HiveName $hive -KeyPath $node.Path }
        catch {
            if ($node.Level -eq 1) { throw }
            $reason = Get-SweepReasonCode -Message $_.Exception.Message; continue
        }
        if ($null -eq $children) { continue }
        if ($children.Truncated) { $reason = 'truncated' }
        foreach ($child in $children.Names) {
            if ($node.Level -eq 1 -and $names.Count -gt 0 -and $names -notcontains $child) { continue }
            $childPath = "$($node.Path)\$child"
            $shownChild = if ($redact) { Protect-SweepName -Name $child } else { Protect-SweepText -Text $child }
            $values = [ordered]@{}
            if ($needsValues) {
                $read = Get-SweepChildMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath $childPath
                if ($null -eq $read.Map) { $reason = if ($read.Problem) { $read.Problem } else { 'unreadable' } } else { $values = $read.Map }
            }
            if ($null -ne $filterSpec) {
                $filterName = [string]$filterSpec.Value
                $present = $values.Contains($filterName)
                $data = if ($present) { $values[$filterName].Data } else { $null }
                if ($filterSpec.PSObject.Properties['In'] -and -not ($present -and @($filterSpec.In) -contains $data)) { continue }
                if ($filterSpec.PSObject.Properties['NotIn'] -and $present -and @($filterSpec.NotIn) -contains $data) { continue }
                if ($filterSpec.PSObject.Properties['Prefix'] -and -not ($present -and (ConvertTo-SweepValueText -Data $data).StartsWith([string]$filterSpec.Prefix, [System.StringComparison]::OrdinalIgnoreCase))) { continue }
            }
            $metadata = [ordered]@{}
            $identifiers = @(Get-SweepIdentifier "$($node.Raw)\$child")
            $ownership = @()
            $dependencies = @()
            $anchor = $anchorAll
            foreach ($valueName in $wanted) {
                if (-not $values.Contains($valueName)) { continue }
                $data = $values[$valueName].Data
                $text = ConvertTo-SweepValueText -Data $data
                $identifiers += @(Get-SweepIdentifier $text)
                if ($valueName -eq 'DependOnService') { $dependencies = @(@($data) | Where-Object { $_ }) }
                if ($valueName -eq 'ImagePath' -or $valueName -eq 'Debugger') { $metadata[$valueName] = Get-SweepCommandPath -CommandLine $text }
                elseif ($redact) { $metadata[$valueName] = Protect-SweepName -Name (Protect-SweepText -Text $text) }
                else { $metadata[$valueName] = Protect-SweepText -Text $text }
                if ($valueName -eq 'Publisher' -and $text) { $ownership = @("publisher: $text") }
            }
            foreach ($valueName in $presence) {
                $metadata["Has$valueName"] = $values.Contains($valueName) -and [bool](ConvertTo-SweepValueText -Data $values[$valueName].Data)
            }
            foreach ($valueName in $anchorValues) {
                if ($values.Contains($valueName) -and (ConvertTo-SweepValueText -Data $values[$valueName].Data)) { $anchor = $true }
            }
            if ($null -ne $anchorEquals) {
                foreach ($property in $anchorEquals.PSObject.Properties) {
                    if ($values.Contains($property.Name) -and (ConvertTo-SweepValueText -Data $values[$property.Name].Data) -ieq [string]$property.Value) { $anchor = $true }
                }
            }
            $weak = $false
            if ($null -ne $weakAnchorSpec) {
                $weak = $values.Contains([string]$weakAnchorSpec.Value) -and (ConvertTo-SweepValueText -Data $values[[string]$weakAnchorSpec.Value].Data) -ieq [string]$weakAnchorSpec.Is `
                    -and $values.Contains([string]$weakAnchorSpec.Present) -and [bool](ConvertTo-SweepValueText -Data $values[[string]$weakAnchorSpec.Present].Data)
            }
            if ($anchorName -and $child -notmatch $anchorName) { $anchor = $false; $weak = $false }
            foreach ($valueName in $identify) {
                if ($values.Contains($valueName)) { $identifiers += @(Get-SweepIdentifier (ConvertTo-SweepValueText -Data $values[$valueName].Data)) }
            }
            if ($listNames) { $metadata['ValueNames'] = @($values.Keys | Where-Object { $_ } | ForEach-Object { Protect-SweepName -Name (Protect-SweepText -Text $_) } | Sort-Object) }
            $tenants = @(foreach ($valueName in @($values.Keys)) { Get-SweepTenant -ValueName $valueName -Data $values[$valueName].Data })
            # TenantInfo subkeys are named by tenant.
            if ($node.Path -match '\\TenantInfo$') { $tenants += @(Get-SweepIdentifier $child) }
            if ($null -ne $childSpec) {
                $read = Get-SweepChildMap -KeyReader $Context.KeyReader -HiveName $hive -KeyPath "$childPath\$($childSpec.Key)"
                if ($read.Problem) { $reason = $read.Problem }
                $childValues = $read.Map
                $childName = [string]$childSpec.Value
                if ($null -ne $childValues -and $childValues.Contains($childName)) {
                    $text = ConvertTo-SweepValueText -Data $childValues[$childName].Data
                    $identifiers += @(Get-SweepIdentifier $text)
                    $metadata[[string]$childSpec.As] = if ([bool](Get-SweepSetting $childSpec 'Program' $false)) { Get-SweepCommandLeaf -CommandLine $text } else { Protect-SweepText -Text $text }
                }
            }
            if ($protectBoot -and $values.Contains('Start') -and @(0, 1) -contains $values['Start'].Data) { $metadata['BootStart'] = $true }
            if ($records.Count -ge $Context.Maximum) { return [pscustomobject]@{ Records = $records.ToArray(); Reason = 'truncated' } }
            $records.Add((Get-SweepRecord -Type 'RegistryKey' -Raw "$($node.Raw)\$child" -Shown "$($node.Shown)\$shownChild" -Metadata $metadata -Identifier $identifiers -Ownership $ownership -Dependency $dependencies -Tenant $tenants -Anchor:$anchor -WeakAnchor:$weak))
            if ($node.Level -lt $depth) {
                $queue.Enqueue([pscustomobject]@{ Path = $childPath; Raw = "$($node.Raw)\$child"; Shown = "$($node.Shown)\$shownChild"; Level = $node.Level + 1 })
            }
            elseif ($explicitDepth) {
                try {
                    $deeper = Get-SweepSubKeyName -SubKeyReader $Context.SubKeyReader -HiveName $hive -KeyPath $childPath
                    if ($null -ne $deeper -and $deeper.Names.Count -gt 0) { $reason = 'depth-limit' }
                }
                catch { $reason = Get-SweepReasonCode -Message $_.Exception.Message }
            }
        }
    }
    return [pscustomobject]@{ Records = $records.ToArray(); Reason = $reason }
}

function Invoke-SweepFileProbe {
    # File, Files, Directories and per-profile probes. Links are recorded, never
    # followed; file contents are never read.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Probe,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Context
    )
    $kind = [string]$Probe.Kind
    $relative = [string]$Probe.Path
    $redact = [bool](Get-SweepSetting $Probe 'Redact' $false)
    $filter = [string](Get-SweepSetting $Probe 'Filter' '*')
    $names = @(Get-SweepSetting $Probe 'Names' @() | Where-Object { $_ })
    $childPath = [string](Get-SweepSetting $Probe 'ChildPath' '')
    $depth = [int](Get-SweepSetting $Probe 'Depth' 0)
    $timestamp = [bool](Get-SweepSetting $Probe 'Timestamp' $false)
    $records = New-Object 'System.Collections.Generic.List[object]'
    $reason = ''

    $roots = @([pscustomobject]@{ Raw = $relative; Shown = $relative })
    if ($kind -like 'Profile*') {
        $roots = @()
        Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath 'Users'
        $usersRoot = Join-Path $Context.ImageRoot 'Users'
        if (Test-Path -LiteralPath $usersRoot -PathType Container) {
            foreach ($profileDirectory in @(Get-ChildItem -LiteralPath $usersRoot -Force -ErrorAction Stop | Sort-Object -Property Name)) {
                if (-not $profileDirectory.PSIsContainer -or (Test-LinkReparsePoint -Item $profileDirectory)) { continue }
                $roots += [pscustomobject]@{
                    Raw = "Users\$($profileDirectory.Name)\$relative"
                    Shown = Protect-SweepText -Text "Users\$($profileDirectory.Name)\$relative"
                }
            }
        }
    }

    foreach ($root in $roots) {
        try { Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $root.Raw }
        catch { $reason = if ($_.Exception.Message -like '*goes through a link*') { 'link' } else { 'unreadable' }; continue }
        $full = Join-Path $Context.ImageRoot $root.Raw
        if ($kind -eq 'File') {
            if (Test-Path -LiteralPath $full -PathType Leaf) {
                $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
                $metadata = [ordered]@{ Length = [long]$item.Length }
                if ($timestamp) { $metadata['LastWriteUtc'] = $item.LastWriteTimeUtc.ToString('o') }
                $records.Add((Get-SweepRecord -Type 'File' -Raw $root.Raw -Shown $root.Shown -Metadata $metadata))
            }
            continue
        }
        if (-not (Test-Path -LiteralPath $full -PathType Container)) { continue }
        $queue = New-Object 'System.Collections.Generic.Queue[object]'
        $queue.Enqueue([pscustomobject]@{ Full = $full; Raw = $root.Raw; Shown = $root.Shown; Level = 0 })
        while ($queue.Count -gt 0) {
            $node = $queue.Dequeue()
            try { $children = @(Get-ChildItem -LiteralPath $node.Full -Force -ErrorAction Stop | Sort-Object -Property Name) }
            catch { $reason = 'unreadable'; continue }
            foreach ($child in $children) {
                $isLink = Test-LinkReparsePoint -Item $child
                if ($child.PSIsContainer -and $depth -gt 0) {
                    if ($isLink) { $reason = 'link' }
                    elseif ($node.Level -ge $depth) { $reason = 'depth-limit' }
                    else {
                        $shownFolder = if ($redact) { Protect-SweepName -Name $child.Name -Always } else { $child.Name }
                        $queue.Enqueue([pscustomobject]@{ Full = $child.FullName; Raw = "$($node.Raw)\$($child.Name)"; Shown = "$($node.Shown)\$shownFolder"; Level = $node.Level + 1 })
                    }
                }
                $wantsDirectory = $kind -eq 'Directories' -or $kind -eq 'ProfileDirectories'
                if (-not $isLink -and [bool]$child.PSIsContainer -ne $wantsDirectory) { continue }
                if ($child.Name -notlike $filter -or ($names.Count -gt 0 -and $names -notcontains $child.Name)) { continue }
                $raw = "$($node.Raw)\$($child.Name)"
                $shownName = if ($redact) { Protect-SweepName -Name $child.Name -Always } else { $child.Name }
                $shown = "$($node.Shown)\$shownName"
                if ($childPath) {
                    $raw = "$raw\$childPath"; $shown = "$shown\$childPath"
                    try { Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $raw }
                    catch { $reason = 'link'; continue }
                    if (-not (Test-Path -LiteralPath (Join-Path $Context.ImageRoot $raw) -PathType Container)) { continue }
                }
                if ($records.Count -ge $Context.Maximum) { return [pscustomobject]@{ Records = $records.ToArray(); Reason = 'truncated' } }
                $type = if ($isLink) { 'Link' } elseif ($wantsDirectory) { 'Directory' } else { 'File' }
                $metadata = [ordered]@{}
                if ($type -eq 'File') { $metadata['Length'] = [long]$child.Length }
                $records.Add((Get-SweepRecord -Type $type -Raw $raw -Shown $shown -Metadata $metadata -Identifier @(Get-SweepIdentifier $raw)))
            }
        }
    }
    return [pscustomobject]@{ Records = $records.ToArray(); Reason = $reason }
}

function Invoke-SweepProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Probe,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Context
    )
    $kind = [string]$Probe.Kind
    if (@('SubKeys', 'Values', 'ValueTree', 'ClassKeys') -contains $kind) { return Invoke-SweepRegistryProbe -Probe $Probe -Context $Context }
    if (@('File', 'Files', 'Directories', 'ProfileFiles', 'ProfileDirectories') -contains $kind) { return Invoke-SweepFileProbe -Probe $Probe -Context $Context }

    $records = New-Object 'System.Collections.Generic.List[object]'
    $reason = ''
    if ($kind -eq 'Hosts') {
        $relative = 'Windows\System32\drivers\etc\hosts'
        Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $relative
        if (Test-Path -LiteralPath (Join-Path $Context.ImageRoot $relative) -PathType Leaf) {
            $flags = [ordered]@{}
            $length = $null
            foreach ($entry in @(Get-OfflineHostsFileInventory -ImageRoot $Context.ImageRoot)) {
                if ([string]$entry.Status -ne 'Read') { $reason = 'unreadable'; continue }
                $flags[[string]$entry.WatchedHost] = [int]$entry.Flagged
                $length = $entry.Length
                if ($entry.TruncatedRead) { $reason = 'truncated' }
            }
            $records.Add((Get-SweepRecord -Type 'File' -Raw $relative -Shown $relative -Metadata ([ordered]@{ Length = $length; WatchedHostFlags = $flags })))
        }
    }
    elseif ($kind -eq 'Tasks') {
        $taskRoot = Join-Path $Context.ImageRoot 'Windows\System32\Tasks'
        if ($null -eq $Context.Tasks) {
            $tasks = @()
            Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath 'Windows\System32\Tasks'
            if (Test-Path -LiteralPath $taskRoot -PathType Container) {
                $marker = '\Windows\System32\Tasks\'
                $tasks = @(foreach ($task in @(Get-OfflineScheduledTaskInventory -TaskRoot $taskRoot | Sort-Object -Property TaskFile)) {
                        # The marker, not the root text: short and long path forms differ.
                        $path = [string]$task.TaskFile
                        $at = $path.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase)
                        $relative = if ($at -ge 0) { $path.Substring($at + $marker.Length) } else { Split-Path -Leaf $path }
                        [pscustomobject]@{ Name = $relative; Task = $task }
                    })
            }
            $Context.Tasks = $tasks
        }
        $under = [string](Get-SweepSetting $Probe 'Under' '')
        $notUnder = [string](Get-SweepSetting $Probe 'NotUnder' '')
        foreach ($entry in $Context.Tasks) {
            $task = $entry.Task
            $name = [string]$entry.Name
            if ($under -and -not $name.StartsWith($under, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($notUnder -and $name.StartsWith($notUnder, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $status = [string]$task.Status
            if ($status -eq 'EnumerationError') { $reason = 'unreadable'; continue }
            if ($status -eq 'ParseError' -or $status -eq 'SkippedOversize') { $reason = 'unparsed' }
            $type = if ($status -eq 'SkippedReparsePoint') { $reason = 'link'; 'Link' } else { 'ScheduledTask' }
            $programs = @([string]$task.Commands -split ' \| ' | Where-Object { $_ } | ForEach-Object { Get-SweepCommandLeaf -CommandLine $_ })
            $metadata = [ordered]@{
                Status = $status; Uri = (Protect-SweepName -Name ([string]$task.TaskUri)); Principal = (Protect-SweepPrincipal -Principal ([string]$task.Principal))
                Programs = $programs; HasArguments = [bool]([string]$task.Arguments); TriggerCount = [int]$task.TriggerCount
            }
            $records.Add((Get-SweepRecord -Type $type -Raw "Windows\System32\Tasks\$name" -Shown ('Windows\System32\Tasks\' + (Protect-SweepName -Name (Protect-SweepText -Text $name))) -Metadata $metadata -Identifier @(Get-SweepIdentifier $name, ([string]$task.TaskUri))))
        }
    }
    elseif ($kind -eq 'Appx') {
        $lines = @(& $Context.DismReader -Arguments @('/Get-ProvisionedAppxPackages'))
        $Context.Appx = @(Get-DismAppxPackageName -Lines $lines | Sort-Object -Unique)
        foreach ($name in $Context.Appx) {
            $parts = @($name -split '_')
            $metadata = [ordered]@{ PublisherId = $parts[$parts.Count - 1] }
            $records.Add((Get-SweepRecord -Type 'AppxPackage' -Raw "provisioned\$name" -Shown "provisioned\$name" -Metadata $metadata))
        }
    }
    elseif ($kind -eq 'AppxTypes') {
        if ($null -eq $Context.Appx) { throw 'needs-provisioned-inventory' }
        foreach ($name in $Context.Appx) {
            $packageType = 'unclassified'
            if ($name -match '_neutral_~_') { $packageType = 'bundle' }
            elseif ($name -match '_neutral_split\.') { $packageType = 'resource' }
            else {
                $manifest = "Program Files\WindowsApps\$name\AppxManifest.xml"
                try { Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $manifest }
                catch { $manifest = '' }
                $full = if ($manifest) { Join-Path $Context.ImageRoot $manifest } else { '' }
                if ($full -and (Test-Path -LiteralPath $full -PathType Leaf) -and (Get-Item -LiteralPath $full -Force).Length -le 1MB) {
                    $text = [System.IO.File]::ReadAllText($full)
                    $packageType = if ($text -match '<Framework>\s*true\s*</Framework>') { 'framework' }
                    elseif ($text -match '<ResourcePackage>\s*true\s*</ResourcePackage>') { 'resource' }
                    elseif ($text -match '<uap3:MainPackageDependency') { 'optional' }
                    else { 'main' }
                }
            }
            if ($packageType -eq 'unclassified') { $reason = 'unclassified-packages' }
            $records.Add((Get-SweepRecord -Type 'AppxPackage' -Raw "type\$name" -Shown "type\$name" -Metadata ([ordered]@{ PackageType = $packageType })))
        }
    }
    elseif ($kind -eq 'Features') {
        $lines = @(& $Context.DismReader -Arguments @('/Get-Features'))
        $feature = ''
        foreach ($line in $lines) {
            if ([string]$line -match '^\s*Feature Name\s*:\s*(\S+)') { $feature = $Matches[1] }
            elseif ($feature -and [string]$line -match '^\s*State\s*:\s*(.+?)\s*$') {
                $records.Add((Get-SweepRecord -Type 'Feature' -Raw "feature\$feature" -Shown "feature\$feature" -Metadata ([ordered]@{ State = $Matches[1] })))
                $feature = ''
            }
        }
        if ($records.Count -eq 0) { $reason = 'unparsed' }
    }
    elseif ($kind -eq 'InstallDirectories') {
        if ($Context.ClassFailed) { $reason = 'needs-uninstall-inventory' }
        foreach ($entry in @($Context.ClassRecords | Where-Object { $_.Metadata.Contains('InstallLocation') })) {
            $location = ([string]$entry.Metadata['InstallLocation']).Trim().Trim('"').TrimEnd([char]92)
            if (-not $location) { continue }
            $location = $location -replace '(?i)^%ProgramFiles\(x86\)%', 'C:\Program Files (x86)' -replace '(?i)^%ProgramFiles%', 'C:\Program Files' `
                -replace '(?i)^%(SystemRoot|windir)%', 'C:\Windows' -replace '(?i)^%ProgramData%', 'C:\ProgramData'
            if ($location -notmatch '^[A-Za-z]:\\(?!Users\\<)(.+)$') { $reason = 'unresolved-location'; continue }
            $relative = $Matches[1]
            try { Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $relative }
            catch { $reason = 'link'; continue }
            $exists = Test-Path -LiteralPath (Join-Path $Context.ImageRoot $relative) -PathType Container
            $records.Add((Get-SweepRecord -Type 'Directory' -Raw $relative -Shown (Protect-SweepText -Text $relative) -Metadata ([ordered]@{ Exists = $exists })))
        }
    }
    elseif ($kind -eq 'Unattend') {
        $element = [string]$Probe.Element
        $query = if ($element -eq 'RunSynchronous') { "//*[local-name()='RunSynchronous']/*[local-name()='RunSynchronousCommand']" }
        else { "//*[local-name()='FirstLogonCommands']/*[local-name()='SynchronousCommand']" }
        foreach ($relative in @($Probe.Paths)) {
            try { Assert-NoImageLinkPath -ImageRoot $Context.ImageRoot -RelativePath $relative }
            catch { $reason = 'link'; continue }
            $full = Join-Path $Context.ImageRoot $relative
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
            if ((Get-Item -LiteralPath $full -Force).Length -gt 1MB) { $reason = 'unparsed'; continue }
            $stream = $null
            $reader = $null
            try {
                $settings = New-Object System.Xml.XmlReaderSettings
                $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
                $settings.XmlResolver = $null
                $stream = [System.IO.File]::OpenRead($full)
                $reader = [System.Xml.XmlReader]::Create($stream, $settings)
                $xml = New-Object System.Xml.XmlDocument
                $xml.XmlResolver = $null
                $xml.Load($reader)
                $index = 0
                foreach ($node in $xml.SelectNodes($query)) {
                    $index++
                    $order = $node.SelectSingleNode("*[local-name()='Order']")
                    $command = $node.SelectSingleNode("*[local-name()='Path' or local-name()='CommandLine']")
                    $passNode = $node.SelectSingleNode("ancestor::*[local-name()='settings']")
                    $metadata = [ordered]@{
                        Pass = if ($null -ne $passNode) { [string]$passNode.GetAttribute('pass') } else { '' }
                        Order = if ($null -ne $order) { [string]$order.InnerText } else { '' }
                        HasCommand = $null -ne $command -and [bool]([string]$command.InnerText).Trim()
                    }
                    $records.Add((Get-SweepRecord -Type 'UnattendCommand' -Raw "$relative!$element[$index]" -Shown "$relative!$element[$index]" -Metadata $metadata))
                }
            }
            catch { $reason = 'unparsed' }
            finally {
                if ($null -ne $reader) { $reader.Dispose() }
                if ($null -ne $stream) { $stream.Dispose() }
            }
        }
    }
    else { throw 'unknown-probe' }
    return [pscustomobject]@{ Records = $records.ToArray(); Reason = $reason }
}

function Invoke-OfflineClassSweep {
    # Read-only inventory and coverage of all registry classes (CAT-04..CAT-08).
    # Deterministic for the same image: Apply compares it with the Plan.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Registry,
        [Parameter(Mandatory = $true)][psobject] $Probes,
        [Parameter(Mandatory = $true)][string] $ImageRoot,
        [Parameter(Mandatory = $true)][string] $SoftwareHiveName,
        [Parameter(Mandatory = $true)][string] $SystemHiveName,
        [Parameter(Mandatory = $true)][string] $ControlSet,
        [Parameter(Mandatory = $true)][scriptblock] $SubKeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $KeyReader,
        [Parameter(Mandatory = $true)][scriptblock] $DismReader,
        [string] $TargetId = '',
        [string] $ImageShape = '',
        [switch] $SkipCertificates,
        [ValidateRange(1, 65536)][int] $MaximumMembersPerProbe = 32768,
        [ValidateRange(0, 8)][int] $MaximumDepth = 2
    )

    # A hive that is not loaded reads like an empty one; fail instead.
    foreach ($check in @(@($SoftwareHiveName, 'Microsoft', 'SOFTWARE'), @($SystemHiveName, $ControlSet, 'SYSTEM'))) {
        if ($null -eq (Get-SweepSubKeyName -SubKeyReader $SubKeyReader -HiveName $check[0] -KeyPath $check[1])) {
            throw "Class sweep: the loaded $($check[2]) hive is not readable. (InventoryFailed)"
        }
    }

    $context = @{
        ImageRoot = $ImageRoot; SoftwareHiveName = $SoftwareHiveName; SystemHiveName = $SystemHiveName
        ControlSet = $ControlSet; SubKeyReader = $SubKeyReader; KeyReader = $KeyReader; DismReader = $DismReader
        Maximum = $MaximumMembersPerProbe; Tasks = $null; Appx = $null; ClassRecords = $null; ClassFailed = $false
    }
    $identity = [ordered]@{ classes = [string]$Registry.Sha256; probes = [string]$Probes.Sha256 }
    $rows = @{}
    $all = New-Object 'System.Collections.Generic.List[object]'
    $coverage = New-Object 'System.Collections.Generic.List[object]'
    $researched = 0
    $implemented = 0
    foreach ($row in @($Registry.Document.classes)) {
        $classId = [string]$row.Id
        $rows[$classId] = $row
        $research = [string]$row.Evidence.locator
        if ($research -like 'SOURCED*' -or $research -like 'VERIFIED*') { $researched++ }
        $classEntry = $Probes.Classes[$classId]
        $entries = @($classEntry.Locators)
        if (@($entries | Where-Object { $_.PSObject.Properties['Probes'] }).Count -gt 0) { $implemented++ }
        $context.ClassRecords = New-Object 'System.Collections.Generic.List[object]'
        $context.ClassFailed = $false
        $residuals = New-Object 'System.Collections.Generic.List[string]'
        $executed = 0
        $successful = 0
        foreach ($entry in $entries) {
            $locator = [string]$entry.Locator
            if ($entry.PSObject.Properties['Gap']) { $residuals.Add("$locator : not observed: $($entry.Gap)"); continue }
            $ran = 0
            $reasons = @()
            foreach ($probe in @($entry.Probes)) {
                if ($SkipCertificates -and [bool](Get-SweepSetting $probe 'SkipWithCertificates' $false)) {
                    $reasons += 'skipped by -SkipCertificateInventory'
                    continue
                }
                $ran++
                try { $result = Invoke-SweepProbe -Probe $probe -Context $context }
                catch {
                    $code = Get-SweepReasonCode -Message $_.Exception.Message
                    if ($code -eq 'probe-error') { Write-Warning "Class sweep $classId '$locator': $($_.Exception.Message)" }
                    $result = [pscustomobject]@{ Records = @(); Reason = $code }
                }
                foreach ($record in @($result.Records)) {
                    $record.Evidence = $locator
                    $record.ClassId = $classId
                    $context.ClassRecords.Add($record)
                }
                if ($result.Reason) { $reasons += [string]$result.Reason }
            }
            if ($ran -gt 0) { $executed++ }
            if ($reasons.Count -eq 0) { $successful++ }
            else {
                $context.ClassFailed = $true
                $residuals.Add("$locator : $(@($reasons | Select-Object -Unique) -join ', ')")
            }
        }
        foreach ($text in @(Get-SweepSetting $classEntry 'Residuals' @() | Where-Object { $_ })) { $residuals.Add([string]$text) }

        $unique = @{}
        foreach ($record in $context.ClassRecords) {
            $key = "$($record.Type)|$($record.Raw)"
            if (-not $unique.ContainsKey($key)) { $unique[$key] = $record; continue }
            # Two probes saw one artifact: keep one member with all its evidence.
            $kept = $unique[$key]
            $kept.Identifiers = @(@($kept.Identifiers) + @($record.Identifiers) | Select-Object -Unique)
            $kept.Tenants = @(@($kept.Tenants) + @($record.Tenants) | Where-Object { $_ } | Select-Object -Unique)
            $kept.Anchor = $kept.Anchor -or $record.Anchor
            $kept.WeakAnchor = $kept.WeakAnchor -or $record.WeakAnchor
            foreach ($name in @($record.Metadata.Keys)) { if (-not $kept.Metadata.Contains($name)) { $kept.Metadata[$name] = $record.Metadata[$name] } }
        }
        [string[]]$keys = @($unique.Keys)
        [System.Array]::Sort($keys, [System.StringComparer]::Ordinal)
        foreach ($key in $keys) {
            $record = $unique[$key]
            $record.MemberId = $classId + '-' + (Get-Sha256StringHex -Text "$classId|$($key.ToUpperInvariant())").Substring(0, 16)
            $all.Add($record)
        }
        $status = if ($residuals.Count -eq 0 -and $successful -eq $entries.Count) { 'enumerated' }
        elseif ($successful -gt 0 -or $keys.Count -gt 0) { 'enumerated-partial' }
        else { 'not-enumerable' }
        $limitations = @($row.Limitations) + @(Get-SweepSetting $classEntry 'Notes' @() | Where-Object { $_ })
        $coverage.Add([pscustomobject][ordered]@{
                ClassId = $classId; Name = [string]$row.Name; TargetId = $TargetId; ImageShape = $ImageShape
                EnumerationStatus = $status; ResearchStatus = $research; ActionEligibility = [string]$row.ActionEligibility
                AttributionStatus = 'unknown'; ExecutionStatus = 'not-executed'; VerificationStatus = 'not-verified'
                ResidualStatus = if ($residuals.Count -gt 0) { 'residuals' } else { 'none' }
                DeclaredLocatorCount = $entries.Count; ExecutedLocatorCount = $executed; SuccessfulLocatorCount = $successful
                MemberCount = if ($status -eq 'not-enumerable') { $null } else { $keys.Count }
                AttributionCounts = [ordered]@{}; DispositionCounts = [ordered]@{}
                EvidenceReferences = @($entries | Where-Object { $_.PSObject.Properties['Probes'] } | ForEach-Object { [string]$_.Locator })
                Limitations = $limitations; Residuals = $residuals.ToArray(); RegistryIdentity = $identity
            })
    }

    # Linkage (CAT-06, CAT-08): breadth-first from organizational identity records
    # over shared local identifiers. Direct references are 'linked', one step
    # further 'possibly-linked'; everything else stays 'unknown' and is retained.
    $relationships = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    $frontier = @{}
    foreach ($record in $all) {
        if (-not $record.Anchor) { continue }
        $record.Attribution = 'linked'
        $record.Linkage = @('positive: local organizational identity record')
        foreach ($identifier in $record.Identifiers) {
            if (-not $seen.ContainsKey($identifier)) { $seen[$identifier] = $record.MemberId; $frontier[$identifier] = $record.MemberId }
        }
    }
    $level = 0
    while ($frontier.Count -gt 0 -and $level -lt $MaximumDepth) {
        $level++
        $next = @{}
        foreach ($record in $all) {
            if ($record.Attribution -ne 'unknown') { continue }
            foreach ($identifier in $record.Identifiers) {
                if (-not $frontier.ContainsKey($identifier)) { continue }
                $parent = [string]$frontier[$identifier]
                $record.Attribution = if ($level -eq 1) { 'linked' } else { 'possibly-linked' }
                $record.Linkage = @("positive: shares a local identifier with $parent")
                $relationships.Add([pscustomobject][ordered]@{ Parent = $parent; Child = $record.MemberId; Relationship = 'shares-identifier'; SupportingEvidence = (Get-RedactedIdentifierValue -Value $identifier -Kind 'Id'); Depth = $level })
                foreach ($other in $record.Identifiers) {
                    if (-not $seen.ContainsKey($other)) { $seen[$other] = $record.MemberId; $next[$other] = $record.MemberId }
                }
                break
            }
        }
        $frontier = $next
    }
    $termination = if ($frontier.Count -gt 0) { 'depth-cap' } else { 'complete' }
    $organizational = @{}
    foreach ($record in $all) { if ($record.Attribution -ne 'unknown') { $organizational[$record.MemberId] = $true } }
    # A weak anchor (an enrolled state with another provider) suggests, but does
    # not establish, organizational origin; its direct references likewise.
    $weakSeen = @{}
    foreach ($record in $all) {
        if (-not $record.WeakAnchor -or $record.Attribution -ne 'unknown') { continue }
        $record.Attribution = 'possibly-linked'
        $record.Linkage = @('positive: enrolled state with another management provider')
        foreach ($identifier in $record.Identifiers) { if (-not $weakSeen.ContainsKey($identifier)) { $weakSeen[$identifier] = $record.MemberId } }
    }
    foreach ($record in $all) {
        if ($record.Attribution -ne 'unknown') { continue }
        foreach ($identifier in $record.Identifiers) {
            if (-not $weakSeen.ContainsKey($identifier)) { continue }
            $record.Attribution = 'possibly-linked'
            $record.Linkage = @("positive: shares a local identifier with $($weakSeen[$identifier])")
            $relationships.Add([pscustomobject][ordered]@{ Parent = $weakSeen[$identifier]; Child = $record.MemberId; Relationship = 'shares-identifier'; SupportingEvidence = (Get-RedactedIdentifierValue -Value $identifier -Kind 'Id'); Depth = 1 })
            break
        }
    }

    # Conflicting evidence (CAT-06) is recorded beside the positive linkage and
    # never changes it: more than one tenant in the image, or organizational
    # linkage that also reaches another provider's enrollment.
    $contested = @{}
    $tenants = @($all | ForEach-Object { $_.Tenants } | Where-Object { $_ } | Select-Object -Unique)
    $otherProvider = @{}
    foreach ($record in $all) {
        if (-not $record.WeakAnchor -or $record.Anchor) { continue }
        foreach ($identifier in $record.Identifiers) {
            if ($tenants -notcontains $identifier -and -not $otherProvider.ContainsKey($identifier)) { $otherProvider[$identifier] = $record.MemberId }
        }
    }
    foreach ($record in $all) {
        $notes = @()
        if ($tenants.Count -gt 1) {
            foreach ($tenant in $record.Tenants) { $notes += "conflicting: names tenant $(Get-RedactedIdentifierValue -Value $tenant -Kind 'Id'), one of $($tenants.Count) tenants recorded in this image" }
        }
        if ($organizational.ContainsKey($record.MemberId)) {
            if ($record.WeakAnchor -and -not $record.Anchor) { $notes += 'conflicting: an enrollment with another management provider, reached from organizational identity records' }
            else {
                foreach ($identifier in $record.Identifiers) {
                    if ($otherProvider.ContainsKey($identifier)) { $notes += "conflicting: also shares a local identifier with $($otherProvider[$identifier]), an enrollment with another management provider"; break }
                }
            }
        }
        if ($notes.Count -gt 0) { $contested[$record.MemberId] = $notes }
    }
    foreach ($relationship in $relationships) {
        if (-not $contested.ContainsKey($relationship.Parent)) { continue }
        $note = "conflicting: linked through $($relationship.Parent), whose attribution is contested"
        $contested[$relationship.Child] = @(@($contested[$relationship.Child]) + $note | Where-Object { $_ })
    }

    $members = New-Object 'System.Collections.Generic.List[object]'
    $actions = @{}
    $attributions = @{}
    $lapsSources = @{}
    foreach ($record in $all) {
        $row = $rows[$record.ClassId]
        $disposition = [string]$row.Disposition
        $eligibility = [string]$row.ActionEligibility
        $protected = if ($record.Metadata.Contains('BootStart')) { 'boot-start service or driver' }
        elseif (@('framework', 'resource') -contains [string]$record.Metadata['PackageType']) { 'framework or resource dependency' }
        elseif ($record.Type -eq 'Link') { 'link, never followed' }
        elseif ([string]$row.SafetyClass -eq 'boot-critical') { 'boot-critical class' }
        else { '' }
        if ($protected) { $record.Metadata['Protected'] = $protected }
        $flags = @()
        if (@('C01', 'C02', 'C35') -contains $record.ClassId -or $record.Attribution -ne 'unknown') { $flags += 'organizational-state' }
        if ($contested.ContainsKey($record.MemberId)) { $flags += 'conflicting-attribution' }
        if ($record.ClassId -eq 'C23' -and $record.Shown -match '(?i)^SOFTWARE\\Policies\\|EnterpriseCertificates') { $flags += 'trust-relationship' }
        if (@('C24', 'C26', 'C27') -contains $record.ClassId) { $flags += 'security-management' }
        if ($record.Shown -match '(?i)\\(LAPS|AdmPwd|FVE|PassportForWork)(\\|!|$)') {
            $flags += 'recovery-escrow'
            if ($record.Shown -match '(?i)\\(LAPS|AdmPwd)(\\|!|$)') { $lapsSources[($record.Shown -replace '(?i)^(.*?\\(LAPS|AdmPwd))(\\|!|$).*$', '$1').ToUpperInvariant()] = $true }
        }
        $action = if ($protected) { 'Retain' }
        elseif ($eligibility -eq 'ExternalTierCOnly') { 'ExternalOnly' }
        elseif ($eligibility -eq 'ReadOnlyInventoryOnly' -or $disposition -eq 'inventory-only') { 'InventoryOnly' }
        elseif ($disposition -eq 'set') { 'SetRequiresApproval' }
        elseif ($disposition -ne 'retain' -and ($record.Attribution -eq 'linked' -or $record.Attribution -eq 'possibly-linked')) { 'ReviewForRemoval' }
        else { 'Retain' }
        if (-not $actions.ContainsKey($record.ClassId)) { $actions[$record.ClassId] = @{}; $attributions[$record.ClassId] = @{} }
        $actions[$record.ClassId][$action] = 1 + [int]$actions[$record.ClassId][$action]
        $attributions[$record.ClassId][$record.Attribution] = 1 + [int]$attributions[$record.ClassId][$record.Attribution]
        $members.Add([pscustomobject][ordered]@{
                MemberId = $record.MemberId; ClassId = $record.ClassId; Locator = $record.Shown; ArtifactType = $record.Type
                Tier = [string]$row.Tier; Window = [string]$row.Window; ObservedMetadata = $record.Metadata
                OwnershipEvidence = $record.Ownership; LinkageEvidence = $record.Linkage; AttributionStatus = $record.Attribution
                ConflictingEvidence = @(if ($contested.ContainsKey($record.MemberId)) { $contested[$record.MemberId] })
                AbsenceProvability = 'offline-image-readback'; ProposedAction = $action; Dependencies = $record.Dependencies
                Flags = $flags; EvidenceReferences = @($record.Evidence)
            })
    }
    if ($lapsSources.Count -gt 1) {
        foreach ($member in $members) {
            if ($member.Locator -match '(?i)\\(LAPS|AdmPwd)(\\|!|$)') { $member.Flags += 'policy-conflict' }
        }
    }
    foreach ($entry in $coverage) {
        $entry.AttributionStatus = 'unknown'
        if (-not $actions.ContainsKey($entry.ClassId)) { continue }
        foreach ($level in @('possibly-linked', 'linked')) { if ($attributions[$entry.ClassId].ContainsKey($level)) { $entry.AttributionStatus = $level } }
        foreach ($name in @($actions[$entry.ClassId].Keys | Sort-Object)) { $entry.DispositionCounts[$name] = $actions[$entry.ClassId][$name] }
        foreach ($name in @($attributions[$entry.ClassId].Keys | Sort-Object)) { $entry.AttributionCounts[$name] = $attributions[$entry.ClassId][$name] }
    }
    $summary = [pscustomobject][ordered]@{
        RegisteredClasses = $coverage.Count; ResearchedClasses = $researched; ImplementedEnumerators = $implemented
        ExecutedEnumerators = @($coverage | Where-Object { $_.ExecutedLocatorCount -gt 0 }).Count
        FullyEnumeratedClasses = @($coverage | Where-Object { $_.EnumerationStatus -eq 'enumerated' }).Count
        PartiallyEnumeratedClasses = @($coverage | Where-Object { $_.EnumerationStatus -eq 'enumerated-partial' }).Count
        NotEnumerableClasses = @($coverage | Where-Object { $_.EnumerationStatus -eq 'not-enumerable' }).Count
        NotApplicableClasses = 0; IndependentlyValidatedClasses = 0; ContestedMembers = $contested.Count
    }
    return [pscustomobject]@{
        Members = $members.ToArray(); Relationships = $relationships.ToArray()
        Coverage = $coverage.ToArray(); Summary = $summary; Termination = $termination
    }
}

function ConvertTo-ClassSweepReport {
    # The readable form of the inventory and coverage table (spec 14.3).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][psobject] $Sweep,
        [Parameter(Mandatory = $true)][string] $InventorySha256,
        [Parameter(Mandatory = $true)][string] $ObservationTimeUtc,
        [string] $TargetId = '',
        [string] $ImageShape = ''
    )
    $escape = { param([string] $Text) $Text.Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ') }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('# Offline class inventory')
    $lines.Add('')
    $lines.Add("- Target: $TargetId")
    $lines.Add("- Image shape: $ImageShape")
    $lines.Add("- Observed (UTC): $ObservationTimeUtc")
    $lines.Add("- Inventory SHA-256: $InventorySha256")
    $lines.Add('- Read-only. Offline bytes show configuration, not running state or firmware.')
    $lines.Add('')
    $lines.Add('## Coverage counts')
    $lines.Add('')
    foreach ($property in $Sweep.Summary.PSObject.Properties) { $lines.Add("- $($property.Name): $($property.Value)") }
    $lines.Add('')
    $lines.Add('## Coverage table')
    $lines.Add('')
    $lines.Add('| Class | Name | Status | Members | Linked | Locators read |')
    $lines.Add('|---|---|---|---|---|---|')
    foreach ($entry in $Sweep.Coverage) {
        $count = if ($null -eq $entry.MemberCount) { 'unobserved' } else { [string]$entry.MemberCount }
        $linked = [int]$entry.AttributionCounts['linked'] + [int]$entry.AttributionCounts['possibly-linked']
        $lines.Add("| $($entry.ClassId) | $(& $escape $entry.Name) | $($entry.EnumerationStatus) | $count | $linked | $($entry.SuccessfulLocatorCount)/$($entry.DeclaredLocatorCount) |")
    }
    $lines.Add('')
    $lines.Add('## Linked or possibly linked (review before any removal)')
    $lines.Add('')
    $linkedCount = @($Sweep.Members | Where-Object { $_.AttributionStatus -eq 'linked' }).Count
    $possibleCount = @($Sweep.Members | Where-Object { $_.AttributionStatus -eq 'possibly-linked' }).Count
    $lines.Add("Review scopes (they widen review only, never authorization): Linked $linkedCount; LinkedPlusPossiblyLinked $($linkedCount + $possibleCount); AllNonInbox all $(@($Sweep.Members).Count), because inbox provenance is not established offline.")
    $lines.Add('')
    $linkedMembers = @($Sweep.Members | Where-Object { $_.AttributionStatus -ne 'unknown' })
    foreach ($member in @($linkedMembers | Select-Object -First 500)) {
        $mark = if ($member.Flags -contains 'conflicting-attribution') { ', conflicting evidence' } else { '' }
        $lines.Add("- $($member.MemberId) [$($member.AttributionStatus), $($member.ProposedAction)$mark] $(& $escape $member.Locator)")
    }
    if ($linkedMembers.Count -gt 500) { $lines.Add("- ... $($linkedMembers.Count - 500) more in ws2-offline-inventory.json") }
    if ($linkedMembers.Count -eq 0) { $lines.Add('- none') }
    $lines.Add('')
    $lines.Add('## Attention')
    $lines.Add('')
    foreach ($flag in @(
            @('organizational-state', 'Organizational state (join, MDM, account records and linked members)'),
            @('trust-relationship', 'Trust certificates distributed by policy or enterprise stores'),
            @('security-management', 'Security management (agents, Defender, application control)'),
            @('recovery-escrow', 'Recovery and escrow dependencies (LAPS, BitLocker, Windows Hello policy)'),
            @('conflicting-attribution', 'Conflicting attribution evidence (resolve before relying on linkage)'),
            @('policy-conflict', 'LAPS configured from more than one policy source'))) {
        $lines.Add("- $($flag[1]): $(@($Sweep.Members | Where-Object { $_.Flags -contains $flag[0] }).Count) member(s).")
    }
    $lines.Add('- Other policy conflicts and effective policy: not evaluated offline.')
    $lines.Add('- Runtime only (running services and tasks, sign-in state): not observable offline.')
    $lines.Add('- Firmware only (C32, C33): not observable offline; see -NvramMode Inventory on a running endpoint.')
    $lines.Add('')
    $lines.Add('## Residuals')
    $lines.Add('')
    foreach ($entry in $Sweep.Coverage) {
        foreach ($residual in $entry.Residuals) { $lines.Add("- $($entry.ClassId): $(& $escape $residual)") }
    }
    return ($lines.ToArray() -join "`n") + "`n"
}

function Get-WS2ImageDismQuery {
    # Read-only DISM listings for the class sweep, run by the transaction owner
    # before it loads the hives (DISM loads them itself). A failed listing is
    # recorded and reported by the classes that need it, never taken as empty.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $MountPath)
    $results = @{}
    foreach ($query in @('/Get-ProvisionedAppxPackages', '/Get-Features')) {
        try {
            $lines = @(Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$MountPath`"", '/English', $query) -Description "DISM $query (read-only class inventory)")
            $results[$query] = [pscustomobject]@{ Succeeded = $true; Lines = @($lines | ForEach-Object { [string]$_ }) }
        }
        catch {
            Write-StatusLog "DISM $query failed; the classes that need it record it as unobserved: $($_.Exception.Message)" -Level Warning
            $results[$query] = [pscustomobject]@{ Succeeded = $false; Lines = @() }
        }
    }
    return $results
}

function Invoke-WS2OfflineRemediation {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $BoundParameters,
        # The handle from Invoke-WS2ImageTransaction. This function never mounts
        # an image or loads/unloads a hive (spec 3.4).
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Transaction,
        [string] $Phase = 'Inventory',
        # Declared as parameters, never read from script scope (review P6-24): the
        # owner splats the bound WS2 parameters into this function, so an undeclared
        # name is a binding crash and an unqualified read resolves to script scope.
        [AllowEmptyString()][string] $EgressBlockListPath = '',
        [AllowEmptyString()][string] $InventoryPath = '',
        [string] $OutputDirectory,
        [string] $PlanPath,
        [string] $PlanHash,
        [string] $LogPath,
        [switch] $SkipCertificateInventory,
        [switch] $OfflineRecoverySourceAvailable,
        [switch] $RiskGateOverride,
        [string] $RiskGateOverrideReason,
        [switch] $AuthorizeOfflineApply,
        [switch] $AuthorizeOfflinePolicyWrite
    )

    # WS2 against a mounted working copy ("WHIM"), not a live endpoint.
    # Converges on the same offline inventory + re-enrollment-reduction helpers WS1 uses;
    # it never simulates dsregcmd, live token, running-service, or current-user state.
    # Exit codes returned to the caller (documented in README): every failure class
    # thrown inside this function carries its class marker in the message text and the
    # WS2 dispatcher in Main maps the marker to this table (review P1-2). PlanFailed
    # (18) covers plan-phase evidence refusals that are neither a hash nor a phase gate.
    $ExitCode = @{
        Success = 0; ParamError = 10; NotElevated = 11; PhaseGate = 12
        PlanHashMismatch = 13; InventoryFailed = 14; ApplyFailed = 15
        VerifyUnresolved = 16; RollbackFailed = 17; PlanFailed = 18
    }

    $script:RunId = [string]$Transaction['OwningRunId']
    Show-IrWarning

    # Elevation guard at entry (review P1-2): every WS2 phase writes evidence files
    # and Apply writes hives; a non-elevated run stops with NotElevated (11).
    try { Assert-Administrator }
    catch { throw "Offline WS2 requires an elevated PowerShell session (Run as administrator). (NotElevated)" }

    # Guard: refuse WS1-only / live-only parameters that do not apply to a mounted image.
    Assert-NotWs1Parameters -BoundParameters $BoundParameters
    Assert-WS2TransactionHandle -Transaction $Transaction -Phase $Phase

    # Refuse image-file / live output paths.
    Assert-NotMountedImagePath -Path $OutputDirectory
    Assert-NotMountedImagePath -Path $PlanPath
    Assert-NotMountedImagePath -Path $LogPath

    $ImageRoot = [string]$Transaction['MountPath']

    # Offline risk gate: source-copy integrity / mount-hive cleanup / commit-discard / image rollback.
    # Live sign-in, management, BitLocker, network, and EDR risk are unassessable offline.
    $script:RiskGateSummary = $null
    if ($Phase -eq 'Apply') {
        $script:RiskGateSummary = Get-WS2OfflineRiskGateSummary `
            -OfflineRecoverySourceAvailable:$OfflineRecoverySourceAvailable `
            -RiskGateOverride:$RiskGateOverride `
            -RiskGateOverrideReason $RiskGateOverrideReason `
            -Enforce:(-not $WhatIfPreference)
        Write-Host ('Offline WS2 risk gate: ' + (ConvertTo-Json -InputObject $script:RiskGateSummary -Compress -Depth 5))
    }

    if ($Phase -eq 'Apply' -and -not $WhatIfPreference -and (-not $AuthorizeOfflineApply -or -not $AuthorizeOfflinePolicyWrite)) {
        throw 'Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required. (PhaseGate)'
    }

    # The owner's hive aliases, from the handle.
    $script:SystemHiveName = [string](@($Transaction['HiveRecords'] | Where-Object { $_.HiveId -eq 'SYSTEM' })[0].TemporaryName)
    $script:SoftwareHiveName = [string](@($Transaction['HiveRecords'] | Where-Object { $_.HiveId -eq 'SOFTWARE' })[0].TemporaryName)

    $egressRules = @()
    if (-not [string]::IsNullOrWhiteSpace($EgressBlockListPath)) {
        $egressRules = @(Get-EgressBlockRulesFromList -ListPath $EgressBlockListPath)
    }

    $reductionRows = @(Get-WS2ReEnrollmentPolicyRows)
    $TaskActions = @([pscustomobject]@{
        relative_path = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
        action = 'Disable'
        claim = 'C-0019'
    })
    # Apply: the owner verified this plan (hash, source image, index and registry
    # binding) before it created the working copy.
    $reviewedPlan = $Transaction['ReviewedPlan']

    $writeUtf8New = {
        param([string] $Path, [string] $Content)
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Content)
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) }
        finally { $stream.Dispose() }
    }

    # Defaults here matter: Get-OfflineFirewallRuleInventory and other readers invoke
    # these with two arguments, and a $null bound to the ValidateRange int parameter
    # fails inside the real (non-mocked) run. The defaults match the callees' own.
    $subKeyReader = { param($HiveName, $KeyPath, $MaximumSubKeys = 256) Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys }
    $keyReader = { param($HiveName, $KeyPath, $MaximumValues = 8192) Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues }

    $controlSet = Get-OfflineControlSet -HiveName $script:SystemHiveName

    $phaseExitCode = $ExitCode.Success
    $invObj = $null
    $invJson = ''
    $invHash = $null
    $inventory = $null
    if ($Phase -in @('Inventory', 'Plan', 'Apply')) {
        $inventory = [ordered]@{
            Enrollment = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader $subKeyReader)
            Autopilot = @(Get-OfflineAutopilotInventory -HiveName $script:SoftwareHiveName -SubKeyReader $subKeyReader -KeyReader $keyReader)
            MdmPolicyValues = @(Get-OfflineMdmPolicyValueInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader)
            EnrollmentDetection = @(Get-OfflineEnrollmentStateInventory -HiveName $script:SoftwareHiveName -SubKeyReader $subKeyReader -KeyReader $keyReader)
            AutopilotDiagnostics = @(Get-OfflineAutopilotDiagnosticsInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader -ImageRoot $ImageRoot)
            Hosts = @(Get-OfflineHostsFileInventory -ImageRoot $ImageRoot)
            LocalPolicyFiles = @(Get-OfflineGroupPolicyFileInventory -ImageRoot $ImageRoot)
            Certificates = if (-not $SkipCertificateInventory) { @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader $subKeyReader) } else { @() }
            ScheduledTasks = @(Get-OfflineScheduledTaskInventory -TaskRoot (Join-Path $ImageRoot 'Windows\System32\Tasks'))
            ProvisioningPackages = @(Get-OfflineProvisioningPackageInventory -ImageRoot $ImageRoot)
            Services = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader $subKeyReader -KeyReader $keyReader)
            RunKeys = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader)
            WinlogonPersistence = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader)
            AutoLogon = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader $keyReader)
            Lsa = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader $keyReader)
            PrintMonitors = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader $subKeyReader -KeyReader $keyReader)
            TimeProviders = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader $subKeyReader -KeyReader $keyReader)
            ProgramDataProvisioning = @(Get-OfflineProgramDataProvisioningInventory -ImageRoot $ImageRoot)
            TokenBroker = @(Get-OfflineTokenBrokerInventory -ImageRoot $ImageRoot)
            EventLogs = @(Get-OfflineEventLogInventory -ImageRoot $ImageRoot)
        }

        $invObj = [pscustomobject]$inventory
        $imageShape = Get-OfflineImageShapeClassification `
            -EnrollmentInventory @($inventory.Enrollment) `
            -ScheduledTaskInventory @($inventory.ScheduledTasks) `
            -ProvisioningPackageInventory @($inventory.ProvisioningPackages) `
            -ProgramDataProvisioningInventory @($inventory.ProgramDataProvisioning) `
            -TokenBrokerInventory @($inventory.TokenBroker) `
            -EventLogInventory @($inventory.EventLogs) `
            -SoftwareHiveName $script:SoftwareHiveName `
            -SystemHiveName $script:SystemHiveName `
            -ControlSet $controlSet `
            -SubKeyReader $subKeyReader
        $invObj | Add-Member -NotePropertyName 'ImageShape' -NotePropertyValue $imageShape -Force
        # Class sweep: every declared locator of the registry's classes, read-only.
        # It is part of the inventory, so the Plan/Apply hash covers it.
        $classRegistry = Read-ClassRegistrySnapshot
        $classProbes = Read-ClassProbeCatalog -Registry $classRegistry
        $sweepDism = $Transaction['DismQueries']
        $dismReader = {
            param([string[]] $Arguments)
            $listing = if ($sweepDism) { $sweepDism[$Arguments[0]] }
            if ($null -eq $listing -or -not $listing.Succeeded) { throw 'dism-failed' }
            $listing.Lines
        }
        $sweep = Invoke-OfflineClassSweep -Registry $classRegistry -Probes $classProbes -ImageRoot $ImageRoot `
            -SoftwareHiveName $script:SoftwareHiveName -SystemHiveName $script:SystemHiveName -ControlSet $controlSet `
            -SubKeyReader $subKeyReader -KeyReader $keyReader -DismReader $dismReader `
            -TargetId ('sha256:' + [string]$Transaction['SourceImageIdentity']['Sha256'] + '/index:' + [string]$Transaction['IndexIdentity']['Index']) `
            -ImageShape ([string]$imageShape.Shape) -SkipCertificates:$SkipCertificateInventory
        foreach ($part in @('Members', 'Relationships', 'Coverage', 'Summary', 'Termination')) {
            $invObj | Add-Member -NotePropertyName "Class$part" -NotePropertyValue $sweep.$part
        }
        # Mount paths and hive aliases change every run; record placeholders so
        # the Plan's inventory hash still matches at Apply.
        $invJson = ConvertTo-WS2PortableJson -Json ($invObj | ConvertTo-Json -Depth 8) -MountPath $ImageRoot -SystemHiveName $script:SystemHiveName -SoftwareHiveName $script:SoftwareHiveName
        $invHash = Get-Sha256StringHex -Text $invJson
    }

    # Live-hive checks for Apply: inventory digest and curated allowlist match.
    if ($Phase -eq 'Apply') {
        if ([string]$reviewedPlan.InventoryHash -ne [string]$invHash) {
            throw 'Offline WS2 Apply refused: current mounted-image inventory differs from the reviewed Plan. (PhaseGate)'
        }
        $expectedRows = @($reductionRows | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Path, $_.Name, $_.Data, $_.Claim } | Sort-Object)
        $plannedRows = @($reviewedPlan.ApplicableReEnrollmentReduction | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Path, $_.Name, $_.Data, $_.Claim } | Sort-Object)
        if ($plannedRows.Count -ne $expectedRows.Count -or [string]::Join("`n", $plannedRows) -cne [string]::Join("`n", $expectedRows)) {
            throw 'Offline WS2 Apply refused: reviewed policy rows do not match the current allowlisted reduction catalogue. (PhaseGate)'
        }
        $expectedTasks = @($TaskActions | ForEach-Object { '{0}|{1}' -f $_.relative_path, $_.action })
        $plannedTasks = @($reviewedPlan.TaskActions | ForEach-Object { '{0}|{1}' -f $_.relative_path, $_.action })
        if ([string]::Join("`n", $plannedTasks) -cne [string]::Join("`n", $expectedTasks)) {
            throw 'Offline WS2 Apply refused: reviewed task actions do not match the current allowlisted actions. (PhaseGate)'
        }
        # Egress rules come from the hash-verified plan. A list supplied at Apply
        # time must match the reviewed plan exactly; an absent list inherits the
        # plan's rules, and a plan without rules refuses a late list.
        $planEgress = @()
        if ($reviewedPlan.PSObject.Properties['EgressBlockRules'] -and $null -ne $reviewedPlan.EgressBlockRules) {
            $planEgress = @($reviewedPlan.EgressBlockRules)
        }
        $planEgressRules = @($planEgress | ForEach-Object {
            [ordered]@{
                id = [string]$_.id
                remote_addresses = @($_.remote_addresses | ForEach-Object { [string]$_ })
                evidence = [string]$_.evidence
                description = [string]$_.description
            }
        })
        if ($egressRules.Count -gt 0 -or $planEgressRules.Count -gt 0) {
            $suppliedKeys = @($egressRules | ForEach-Object { Get-EgressFirewallRuleKey -Rule $_ } | Sort-Object)
            $planKeys = @($planEgressRules | ForEach-Object { Get-EgressFirewallRuleKey -Rule $_ } | Sort-Object)
            if ($suppliedKeys.Count -gt 0 -and ($suppliedKeys.Count -ne $planKeys.Count -or [string]::Join("`n", $suppliedKeys) -cne [string]::Join("`n", $planKeys))) {
                throw 'Offline WS2 Apply refused: -EgressBlockListPath does not match the reviewed Plan EgressBlockRules. Re-run Plan with the intended list. (PhaseGate)'
            }
        }
    }

    $resolvedOutput = $null
    if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
        if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) { New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null }
        $resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
    }

    if ($Phase -eq 'Inventory' -or $Phase -eq 'Plan') {
        $counts = $sweep.Summary
        Write-Host "Class sweep: $($counts.RegisteredClasses) classes, $($counts.FullyEnumeratedClasses) enumerated, $($counts.PartiallyEnumeratedClasses) partial, $($counts.NotEnumerableClasses) not enumerable; $(@($sweep.Members).Count) member(s), $(@($sweep.Members | Where-Object { $_.AttributionStatus -ne 'unknown' }).Count) linked or possibly linked."
        Write-Host ("WS2 offline Inventory: enumerated $(@($inventory.Keys).Count) surfaces; image shape=$($imageShape.Shape) (signals=$($imageShape.SignalCount)); inventory SHA-256=$invHash. Read-only; no artifact was changed.")
        foreach ($surface in $inventory.Keys) { Write-Host ("  $surface : $(@($inventory[$surface]).Count) record(s) (metadata only)") }
        if ($resolvedOutput) {
            $invPath = Join-Path $resolvedOutput 'ws2-offline-inventory.json'
            $coveragePath = Join-Path $resolvedOutput 'ws2-class-coverage.json'
            $reportPath = Join-Path $resolvedOutput 'ws2-class-report.md'
            foreach ($path in @($invPath, $coveragePath, $reportPath)) {
                if (Test-Path -LiteralPath $path) { throw "Refusing to overwrite existing evidence file: '$path'. Choose a fresh -OutputDirectory. (InventoryFailed)" }
            }
            & $writeUtf8New $invPath $invJson
            Write-Host "Inventory written: $invPath (hash $invHash)"
            # The coverage table and readable report carry the observation time,
            # so they stay outside the hashed inventory.
            $observed = [System.DateTime]::UtcNow.ToString('o')
            $coverageRecords = @(foreach ($record in $sweep.Coverage) {
                    $copy = [ordered]@{}
                    foreach ($property in $record.PSObject.Properties) { $copy[$property.Name] = $property.Value }
                    $copy['ObservationTimeUtc'] = $observed
                    [pscustomobject]$copy
                })
            $coverageDocument = [ordered]@{
                schema = 'class-coverage/1'; ObservationTimeUtc = $observed; InventorySha256 = $invHash
                Termination = $sweep.Termination; Summary = $sweep.Summary; Records = $coverageRecords
            }
            & $writeUtf8New $coveragePath ((ConvertTo-Json -InputObject $coverageDocument -Depth 8) + "`n")
            & $writeUtf8New $reportPath (ConvertTo-ClassSweepReport -Sweep $sweep -InventorySha256 $invHash -ObservationTimeUtc $observed -TargetId $sweep.Coverage[0].TargetId -ImageShape ([string]$imageShape.Shape))
            Write-Host "Class coverage and report written: $coveragePath, $reportPath"
        }
    }
    $offlinePolicies = @()
    foreach ($row in $reductionRows) {
        $relPath = [string]$row.Path
        if ($relPath.StartsWith('HKLM:\SOFTWARE\', [System.StringComparison]::OrdinalIgnoreCase)) { $relPath = $relPath.Substring('HKLM:\SOFTWARE\'.Length) }
        elseif ($relPath.StartsWith('HKLM:\', [System.StringComparison]::OrdinalIgnoreCase)) { $relPath = $relPath.Substring('HKLM:\'.Length) }
        $offlinePolicies += @{ Hive = 'SOFTWARE'; Path = $relPath; Name = [string]$row.Name; Type = 'REG_DWORD'; Data = $row.Data; Category = 'AntiMDM'; OriginalLine = 0; CatalogueId = ('WS2-OFFLINE-' + [string]$row.Claim); Claims = @([string]$row.Claim) }
    }
    $planCore = $null
    if ($Phase -in @('Plan', 'Apply')) {
        # PlanCore (spec 14.4): the same image, inventory, configuration and
        # scope always give the same digest.
        $refusalClass = if ($Phase -eq 'Plan') { 'PlanFailed' } else { 'PhaseGate' }
        $registryBinding = Get-WS2PlanRegistryBinding
        $rules = @(if ($Phase -eq 'Plan') { $egressRules } else { $planEgressRules })
        $planBefore = Get-WS2PlanObservedBefore -Policies $offlinePolicies -EgressRules $rules -TaskActions $TaskActions -ImageRoot $ImageRoot -ControlSet $controlSet -KeyReader $keyReader
        $actions = @(New-WS2PlanActionSet -Policies $offlinePolicies -EgressRules $rules -TaskActions $TaskActions -Before $planBefore)
        try { $claimRevisions = @(Get-WS2ClaimRevisions -ClaimId @($actions | ForEach-Object { $_.ClaimIds }) -AsOfUtc ([System.DateTime]::UtcNow)) }
        catch { throw "Offline WS2 $Phase refused: $($_.Exception.Message) ($refusalClass)" }
        $coverageHash = Get-Sha256StringHex -Text (ConvertTo-WS2PortableJson -Json (ConvertTo-Json -InputObject @($sweep.Coverage) -Depth 8) -MountPath $ImageRoot -SystemHiveName $script:SystemHiveName -SoftwareHiveName $script:SoftwareHiveName)
        $planCore = New-WS2PlanCore -SourceSha256 ([string]$Transaction['SourceImageIdentity']['Sha256']) -Index ([int]$Transaction['IndexIdentity']['Index']) `
            -InventoryHash $invHash -CoverageHash $coverageHash -Binding $registryBinding -ProbeCatalogSha256 $classProbes.Sha256 -ClaimRevisions $claimRevisions -Actions $actions
        if ($Phase -eq 'Apply' -and (Get-WS2RecordDigest -Record $planCore) -cne [string]$reviewedPlan.PlanCoreDigest) {
            throw 'Offline WS2 Apply refused: the image, configuration or scope no longer matches the reviewed PlanCore. Run Plan again. (PhaseGate)'
        }
    }
    if ($Phase -eq 'Plan') {
        # Spec sections 8/13: bind the registry + coverage hashes into the plan
        # itself; a missing file refuses the Plan phase (PlanFailed) rather than
        # writing an unbound plan. (Slice CLASS-REGISTRY-PLANBIND-002.)
        $issuedAt = [System.DateTime]::UtcNow
        $plan = [pscustomobject]@{
            RunId = $script:RunId
            Phase = 'Plan'
            Target = 'mounted-image'
            SourceImageSha256 = [string]$Transaction['SourceImageIdentity']['Sha256']
            ImageIndex = [int]$Transaction['IndexIdentity']['Index']
            InventoryHash = if ($invHash) { $invHash } else { $null }
            ClassRegistryPath = $registryBinding.ClassRegistryPath
            ClassRegistrySha256 = $registryBinding.ClassRegistrySha256
            CoveragePath = $registryBinding.CoveragePath
            CoverageSha256 = $registryBinding.CoverageSha256
            FirmwareCataloguePath = $registryBinding.FirmwareCataloguePath
            FirmwareCatalogueSha256 = $registryBinding.FirmwareCatalogueSha256
            ProbeCatalogSha256 = $classProbes.Sha256
            ClassCoverageSha256 = Get-Sha256StringHex -Text (ConvertTo-Json -InputObject @($sweep.Coverage) -Depth 8)
            ApplicableReEnrollmentReduction = @($reductionRows | ForEach-Object { [pscustomobject]$_ })
            EgressBlockRules = @($egressRules | ForEach-Object { [pscustomobject]$_ })
            TaskActions = $TaskActions
            Note = 'Image-applicable config plan only; no live incident enrollment is selected or linked offline. Apply writes these sourced policy values; prohibited artifact deletion remains Blocked.'
            IssuedAtUtc = $issuedAt.ToString('o')
            ExpiresAtUtc = $issuedAt.AddDays($script:WS2PlanLifetimeDays).ToString('o')
            PlanCoreDigest = Get-WS2RecordDigest -Record $planCore
            PlanCore = $planCore
        }
        $planJson = $plan | ConvertTo-Json -Depth 12
        $planHash = Get-Sha256StringHex -Text $planJson
        Write-Host ("WS2 offline Plan: $($reductionRows.Count) sourced re-enrollment-reduction policy value(s) applicable to the mounted image; plan SHA-256=$planHash")
        Write-Host ("  PlanCore digest $($plan.PlanCoreDigest); $(@($planCore.Actions).Count) action(s); usable for Apply until $($plan.ExpiresAtUtc).")
        if ($resolvedOutput) {
            $planPathOut = Join-Path $resolvedOutput 'ws2-offline-plan.json'
            if (Test-Path -LiteralPath $planPathOut) { throw "Refusing to overwrite existing evidence file: '$planPathOut'. Choose a fresh -OutputDirectory. (PlanFailed)" }
            & $writeUtf8New $planPathOut $planJson
            Write-Host "Plan written: $planPathOut (hash $planHash)"
        }
    }

    if ($Phase -eq 'Apply') {
        $results = @()
        $wroteCount = 0
        foreach ($policy in $offlinePolicies) {
            $before = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
            $wrote = $false
            if ($PSCmdlet.ShouldProcess(($ImageRoot + '\Windows\System32\config\SOFTWARE'), ('Set {0}\{1} = {2}' -f $policy.Path, $policy.Name, $policy.Data))) {
                Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy -Confirm:$false
                $wrote = $true
                $wroteCount++
            }
            $after = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
            $results += [pscustomobject]@{ Path = ('HKLM:\' + $policy.Path); Name = $policy.Name; Data = $policy.Data; Wrote = $wrote; Before = $before.Actual; BeforeKind = [string]$before.ActualKind; After = $after.Actual; AfterKind = [string]$after.ActualKind; Passed = $after.Passed; Claim = $policy.Claims[0] }
        }
        Write-Host ("WS2 offline Apply: wrote $wroteCount of $($results.Count) sourced re-enrollment-reduction policy value(s) to the mounted SOFTWARE hive. No artifact was deleted.")
        foreach ($r in $results) { Write-Host ("  $($r.Path)\$($r.Name) = $($r.Data) (wrote=$($r.Wrote), passed=$($r.Passed))") }

        # Egress block rules from the hash-verified plan: snapshot the whole
        # FirewallRules key first, write each run-tagged v2.30 outbound block
        # value, then reread it. Byte presence only; enforcement stays R7.
        $egressApplyEntries = @()
        $egressPrestate = @()
        if ($planEgressRules.Count -gt 0) {
            $egressPrestate = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader $keyReader)
            foreach ($planRule in $planEgressRules) {
                $planValueName = Get-EgressFirewallValueName -Rule $planRule
                $planData = ConvertTo-EgressFirewallRuleString -Rule $planRule -RunId $script:RunId
                $planWrote = Add-OfflineEgressBlockRule -HiveName $script:SystemHiveName -ControlSet $controlSet -Rule $planRule -RunId $script:RunId -Confirm:$false
                $planCheck = Test-OfflineEgressBlockRule -HiveName $script:SystemHiveName -ControlSet $controlSet -ValueName $planValueName -ExpectedData $planData
                $egressApplyEntries += [pscustomobject]@{
                    id = [string]$planRule.id
                    value_name = $planValueName
                    addresses = @($planRule.remote_addresses)
                    wrote = [bool]$planWrote
                    passed = [bool]$planCheck.Passed
                    expected_string = $planData
                }
            }
            $egressApplyFailed = @($egressApplyEntries | Where-Object { -not $_.passed }).Count
            Write-Host ("WS2 offline Apply: " + $egressApplyEntries.Count + " egress block rule(s) written and reread ($egressApplyFailed failed); pre-write snapshot of " + @($egressPrestate).Count + " existing value(s) captured.")
        }

        # Automatic-Device-Join task disable from the reviewed plan (Tier A file
        # action; backup lands beside the plan/apply evidence).
        $taskApplyResult = $null
        if ($reviewedPlan.PSObject.Properties['TaskActions'] -and @($reviewedPlan.TaskActions).Count -gt 0) {
            $taskActionPlan = @($reviewedPlan.TaskActions)[0]
            $taskEvidenceDir = $resolvedOutput
            if ([string]::IsNullOrWhiteSpace($taskEvidenceDir)) { $taskEvidenceDir = Split-Path -Parent $PlanPath }
            $taskApplyResult = Disable-OfflineDeviceJoinTask -ImageRoot $ImageRoot -RunId $script:RunId -EvidenceDirectory $taskEvidenceDir -TaskRelativePath ([string]$taskActionPlan.relative_path) -Confirm:$false
            Write-Host ("WS2 offline Apply: Automatic-Device-Join task -> " + [string]$taskApplyResult.result + " (" + [string]$taskApplyResult.reason + ")")
        }

        # A failed readback or a refused task action means nothing is committed.
        $failedWrites = @($results | Where-Object { -not $_.Passed }).Count
        $failedEgress = @($egressApplyEntries | Where-Object { -not $_.passed }).Count
        $taskBlocked = $null -ne $taskApplyResult -and [string]$taskApplyResult.result -eq 'Blocked'
        if ($failedWrites -gt 0 -or $failedEgress -gt 0 -or $taskBlocked) { $phaseExitCode = $ExitCode.ApplyFailed }

        if ($resolvedOutput) {
            $applyPath = Join-Path $resolvedOutput 'ws2-offline-apply.json'
            if (Test-Path -LiteralPath $applyPath) { throw "Refusing to overwrite existing evidence file: '$applyPath'. Choose a fresh -OutputDirectory. (ApplyFailed)" }
            $applyPayload = [pscustomobject]@{
                policies = @($results)
                egress_block = @($egressApplyEntries)
                egress_prestate = @($egressPrestate)
                device_join_task = $taskApplyResult
            }
            & $writeUtf8New $applyPath ($applyPayload | ConvertTo-Json -Depth 8)
            Write-Host "Apply results written: $applyPath"
        }
    }

    if ($Phase -eq 'Verify') {
        $verify = @()
        foreach ($policy in $offlinePolicies) {
            $after = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
            $verify += [pscustomobject]@{ Path = ('HKLM:\' + $policy.Path); Name = $policy.Name; Expected = $policy.Data; Actual = $after.Actual; Passed = $after.Passed; Claim = $policy.Claims[0] }
        }
        $failed = @($verify | Where-Object { -not $_.Passed }).Count
        Write-Host ("WS2 offline Verify: $($verify.Count) value(s) reread from mounted image; $failed failed.")
        foreach ($v in $verify) { Write-Host ("  $($v.Path)\$($v.Name) expected=$($v.Expected) actual=$($v.Actual) passed=$($v.Passed)") }

        # Egress and task verification against the evidence Apply wrote into this
        # -OutputDirectory; run tags are normalized across separate invocations.
        $auxFailed = 0
        if ([string]::IsNullOrWhiteSpace($resolvedOutput)) {
            Write-Host 'WS2 offline Verify: egress/task verification not run (no -OutputDirectory supplied).'
        }
        else {
            $auxApplyPath = Join-Path $resolvedOutput 'ws2-offline-apply.json'
            if (Test-Path -LiteralPath $auxApplyPath -PathType Leaf) {
                $auxPayload = $null
                try { $auxPayload = Get-Content -LiteralPath $auxApplyPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
                catch { $auxPayload = $null }
                if ($null -eq $auxPayload) {
                    Write-Host 'WS2 offline Verify: egress/task verification not run (ws2-offline-apply.json could not be parsed).'
                }
                else {
                    $storedEgress = @()
                    if ($auxPayload.PSObject.Properties['egress_block']) { $storedEgress = @($auxPayload.egress_block) }
                    foreach ($storedRule in $storedEgress) {
                        $auxCheck = Test-OfflineEgressBlockRule -HiveName $script:SystemHiveName -ControlSet $controlSet -ValueName ([string]$storedRule.value_name) -ExpectedData ([string]$storedRule.expected_string) -NormalizeRunTag
                        if (-not $auxCheck.Passed) { $auxFailed++ }
                        Write-Host ("  egress " + [string]$storedRule.id + " (" + [string]$storedRule.value_name + ") passed=" + [bool]$auxCheck.Passed)
                    }
                    if ($storedEgress.Count -gt 0) {
                        Write-Host ("WS2 offline Verify: " + $storedEgress.Count + " egress block rule(s) reread with run tags normalized across invocations.")
                    }
                    if ($auxPayload.PSObject.Properties['device_join_task'] -and $null -ne $auxPayload.device_join_task) {
                        $storedTaskResult = [string]$auxPayload.device_join_task.result
                        $taskFileV = Join-Path $ImageRoot 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
                        $taskStateV = Get-OfflineTaskEnabledState -TaskFile $taskFileV
                        if ($storedTaskResult -eq 'AppliedOffline') {
                            if ($taskStateV -eq 'false') {
                                Write-Host '  task Automatic-Device-Join: disabled state confirmed in the image.'
                            }
                            else {
                                $auxFailed++
                                Write-Host ("  task Automatic-Device-Join: apply recorded AppliedOffline but state=" + $taskStateV)
                            }
                        }
                        elseif ($storedTaskResult -eq 'Blocked') {
                            $auxFailed++
                            Write-Host ("  task Automatic-Device-Join: apply recorded Blocked (" + [string]$auxPayload.device_join_task.reason + ")")
                        }
                        else {
                            Write-Host ("  task Automatic-Device-Join: apply result " + $storedTaskResult + "; state=" + $taskStateV)
                        }
                    }
                }
            }
            else {
                Write-Host 'WS2 offline Verify: egress/task verification not run (no ws2-offline-apply.json in this -OutputDirectory; Verify must reuse the Apply OutputDirectory).'
            }
        }
        $failed = $failed + $auxFailed
        if ($failed -gt 0) { $phaseExitCode = $ExitCode.VerifyUnresolved }
    }

    return $phaseExitCode
}

# ---------------------------------------------------------------------------
# WS2 image transaction (spec 3.4): this run owns the working copy, the mount,
# hive load/unload and commit or discard. Phases receive a handle.
# ---------------------------------------------------------------------------
function ConvertTo-WS2PortableJson {
    # Evidence records the image and hive roles, not this run's temporary mount
    # path and hive aliases, so the same image gives the same bytes and hash.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Json,
        [Parameter(Mandatory = $true)][string] $MountPath,
        [Parameter(Mandatory = $true)][string] $SystemHiveName,
        [Parameter(Mandatory = $true)][string] $SoftwareHiveName
    )
    $paths = @($MountPath.TrimEnd('\'))
    if (Test-Path -LiteralPath $MountPath) { $paths += (Get-Item -LiteralPath $MountPath -Force).FullName.TrimEnd('\') }
    $portable = $Json
    foreach ($path in @($paths | Select-Object -Unique)) {
        $encoded = ConvertTo-Json -InputObject ([string]$path) -Compress
        $portable = [regex]::Replace($portable, [regex]::Escape($encoded.Substring(1, $encoded.Length - 2)), '<image>', 'IgnoreCase')
    }
    return $portable.Replace($SystemHiveName, '<SYSTEM>').Replace($SoftwareHiveName, '<SOFTWARE>')
}

function Resolve-WS2WorkingCopyPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $SourcePath
    )
    $full = [System.IO.Path]::GetFullPath((Get-FileSystemProviderPath -Path $Path))
    if ([System.IO.Path]::GetExtension($full) -ine '.wim') { throw 'WorkingCopyPath must name a .wim output file. (ParamError)' }
    if ([string]::Equals($full, $SourcePath, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'WorkingCopyPath must differ from the source ImageFile. (ParamError)' }
    if (Test-Path -LiteralPath $full) { throw "WorkingCopyPath already exists: '$full'. The script never overwrites an existing destination. (ParamError)" }
    $parent = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw "WorkingCopyPath parent directory does not exist: '$parent'. (ParamError)" }
    Assert-NoReparsePointPath -Path $parent -Label 'WorkingCopyPath'
    return $full
}

function Read-WS2ReviewedPlan {
    # Pre-mount gate for Apply: refused before anything is copied or mounted.
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string] $PlanPath,
        [AllowEmptyString()][string] $PlanHash,
        [Parameter(Mandatory = $true)][string] $SourceSha256,
        [Parameter(Mandatory = $true)][int] $Index
    )
    if ([string]::IsNullOrWhiteSpace($PlanPath) -or [string]::IsNullOrWhiteSpace($PlanHash)) {
        throw 'Offline WS2 Apply requires both -PlanPath and -PlanHash from a reviewed Plan phase. (PhaseGate)'
    }
    if (-not (Test-Path -LiteralPath $PlanPath -PathType Leaf)) {
        throw "Offline WS2 Apply plan file not found: '$PlanPath'. (PhaseGate)"
    }
    $actualPlanHash = Get-Sha256FileHex -Path $PlanPath
    if ($actualPlanHash.ToLowerInvariant() -ne $PlanHash.ToLowerInvariant()) {
        throw "Offline WS2 Plan hash mismatch (expected $PlanHash, got $actualPlanHash). Refusing Apply. (PlanHashMismatch)"
    }
    try { $reviewedPlan = Get-Content -LiteralPath $PlanPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Offline WS2 Apply could not parse the hash-verified plan: $($_.Exception.Message) (PhaseGate)" }
    if ($reviewedPlan.Phase -ne 'Plan' -or $reviewedPlan.Target -ne 'mounted-image') {
        throw 'Offline WS2 Apply refused a plan with a wrong phase or target. (PhaseGate)'
    }
    $planSource = $reviewedPlan.PSObject.Properties['SourceImageSha256']
    $planIndex = $reviewedPlan.PSObject.Properties['ImageIndex']
    if ($null -eq $planSource -or $null -eq $planIndex -or [string]$planSource.Value -ne $SourceSha256 -or [string]$planIndex.Value -ne [string]$Index) {
        throw 'Offline WS2 Apply refused: the reviewed Plan was made from a different source image or index. (PhaseGate)'
    }
    # Spec section 8: refuse a plan whose component-class registry or coverage
    # binding is absent or stale. (Slice CLASS-REGISTRY-PLANBIND-002.)
    Assert-WS2PlanRegistryBinding -ReviewedPlan $reviewedPlan
    # Spec 14.4: the PlanCore is what gets approved.
    foreach ($field in @('RunId', 'IssuedAtUtc', 'PlanCore', 'PlanCoreDigest', 'ExpiresAtUtc')) {
        if ($null -eq $reviewedPlan.PSObject.Properties[$field]) { throw "Offline WS2 Apply refused: the reviewed Plan lacks $field; run Plan again with this build. (PhaseGate)" }
    }
    if ((Get-WS2RecordDigest -Record $reviewedPlan.PlanCore) -cne [string]$reviewedPlan.PlanCoreDigest) {
        throw 'Offline WS2 Apply refused: the reviewed PlanCore does not match its PlanCoreDigest. (PhaseGate)'
    }
    if ([string]$reviewedPlan.PlanCore.SourceIdentity -cne "sha256:$SourceSha256" -or [string]$reviewedPlan.PlanCore.IndexIdentity -ne [string]$Index) {
        throw 'Offline WS2 Apply refused: the reviewed PlanCore names a different source image or index. (PhaseGate)'
    }
    if ([System.DateTime]::UtcNow -ge (ConvertFrom-WS2UtcText -Text ([string]$reviewedPlan.ExpiresAtUtc))) {
        throw "Offline WS2 Apply refused: the reviewed Plan expired at $($reviewedPlan.ExpiresAtUtc); run Plan again. (PhaseGate)"
    }
    return $reviewedPlan
}

function Read-WS2TransactionRecord {
    # Verify and Rollback are bound to what a recorded Apply actually did.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $EvidenceDirectory)
    $recordPath = Join-Path $EvidenceDirectory 'ws2-offline-transaction.json'
    if (-not (Test-Path -LiteralPath $recordPath -PathType Leaf)) {
        throw "Offline WS2 requires ws2-offline-transaction.json from an Apply run in -OutputDirectory '$EvidenceDirectory'. (PhaseGate)"
    }
    try { $applied = Get-Content -LiteralPath $recordPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Offline WS2 transaction record is unreadable: $($_.Exception.Message) (PhaseGate)" }
    foreach ($name in @('disposition', 'source_image_sha256', 'committed_image_sha256', 'image_index')) {
        if ($null -eq $applied.PSObject.Properties[$name]) { throw "Offline WS2 transaction record lacks '$name'. (PhaseGate)" }
    }
    return $applied
}

function Assert-WS2TransactionHandle {
    # ARCH-03: mandatory handle fields for the current stage.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Transaction,
        [Parameter(Mandatory = $true)][string] $Phase
    )
    $required = @('TransactionId', 'OwningRunId', 'MountIdentity', 'MountPath', 'SourceImageIdentity', 'WorkingImageIdentity', 'IndexIdentity', 'HiveRecords', 'TransactionState', 'LifecycleStage')
    if ($Phase -in @('Apply', 'Verify')) { $required += 'EvidenceDirectory' }
    if ($Phase -eq 'Apply') { $required += @('PlanIdentity', 'ReviewedPlan', 'AuthorizationReference') }
    $missing = @($required | Where-Object { -not $Transaction.Contains($_) -or [string]::IsNullOrWhiteSpace([string]$Transaction[$_]) })
    if ($missing.Count -gt 0) { throw "Offline WS2 $Phase refused: the transaction handle lacks $($missing -join ', '). (PhaseGate)" }
    if ([string]$Transaction['TransactionState'] -ne 'HivesLoaded' -or [string]$Transaction['LifecycleStage'] -ne $Phase) {
        throw "Offline WS2 $Phase refused: the transaction is not ready for this phase. (PhaseGate)"
    }
    foreach ($hiveId in @('SYSTEM', 'SOFTWARE')) {
        if (@($Transaction['HiveRecords'] | Where-Object { $_.HiveId -eq $hiveId -and $_.LoadStatus -eq 'Loaded' }).Count -ne 1) {
            throw "Offline WS2 $Phase refused: the handle has no loaded $hiveId hive. (PhaseGate)"
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path ([string]$Transaction['MountPath']) 'Windows\System32\config\SYSTEM') -PathType Leaf)) {
        throw "Offline WS2 $Phase refused: the handle's mount path holds no Windows image. (PhaseGate)"
    }
}

function Assert-WS2MountDirectory {
    # DISM needs an empty, ordinary directory; a filesystem root is never one.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)
    if ([string]::Equals($Path, [System.IO.Path]::GetPathRoot($Path).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as MountDir. (ParamError)' }
    Assert-NoReparsePointPath -Path $Path -Label 'MountDir'
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'MountDir must be a normal directory, not a file or reparse point. (ParamError)' }
        if (@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count -gt 0) { throw "MountDir '$Path' is not empty (DISM requires an empty mount directory). (ParamError)" }
    }
}

function Invoke-WS2ImageTransaction {
    # Returns the documented WS2 exit code. Native tool output goes to the host so
    # it never becomes part of the return value.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary] $BoundParameters)

    $request = @{ ImageFile = ''; Index = 0; WorkingCopyPath = ''; MountDir = ''; ReferenceSha256 = ''; Discard = $false }
    $phaseParameters = @{}
    foreach ($key in @($BoundParameters.Keys)) {
        if ($request.ContainsKey($key)) { $request[$key] = $BoundParameters[$key] }
        else { $phaseParameters[$key] = $BoundParameters[$key] }
    }
    $phase = [string]$phaseParameters['Phase']
    $evidenceDirectory = [string]$phaseParameters['OutputDirectory']

    try { Assert-Administrator }
    catch { throw 'Offline WS2 requires an elevated PowerShell session (Run as administrator). (NotElevated)' }
    Assert-WindowsHost
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) {
        throw 'Run in 64-bit Windows PowerShell 5.1 Desktop.'
    }
    Assert-NotWs1Parameters -BoundParameters $phaseParameters
    foreach ($outputKey in @('OutputDirectory', 'PlanPath', 'LogPath')) {
        if ($phaseParameters.ContainsKey($outputKey)) { Assert-NotMountedImagePath -Path ([string]$phaseParameters[$outputKey]) }
    }
    $source = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Get-FileSystemProviderPath -Path ([string]$request['ImageFile'])) -ErrorAction Stop).ProviderPath)
    if ([System.IO.Path]::GetExtension($source) -ine '.wim') { throw 'Offline WS2 services .wim files only; export ESD or split images first. (ParamError)' }
    $index = [int]$request['Index']
    if ($index -lt 1) { throw 'Offline WS2 requires -Index 1 or higher. (ParamError)' }
    $egressRules = @()
    if (-not [string]::IsNullOrWhiteSpace([string]$phaseParameters['EgressBlockListPath'])) {
        $egressRules = @(Get-EgressBlockRulesFromList -ListPath ([string]$phaseParameters['EgressBlockListPath']))
    }
    $working = ''
    if (-not [string]::IsNullOrWhiteSpace([string]$request['WorkingCopyPath'])) {
        $working = Resolve-WS2WorkingCopyPath -Path ([string]$request['WorkingCopyPath']) -SourcePath $source
    }
    $commits = $phase -eq 'Apply' -and -not [bool]$request['Discard']
    $disposition = if ($commits) { 'commit' } else { 'discard' }
    $suppliedMount = [string]$request['MountDir']
    # GetFullPath expands 8.3 segments (common in %TEMP%): DISM lists long paths.
    $mountPath = if ($suppliedMount) { [System.IO.Path]::GetFullPath((Get-FileSystemProviderPath -Path $suppliedMount)).TrimEnd('\') } else { [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))) }
    if ($suppliedMount) { Assert-WS2MountDirectory -Path $mountPath }

    if ($WhatIfPreference) {
        Show-IrWarning
        Write-Host "WS2 offline preview: phase=$phase; source='$source' index=$index; would copy it to a new -WorkingCopyPath, mount the copy, load its hives under temporary aliases, run the $phase phase and $disposition. No hives loaded, no writes performed."
        if ($egressRules.Count -gt 0) {
            Write-Host ("WS2 offline preview: " + $egressRules.Count + " egress block rule(s) parsed from the supplied list; Apply would write them as outbound FirewallRules values after the reviewed plan binds them.")
        }
        else {
            Write-Host 'WS2 offline preview: no egress block list supplied; zero firewall rules would be written.'
        }
        return 0
    }

    $sourceSha = Get-ServicerFileHash -Path $source
    if (-not [string]::IsNullOrEmpty([string]$request['ReferenceSha256']) -and $sourceSha -ine [string]$request['ReferenceSha256']) {
        throw "Source SHA-256 ($sourceSha) does not match -ReferenceSha256. (ParamError)"
    }
    if ($phase -in @('Apply', 'Verify', 'Rollback') -and [string]::IsNullOrWhiteSpace($evidenceDirectory)) {
        throw "Offline WS2 $phase requires -OutputDirectory (the Apply evidence directory). (PhaseGate)"
    }
    if ($phase -in @('Verify', 'Rollback')) {
        $applied = Read-WS2TransactionRecord -EvidenceDirectory $evidenceDirectory
        if ($phase -eq 'Verify' -and ([string]$applied.disposition -ne 'Committed' -or [string]$applied.committed_image_sha256 -ne $sourceSha -or [string]$applied.image_index -ne [string]$index)) {
            throw 'Offline WS2 Verify refused: -ImageFile/-Index is not the image the recorded Apply committed. (PhaseGate)'
        }
        if ($phase -eq 'Rollback' -and ([string]$applied.source_image_sha256 -ne $sourceSha -or [string]$applied.image_index -ne [string]$index)) {
            throw 'Offline WS2 Rollback refused: -ImageFile/-Index is not the source of the recorded Apply, or it has changed. (PhaseGate)'
        }
    }
    if ($phase -eq 'Rollback') {
        Show-IrWarning
        Write-Host "WS2 offline Rollback: offline policy writes live only in the mounted image of a committed working copy. The recorded source image is unchanged (SHA-256 $sourceSha). Rollback = use that source, or restore the verified working copy you made from it, and discard the serviced copy. No live endpoint artifact is rolled back, and server-side enrollment cannot be recreated locally. Nothing is mounted or modified."
        Write-Host 'Undoing single changes inside the committed copy is a manual step. Egress block values roll back by deleting the value names recorded under egress_block in ws2-offline-apply.json (pre-write state under egress_prestate); the Automatic-Device-Join task rolls back from the Automatic-Device-Join.xml.bak-<hash> copy beside the Apply evidence.'
        return 0
    }

    if ([string]::IsNullOrEmpty($working)) {
        throw 'Offline WS2 requires -WorkingCopyPath: a new .wim that the run copies, mounts and services; the source is never mounted. (ParamError)'
    }
    $reviewedPlan = $null
    $approval = $null
    $authorization = $null
    $approvalPath = ''
    $planFile = ''
    $consumption = @()
    if ($phase -eq 'Apply') {
        if (-not $phaseParameters['AuthorizeOfflineApply'] -or -not $phaseParameters['AuthorizeOfflinePolicyWrite']) {
            throw 'Offline WS2 Apply refused: -AuthorizeOfflineApply and -AuthorizeOfflinePolicyWrite are both required. (PhaseGate)'
        }
        $gate = Get-WS2OfflineRiskGateSummary -OfflineRecoverySourceAvailable:([bool]$phaseParameters['OfflineRecoverySourceAvailable']) `
            -RiskGateOverride:([bool]$phaseParameters['RiskGateOverride']) -RiskGateOverrideReason ([string]$phaseParameters['RiskGateOverrideReason']) -Enforce
        $reviewedPlan = Read-WS2ReviewedPlan -PlanPath ([string]$phaseParameters['PlanPath']) -PlanHash ([string]$phaseParameters['PlanHash']) -SourceSha256 $sourceSha -Index $index
        # Spec 14.4-14.6: the approval is derived from the switches and checked
        # before anything is copied; a used authorization is refused here.
        $planFile = Get-FileSystemProviderPath -Path ([string]$phaseParameters['PlanPath'])
        $consumption = @(Get-WS2ConsumptionRecordPath -ReviewedPlan $reviewedPlan -PlanFile $planFile)
        $planSha = Get-Sha256FileHex -Path $planFile
        $configuration = Get-WS2ConfigurationDigest
        $approval = New-WS2ApprovedPlanEnvelope -ReviewedPlan $reviewedPlan -PlanSha256 $planSha -ConfigurationDigest $configuration -Gate $gate -Discard:([bool]$request['Discard']) -IssuedAtUtc ([System.DateTime]::UtcNow)
        $authorization = Assert-WS2ApprovedPlanEnvelope -Envelope $approval -PlanSha256 $planSha -ConfigurationDigest $configuration -NowUtc ([System.DateTime]::UtcNow) -ConsumptionPath $consumption
    }
    # Refuse an evidence collision before anything is copied or committed.
    if (-not [string]::IsNullOrWhiteSpace($evidenceDirectory)) {
        $evidenceNames = @{ Inventory = @('ws2-offline-inventory.json', 'ws2-class-coverage.json', 'ws2-class-report.md'); Plan = @('ws2-offline-inventory.json', 'ws2-offline-plan.json', 'ws2-class-coverage.json', 'ws2-class-report.md'); Apply = @('ws2-offline-approval.json', 'ws2-offline-apply.json', 'ws2-offline-transaction.json'); Verify = @() }
        $marker = @{ Inventory = 'InventoryFailed'; Plan = 'PlanFailed'; Apply = 'ApplyFailed'; Verify = 'PhaseGate' }[$phase]
        foreach ($name in $evidenceNames[$phase]) {
            $existing = Join-Path $evidenceDirectory $name
            if (Test-Path -LiteralPath $existing) { throw "Refusing to overwrite existing evidence file: '$existing'. Choose a fresh -OutputDirectory. ($marker)" }
        }
    }

    Assert-WS2MountDirectory -Path $mountPath
    if ((Get-DismMountedImageInfoText).IndexOf($mountPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "MountDir '$mountPath' is already listed by DISM as mounted. Inspect and recover that mount first. (ParamError)"
    }
    $volume = New-Object -TypeName System.IO.DriveInfo -ArgumentList ([System.IO.Path]::GetPathRoot($working))
    $sourceBytes = (Get-Item -LiteralPath $source -Force -ErrorAction Stop).Length
    if (-not $volume.IsReady -or $volume.AvailableFreeSpace -lt $sourceBytes) { throw "Not enough free space for the working copy: need $sourceBytes bytes. (ParamError)" }
    $null = Resolve-ImageIndex -WimPath $source -RequestedIndex $index

    if (-not $PSCmdlet.ShouldProcess("source '$source' (index $index) -> working copy '$working'", "WS2 $phase on a mounted copy, then $disposition")) {
        Write-Host 'Operation declined; nothing was written.'
        return 0
    }
    # One approval covers the transaction; cleanup must never prompt.
    $ConfirmPreference = 'None'
    if (-not [string]::IsNullOrWhiteSpace([string]$phaseParameters['LogPath'])) {
        $logFull = Get-FileSystemProviderPath -Path ([string]$phaseParameters['LogPath'])
        if (Test-Path -LiteralPath $logFull) { throw "LogPath already exists: '$logFull'. Choose a new log file. (ParamError)" }
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $logFull) -PathType Container)) { throw "Log directory does not exist for '$logFull'. (ParamError)" }
        [System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read).Dispose()
        $script:LogPathResolved = $logFull
        Write-StatusLog 'Log started.'
    }

    $runId = New-HardeningRunId
    $script:ServicingJournal = New-ServicingJournal -Path ($working + '.TRANSACTIONS.jsonl') -TransactionId ('TX-' + $runId) -OwningRunId $runId -SourcePath $source -SourceSha256 $sourceSha -WorkingCopyPath $working -Index $index -Confirm:$false
    $mountAttempted = $false
    $mounted = $false
    $mountCreated = $false
    $unmountAttempted = $false
    $mountResidue = $false
    $committed = $false
    $phaseExit = 1
    try {
        if ($phase -eq 'Apply') {
            if (-not (Test-Path -LiteralPath $evidenceDirectory -PathType Container)) { New-Item -ItemType Directory -Path $evidenceDirectory -Force -ErrorAction Stop | Out-Null }
            $approvalPath = Write-NewReportFile -Path (Join-Path $evidenceDirectory 'ws2-offline-approval.json') -Json ($approval | ConvertTo-Json -Depth 12)
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'RecordApproval' -RecordType 'PostconditionVerified' -Observed 'ApprovalRecorded' -Resources @($approvalPath) -Detail @{ AuthorizationId = [string]$authorization.AuthorizationId; PlanCoreDigest = [string]$approval.PlanCoreDigest } -Required
        }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CopyWorkingImage' -RecordType 'IntentRecorded' -Intended 'WorkingCopyVerified' -Resources @($working) -Required
        [System.IO.File]::Copy($source, $working, $false)
        $workingSha = Get-ServicerFileHash -Path $working
        if ($workingSha -cne $sourceSha) { throw "Working-copy SHA-256 mismatch for '$working'. Do not mount or use this copy." }
        $script:ServicingJournal['WorkingCopy']['sha256'] = $workingSha
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CopyWorkingImage' -RecordType 'PostconditionVerified' -Observed 'WorkingCopyVerified'

        if (-not (Test-Path -LiteralPath $mountPath)) {
            [System.IO.Directory]::CreateDirectory($mountPath) | Out-Null
            $mountCreated = $true
        }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'IntentRecorded' -Intended 'Mounted' -Resources @($mountPath) -Detail @{ MountIdentity = "$mountPath#$index"; MountPath = $mountPath; CleanupContract = $script:MountCleanupContract } -Required
        $mountAttempted = $true
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'ExecutionStarted' -Resources @($mountPath)
        Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Mount-Image', "/ImageFile:`"$working`"", "/Index:$index", "/MountDir:`"$mountPath`"", '/Optimize', '/CheckIntegrity') -Description 'DISM /Mount-Image' | Out-Host
        $mounted = $true
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'OutcomeObserved' -Observed 'Mounted' -Resources @($mountPath)

        Assert-NoImageLinkPath -ImageRoot $mountPath -RelativePath 'Windows\System32\config\SYSTEM'
        Assert-NoImageLinkPath -ImageRoot $mountPath -RelativePath 'Windows\System32\config\SOFTWARE'
        # DISM listings for the class sweep come before the hive loads: DISM loads
        # the image hives itself.
        $dismQueries = @{}
        if ($phase -in @('Inventory', 'Plan', 'Apply')) { $dismQueries = Get-WS2ImageDismQuery -MountPath $mountPath }
        $systemHiveFile = Join-Path $mountPath 'Windows\System32\config\SYSTEM'
        $softwareHiveFile = Join-Path $mountPath 'Windows\System32\config\SOFTWARE'
        if (-not (Test-Path -LiteralPath $systemHiveFile -PathType Leaf) -or -not (Test-Path -LiteralPath $softwareHiveFile -PathType Leaf)) {
            throw "The mounted image has no SYSTEM and SOFTWARE hives. The index is not a Windows OS image. (ParamError)"
        }
        Mount-OfflineHive -HiveName $script:SystemHiveName -HiveFile $systemHiveFile -Confirm:$false | Out-Host
        Mount-OfflineHive -HiveName $script:SoftwareHiveName -HiveFile $softwareHiveFile -Confirm:$false | Out-Host

        $registryHash = $null
        $catalogueHash = $null
        $firmwareHash = $null
        try {
            $binding = Get-WS2PlanRegistryBinding
            $catalogueHash = $binding.CatalogueSha256
            $registryHash = $binding.ClassRegistrySha256
            $firmwareHash = $binding.FirmwareCatalogueSha256
        }
        catch { Write-StatusLog "Registry binding unavailable for the handle: $($_.Exception.Message)" -Level Warning }
        $handle = [ordered]@{
            TransactionId          = 'TX-' + $runId
            OwningRunId            = $runId
            MountIdentity          = "$mountPath#$index"
            MountPath              = $mountPath
            SourceImageIdentity    = @{ Path = $source; Sha256 = $sourceSha }
            WorkingImageIdentity   = @{ Path = $working; Sha256 = $workingSha }
            IndexIdentity          = @{ Index = $index }
            ImageMetadata          = $null
            HiveRecords            = @(
                @{ HiveId = 'SYSTEM'; OriginalPath = $systemHiveFile; TemporaryName = $script:SystemHiveName; LoadStatus = 'Loaded' }
                @{ HiveId = 'SOFTWARE'; OriginalPath = $softwareHiveFile; TemporaryName = $script:SoftwareHiveName; LoadStatus = 'Loaded' }
            )
            EvidenceDirectory      = $evidenceDirectory
            RegistryHash           = $registryHash
            CatalogueHash          = $catalogueHash
            FirmwareCatalogueHash  = $firmwareHash
            AuthorizationReference = if ($phase -eq 'Apply') { [string]$authorization.AuthorizationId } else { $null }
            ApprovalPath           = $approvalPath
            TransactionState       = 'HivesLoaded'
            LifecycleStage         = $phase
            PlanIdentity           = [string]$phaseParameters['PlanHash']
            ReviewedPlan           = $reviewedPlan
            DismQueries            = $dismQueries
        }
        $phaseOutput = @(Invoke-WS2OfflineRemediation -BoundParameters $phaseParameters -Transaction $handle @phaseParameters)
        if ($phaseOutput.Count -gt 1) { $phaseOutput[0..($phaseOutput.Count - 2)] | Out-Host }
        $phaseExit = [int]$phaseOutput[-1]

        Dismount-OfflineHive -HiveName $script:SoftwareHiveName -Confirm:$false | Out-Host
        Dismount-OfflineHive -HiveName $script:SystemHiveName -Confirm:$false | Out-Host

        if ($commits -and $phaseExit -eq 0) {
            # Revalidate the authority immediately before the only persistent step.
            $null = Assert-WS2ApprovedPlanEnvelope -Envelope $approval -PlanSha256 (Get-Sha256FileHex -Path $planFile) -ConfigurationDigest (Get-WS2ConfigurationDigest) -NowUtc ([System.DateTime]::UtcNow) -ConsumptionPath $consumption
            Write-WS2AuthorizationConsumption -Path $consumption -Record ([ordered]@{ AuthorizationId = [string]$authorization.AuthorizationId; PlanSha256 = [string]$approval.PlanSha256; TransactionId = 'TX-' + $runId; WorkingCopyPath = $working; ConsumedAtUtc = [System.DateTime]::UtcNow.ToString('o') })
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'IntentRecorded' -Intended 'Committed' -Resources @($working) -Required
            $unmountAttempted = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'ExecutionStarted' -Resources @($working)
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$mountPath`"", '/Commit', '/CheckIntegrity') -Description 'DISM /Unmount-Image /Commit' | Out-Host
            $mounted = $false
            $committed = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'OutcomeObserved' -Observed 'Committed' -Resources @($working)
        }
        else {
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'IntentRecorded' -Intended 'Discarded' -Resources @($mountPath)
            $unmountAttempted = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'ExecutionStarted' -Resources @($mountPath)
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$mountPath`"", '/Discard') -Description 'DISM /Unmount-Image /Discard' | Out-Host
            $mounted = $false
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'OutcomeObserved' -Observed 'Discarded'
        }
        if ((Get-DismMountedImageInfoText).IndexOf($mountPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $mountResidue = $true
            throw "DISM still lists '$mountPath' after unmount; preserving it for manual recovery."
        }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'UnmountImage' -RecordType 'PostconditionVerified' -Observed 'MountReleased' -Resources @($mountPath)

        $finalSha = Get-ServicerFileHash -Path $working
        $finalState = if ($committed) { 'Committed' } else { 'Discarded' }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'Transaction' -RecordType 'OutcomeCommitted' -Observed $finalState -Resources @($finalSha)
        if ($phase -eq 'Apply') {
            $applyRecord = [ordered]@{
                schema                 = 'ws2-offline-transaction/1'
                transaction_id         = 'TX-' + $runId
                disposition            = $finalState
                source_image_sha256    = $sourceSha
                image_index            = $index
                plan_sha256            = [string]$phaseParameters['PlanHash']
                plan_core_digest       = [string]$approval.PlanCoreDigest
                authorization_id       = [string]$authorization.AuthorizationId
                approval_path          = $approvalPath
                committed_image_path   = if ($committed) { $working } else { $null }
                committed_image_sha256 = if ($committed) { $finalSha } else { $null }
                journal_path           = $script:ServicingJournal['Path']
            }
            $recordPath = Join-Path $evidenceDirectory 'ws2-offline-transaction.json'
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'PublishTransactionRecord' -RecordType 'IntentRecorded' -Intended 'Published' -Resources @($recordPath)
            try { $null = Write-NewReportFile -Path $recordPath -Json ($applyRecord | ConvertTo-Json -Depth 4) }
            catch {
                Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'PublishTransactionRecord' -RecordType 'OutcomeObserved' -Observed 'PublicationFailed' -Resources @($recordPath)
                $reason = $_.Exception.Message -replace '\s*\(ParamError\)', ''
                throw "Offline WS2 Apply: the working copy '$working' was $($finalState.ToUpperInvariant()) (SHA-256 $finalSha), but its transaction record was not written: $reason Keep the journal '$($script:ServicingJournal['Path'])'; Verify and Rollback cannot be bound to this run. (ApplyFailed)"
            }
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'PublishTransactionRecord' -RecordType 'PostconditionVerified' -Observed 'Published' -Resources @($recordPath)
        }
        Write-Host "WS2 offline ${phase}: $finalState working copy '$working' (SHA-256 $finalSha). Journal: $($script:ServicingJournal['Path'])"
    }
    finally {
        if ($script:SystemHiveLoaded) {
            try { Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing -Confirm:$false | Out-Host }
            catch { Write-StatusLog "Cleanup warning (offline SYSTEM hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:SoftwareHiveLoaded) {
            try { Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing -Confirm:$false | Out-Host }
            catch { Write-StatusLog "Cleanup warning (offline SOFTWARE hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($mountAttempted -and -not $mounted -and -not $unmountAttempted) {
            # A failed or interrupted DISM call may still leave the image mounted.
            try { $mounted = (Get-DismMountedImageInfoText).IndexOf($mountPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
            catch { Write-StatusLog "Cleanup warning: mount state unknown: $($_.Exception.Message)" -Level Warning }
        }
        if ($mounted) {
            if ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded) {
                Write-StatusLog "Cleanup: a hive is still loaded; leaving '$mountPath' mounted for manual recovery." -Level Warning
            }
            elseif ($unmountAttempted) {
                Write-StatusLog "Cleanup: DISM commit or discard did not complete; the image state is uncertain. Inspect DISM /Get-MountedImageInfo for '$mountPath'; do not use the working copy until it is recovered." -Level Warning
            }
            else {
                try {
                    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'IntentRecorded' -Intended 'Discarded' -Resources @($mountPath)
                    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'ExecutionStarted' -Resources @($mountPath)
                    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$mountPath`"", '/Discard') -Description 'DISM /Unmount-Image /Discard (cleanup)' | Out-Host
                    $mounted = $false
                    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'OutcomeObserved' -Observed 'Discarded'
                }
                catch { Write-StatusLog "Cleanup warning: discard failed; inspect DISM /Get-MountedImageInfo for '$mountPath': $($_.Exception.Message)" -Level Warning }
            }
        }
        if ($mountCreated -and -not $mounted -and -not $mountResidue -and (Test-Path -LiteralPath $mountPath)) {
            try { [System.IO.Directory]::Delete($mountPath, $false) }
            catch { Write-StatusLog "Cleanup warning: could not remove mount dir '$mountPath': $($_.Exception.Message)" -Level Warning }
        }
        $script:ServicingJournal = $null
    }
    return $phaseExit
}

# OOBE unattend answers (opt-in -SetOobeUnattendAnswers; 21st increment). Evidence:
# Microsoft Learn ADK unattend OOBE documentation (SOURCED, claim C-0028): the
# oobeSystem pass Microsoft-Windows-Shell-Setup\OOBE element documents
# HideEULAPage, HideOEMRegistrationScreen, HideOnlineAccountScreens,
# HideWirelessSetupInOOBE (boolean) and ProtectYourPC (hides the
# Help-protect-your-computer page; the documented example uses 3).
# HideLocalAccountScreen is documented Server-only on the same page and is
# deliberately NOT written. The answer file is created when absent; an existing
# file is merged only after parse/namespace/root validation, only with MISSING
# children (existing values are never overwritten), and the original bytes are
# backed up as unattend.xml.bak.<sha12> first. Readback hash-verifies the
# written bytes; it proves file content only, not OOBE runtime behaviour (R7).
function Add-OfflineOobeUnattendAnswers {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $WindowsDir,
        [Parameter(Mandatory = $true)][string] $RunId,
        [AllowNull()][string] $EvidenceDirectory
    )
    $nsUnattend = 'urn:schemas-microsoft-com:unattend'
    $nsWcm = 'http://schemas.microsoft.com/WMIConfig/2002/State'
    $nsXsi = 'http://www.w3.org/2001/XMLSchema-instance'
    $nsXmlns = 'http://www.w3.org/2000/xmlns/'
    $pantherDir = Join-Path $WindowsDir 'Panther'
    $unattendPath = Join-Path $pantherDir 'unattend.xml'
    $result = [ordered]@{
        action = 'oobe-unattend-answers'
        claim = 'C-0028'
        run_id = $RunId
        path = $unattendPath
        result = ''
        reason = ''
        added = @()
        before_sha256 = $null
        after_sha256 = $null
        backup_path = $null
        passed = $null
    }
    try { Assert-NoImageLinkPath -ImageRoot (Split-Path -Parent $WindowsDir) -RelativePath (Join-Path (Split-Path -Leaf $WindowsDir) 'Panther\unattend.xml') }
    catch {
        $result['result'] = 'Blocked'
        $result['reason'] = $_.Exception.Message
        return [pscustomobject]$result
    }
    $desired = [ordered]@{
        HideEULAPage = 'true'
        HideOEMRegistrationScreen = 'true'
        HideOnlineAccountScreens = 'true'
        HideWirelessSetupInOOBE = 'true'
        ProtectYourPC = '3'
    }
    $serialize = {
        param($doc)
        $declNode = $doc.FirstChild
        if ($null -ne $declNode -and $declNode.NodeType -eq [System.Xml.XmlNodeType]::XmlDeclaration) {
            ([System.Xml.XmlDeclaration]$declNode).Encoding = 'utf-8'
        }
        $ms = New-Object System.IO.MemoryStream
        $writerSettings = New-Object System.Xml.XmlWriterSettings
        $writerSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
        $writerSettings.Indent = $true
        $writerSettings.NewLineChars = "`r`n"
        $writer = [System.Xml.XmlWriter]::Create($ms, $writerSettings)
        $doc.Save($writer)
        $writer.Flush()
        $writer.Dispose()
        $bytes = $ms.ToArray()
        $ms.Dispose()
        return $bytes
    }
    $buildFresh = {
        $text = '<unattend xmlns="' + $nsUnattend + '">' +
            '<settings pass="oobeSystem">' +
            '<component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="' + $nsWcm + '" xmlns:xsi="' + $nsXsi + '">' +
            '<OOBE>' +
            '<HideEULAPage>true</HideEULAPage>' +
            '<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>' +
            '<HideOnlineAccountScreens>true</HideOnlineAccountScreens>' +
            '<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>' +
            '<ProtectYourPC>3</ProtectYourPC>' +
            '</OOBE>' +
            '</component>' +
            '</settings>' +
            '</unattend>'
        $fresh = New-Object System.Xml.XmlDocument
        $fresh.LoadXml($text)
        return $fresh
    }
    if (-not (Test-Path -LiteralPath $pantherDir -PathType Container)) {
        if ($WhatIfPreference) {
            $result['result'] = 'Planned'
            $result['reason'] = 'WhatIf preview; Panther directory and answer file not created.'
            return [pscustomobject]$result
        }
        New-Item -ItemType Directory -Path $pantherDir -Force | Out-Null
    }
    if (Test-Path -LiteralPath $unattendPath -PathType Leaf) {
        $oldBytes = [System.IO.File]::ReadAllBytes($unattendPath)
        $oldSha = Get-Sha256FileHex -Path $unattendPath
        $result['before_sha256'] = $oldSha
        try {
            $answerText = [System.IO.File]::ReadAllText($unattendPath)
            $doc = New-Object System.Xml.XmlDocument
            $doc.PreserveWhitespace = $false
            $doc.LoadXml($answerText)
        }
        catch {
            $result['result'] = 'Blocked'
            $result['reason'] = 'existing answer file could not be parsed as XML; merge refused: ' + $_.Exception.Message
            return [pscustomobject]$result
        }
        if ($doc.DocumentElement.LocalName -ne 'unattend' -or $doc.DocumentElement.NamespaceURI -ne $nsUnattend) {
            $result['result'] = 'Blocked'
            $result['reason'] = 'existing answer file root is not {urn:schemas-microsoft-com:unattend}unattend; merge refused'
            return [pscustomobject]$result
        }
        $nsMgr = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
        $nsMgr.AddNamespace('u', $nsUnattend)
        $settings = $doc.SelectSingleNode('/u:unattend/u:settings[@pass="oobeSystem"]', $nsMgr)
        $component = $null
        $oobe = $null
        if ($null -ne $settings) {
            $component = $settings.SelectSingleNode('u:component[@name="Microsoft-Windows-Shell-Setup"]', $nsMgr)
        }
        if ($null -ne $component) {
            foreach ($child in $component.ChildNodes) {
                if ($child.NodeType -eq [System.Xml.XmlNodeType]::Element -and $child.LocalName -ne 'OOBE') {
                    $result['result'] = 'Blocked'
                    $result['reason'] = 'existing oobeSystem Microsoft-Windows-Shell-Setup component contains "' + $child.LocalName + '" beyond OOBE; merge refused'
                    return [pscustomobject]$result
                }
            }
            $oobe = $component.SelectSingleNode('u:OOBE', $nsMgr)
        }
        $added = @()
        if ($null -eq $settings) {
            $settings = $doc.CreateElement('settings', $nsUnattend)
            $settings.SetAttribute('pass', 'oobeSystem')
            $doc.DocumentElement.AppendChild($settings) | Out-Null
            $added += 'settings[oobeSystem]'
        }
        if ($null -eq $component) {
            $component = $doc.CreateElement('component', $nsUnattend)
            $component.SetAttribute('name', 'Microsoft-Windows-Shell-Setup')
            $component.SetAttribute('processorArchitecture', 'amd64')
            $component.SetAttribute('publicKeyToken', '31bf3856ad364e35')
            $component.SetAttribute('language', 'neutral')
            $component.SetAttribute('versionScope', 'nonSxS')
            $attrWcm = $doc.CreateAttribute('xmlns', 'wcm', $nsXmlns)
            $attrWcm.Value = $nsWcm
            $component.SetAttributeNode($attrWcm) | Out-Null
            $attrXsi = $doc.CreateAttribute('xmlns', 'xsi', $nsXmlns)
            $attrXsi.Value = $nsXsi
            $component.SetAttributeNode($attrXsi) | Out-Null
            $settings.AppendChild($component) | Out-Null
            $added += 'component[Microsoft-Windows-Shell-Setup]'
        }
        if ($null -eq $oobe) {
            $oobe = $doc.CreateElement('OOBE', $nsUnattend)
            $component.AppendChild($oobe) | Out-Null
            $added += 'OOBE'
        }
        foreach ($key in $desired.Keys) {
            $existing = $oobe.SelectSingleNode('u:' + $key, $nsMgr)
            if ($null -eq $existing) {
                $node = $doc.CreateElement($key, $nsUnattend)
                $node.InnerText = [string]$desired[$key]
                $oobe.AppendChild($node) | Out-Null
                $added += $key
            }
        }
        if ($added.Count -eq 0) {
            $result['result'] = 'NoChange'
            $result['reason'] = 'all OOBE answer children already present with existing values; nothing written (existing values are never overwritten)'
            $result['after_sha256'] = $oldSha
            $result['passed'] = $true
            return [pscustomobject]$result
        }
        $newBytes = & $serialize $doc
        $mergedText = [System.Text.Encoding]::UTF8.GetString($newBytes)
        try {
            $recheck = New-Object System.Xml.XmlDocument
            $recheck.LoadXml($mergedText)
        }
        catch {
            $result['result'] = 'Blocked'
            $result['reason'] = 'merged answer file failed re-validation; nothing written: ' + $_.Exception.Message
            return [pscustomobject]$result
        }
        if ($recheck.DocumentElement.LocalName -ne 'unattend' -or $recheck.DocumentElement.NamespaceURI -ne $nsUnattend) {
            $result['result'] = 'Blocked'
            $result['reason'] = 'merged answer file root/namespace mismatch; nothing written'
            return [pscustomobject]$result
        }
        if ([string]::IsNullOrWhiteSpace($EvidenceDirectory)) {
            $result['result'] = 'Blocked'
            $result['reason'] = 'No evidence directory: set -EvidenceManifestPath or -LogPath so the original unattend.xml can be backed up before it is changed.'
            return [pscustomobject]$result
        }
        if (-not (Test-Path -LiteralPath $EvidenceDirectory -PathType Container)) {
            $result['result'] = 'Blocked'
            $result['reason'] = "Evidence directory does not exist: '$EvidenceDirectory'."
            return [pscustomobject]$result
        }
        $backupName = 'unattend.xml.bak-' + $oldSha.Substring(0, 12)
        $backupPath = Join-Path $EvidenceDirectory $backupName
        if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
            $existingBackupHash = Get-Sha256FileHex -Path $backupPath
            if ($existingBackupHash -ne $oldSha) {
                $result['result'] = 'Blocked'
                $result['reason'] = "Backup '$backupPath' exists with different content; refusing to overwrite evidence."
                return [pscustomobject]$result
            }
        }
        elseif ($PSCmdlet.ShouldProcess($unattendPath, 'Back up the original unattend.xml, then add missing OOBE answer children')) {
            [System.IO.File]::WriteAllBytes($backupPath, $oldBytes)
        }
        else {
            $result['result'] = 'NotApplicable'
            $result['reason'] = 'Backup declined by ShouldProcess; answer file left unchanged.'
            return [pscustomobject]$result
        }
        $result['backup_path'] = $backupPath
        if ($WhatIfPreference) {
            $result['result'] = 'Planned'
            $result['reason'] = 'WhatIf preview; merged answers computed but not written.'
            return [pscustomobject]$result
        }
        [System.IO.File]::WriteAllBytes($unattendPath, $newBytes)
        $afterSha = Get-Sha256FileHex -Path $unattendPath
        $result['after_sha256'] = $afterSha
        $shaCheck = [System.Security.Cryptography.SHA256]::Create()
        try { $expectedSha = ([System.BitConverter]::ToString($shaCheck.ComputeHash($newBytes)) -replace '-', '').ToLowerInvariant() }
        finally { $shaCheck.Dispose() }
        $result['passed'] = ($afterSha -eq $expectedSha)
        $result['added'] = $added
        if ($result['passed']) {
            $result['result'] = 'AppliedOffline'
            $result['reason'] = 'missing OOBE answer children added; original answer file backed up beside the evidence manifest; readback hash-verified (file bytes only, not OOBE behaviour).'
        }
        else {
            $result['result'] = 'Blocked'
            $result['reason'] = 'unattend.xml readback hash mismatch after write; image must not commit on this state.'
        }
        return [pscustomobject]$result
    }
    # No existing answer file: create one containing only the OOBE answers.
    if ($WhatIfPreference) {
        $result['result'] = 'Planned'
        $result['reason'] = 'WhatIf preview; answer file not created.'
        return [pscustomobject]$result
    }
    $freshDoc = & $buildFresh
    $newBytes = & $serialize $freshDoc
    [System.IO.File]::WriteAllBytes($unattendPath, $newBytes)
    $afterSha = Get-Sha256FileHex -Path $unattendPath
    $result['after_sha256'] = $afterSha
    $shaCheck2 = [System.Security.Cryptography.SHA256]::Create()
    try { $expectedSha = ([System.BitConverter]::ToString($shaCheck2.ComputeHash($newBytes)) -replace '-', '').ToLowerInvariant() }
    finally { $shaCheck2.Dispose() }
    $result['passed'] = ($afterSha -eq $expectedSha)
    $result['added'] = @('new unattend.xml', 'settings[oobeSystem]', 'component[Microsoft-Windows-Shell-Setup]', 'OOBE') + @($desired.Keys)
    if ($result['passed']) {
        $result['result'] = 'AppliedOffline'
        $result['reason'] = 'new unattend.xml created with the OOBE answer children; readback hash-verified (file bytes only, not OOBE behaviour).'
    }
    else {
        $result['result'] = 'Blocked'
        $result['reason'] = 'unattend.xml readback hash mismatch after create; image must not commit on this state.'
    }
    return [pscustomobject]$result
}

# EnterpriseMgmt enrollment-task disable (opt-in -DisableEnrollmentTasks; 21st
# increment). Evidence: Microsoft Learn Intune auto-enrollment troubleshooting
# (SOURCED, claim C-0030) documents the auto-enrollment task "Schedule created by
# enrollment client for automatically enrolling in MDM from Microsoft Entra ID"
# under Microsoft\Windows\EnterpriseMgmt; PushLaunch/PushRenewal/Schedule #N tasks
# under each EnrollmentID folder are corroborated by maintainer documentation
# (lead). Same mechanics as Disable-OfflineDeviceJoinTask: BOM-preserving
# Settings/Enabled flip to false, single-element refusal, XML re-validation
# before write, per-file backup into the evidence directory, and readback that
# must show Enabled=false or the run refuses to commit. Presence-guarded: a
# missing task file is NotApplicable, never an error. Runtime non-execution is an
# R7 observation.
function Disable-OfflineEnrollmentTask {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $ImageRoot,
        [Parameter(Mandatory = $true)][string] $RunId,
        [AllowNull()][string] $EvidenceDirectory,
        [Parameter(Mandatory = $true)][string] $TaskRelativePath
    )
    $taskFile = Join-Path $ImageRoot $TaskRelativePath
    $safeLeaf = [System.IO.Path]::GetFileName($TaskRelativePath) -replace '[^A-Za-z0-9._-]', '_'
    $result = [ordered]@{
        task = $TaskRelativePath
        claim = 'C-0030'
        run_id = $RunId
        file = $taskFile
        result = ''
        reason = ''
        before_sha256 = $null
        after_sha256 = $null
        backup_path = $null
        passed = $null
    }
    try { Assert-NoImageLinkPath -ImageRoot $ImageRoot -RelativePath $TaskRelativePath }
    catch {
        $result['result'] = 'Blocked'
        $result['reason'] = $_.Exception.Message
        return [pscustomobject]$result
    }
    if (-not (Test-Path -LiteralPath $taskFile -PathType Leaf)) {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Enrollment task file is not present in this image.'
        return [pscustomobject]$result
    }
    $originalBytes = [System.IO.File]::ReadAllBytes($taskFile)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $beforeHash = ([System.BitConverter]::ToString($sha.ComputeHash($originalBytes)) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $result['before_sha256'] = $beforeHash
    $bomPrefix = @()
    if ($originalBytes.Length -ge 2 -and $originalBytes[0] -eq 0xFF -and $originalBytes[1] -eq 0xFE) {
        $encoding = [System.Text.Encoding]::Unicode
        $bomPrefix = @(0xFF, 0xFE)
    }
    elseif ($originalBytes.Length -ge 3 -and $originalBytes[0] -eq 0xEF -and $originalBytes[1] -eq 0xBB -and $originalBytes[2] -eq 0xBF) {
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bomPrefix = @(0xEF, 0xBB, 0xBF)
    }
    else { $encoding = New-Object System.Text.UTF8Encoding($false) }
    $xmlText = $encoding.GetString($originalBytes)
    if ($bomPrefix.Count -gt 0) { $xmlText = $xmlText.Substring(1) }
    $settingsPattern = '(?s)(<Settings>[\s\S]*?<Enabled>)(true|false)(</Enabled>)'
    $matchesFound = [regex]::Matches($xmlText, $settingsPattern)
    if ($matchesFound.Count -lt 1) {
        $result['result'] = 'Blocked'
        $result['reason'] = 'Task XML has no Settings/Enabled element; refusing to guess where a disabled state belongs.'
        return [pscustomobject]$result
    }
    if ($matchesFound.Count -gt 1) {
        $result['result'] = 'Blocked'
        $result['reason'] = "Task XML has $($matchesFound.Count) Settings/Enabled elements; expected exactly one."
        return [pscustomobject]$result
    }
    if ($matchesFound[0].Groups[2].Value -eq 'false') {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Enrollment task is already disabled in this image.'
        $result['after_sha256'] = $beforeHash
        $result['passed'] = $true
        return [pscustomobject]$result
    }
    $newText = [regex]::Replace($xmlText, $settingsPattern, '$1false$3')
    $bodyBytes = $encoding.GetBytes($newText)
    $probeBytes = New-Object byte[] ($bomPrefix.Count + $bodyBytes.Length)
    for ($bomIndex = 0; $bomIndex -lt $bomPrefix.Count; $bomIndex++) {
        $probeBytes[$bomIndex] = [byte]$bomPrefix[$bomIndex]
    }
    [Array]::Copy($bodyBytes, 0, $probeBytes, $bomPrefix.Count, $bodyBytes.Length)
    try {
        $xmlSettings = New-Object System.Xml.XmlReaderSettings
        $xmlSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $xmlSettings.XmlResolver = $null
        $memory = New-Object System.IO.MemoryStream(,$probeBytes)
        try {
            $reader = [System.Xml.XmlReader]::Create($memory, $xmlSettings)
            $document = New-Object System.Xml.XmlDocument
            $document.XmlResolver = $null
            $document.Load($reader)
            if ($null -eq $document.DocumentElement -or $document.DocumentElement.LocalName -ne 'Task') { throw 'XML document root is not a Task element.' }
        }
        finally { $memory.Dispose() }
    }
    catch {
        $result['result'] = 'Blocked'
        $result['reason'] = "Edited task XML failed validation: $($_.Exception.Message)"
        return [pscustomobject]$result
    }
    if ($WhatIfPreference) {
        $result['result'] = 'Planned'
        $result['reason'] = 'WhatIf preview; task file not modified.'
        return [pscustomobject]$result
    }
    if ([string]::IsNullOrWhiteSpace($EvidenceDirectory)) {
        $result['result'] = 'Blocked'
        $result['reason'] = 'No evidence directory: set -EvidenceManifestPath or -LogPath so the original enrollment task XML can be backed up before it is changed.'
        return [pscustomobject]$result
    }
    if (-not (Test-Path -LiteralPath $EvidenceDirectory -PathType Container)) {
        $result['result'] = 'Blocked'
        $result['reason'] = "Evidence directory does not exist: '$EvidenceDirectory'."
        return [pscustomobject]$result
    }
    $backupName = 'EnrollmentTask-' + $safeLeaf + '.xml.bak-' + $beforeHash.Substring(0, 12)
    $backupPath = Join-Path $EvidenceDirectory $backupName
    if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
        $existingBackup = [System.IO.File]::ReadAllBytes($backupPath)
        $shaB = [System.Security.Cryptography.SHA256]::Create()
        try { $existingHash = ([System.BitConverter]::ToString($shaB.ComputeHash($existingBackup)) -replace '-', '').ToLowerInvariant() }
        finally { $shaB.Dispose() }
        if ($existingHash -ne $beforeHash) {
            $result['result'] = 'Blocked'
            $result['reason'] = "Backup '$backupPath' exists with different content; refusing to overwrite evidence."
            return [pscustomobject]$result
        }
    }
    elseif ($PSCmdlet.ShouldProcess($taskFile, 'Back up the original enrollment task XML, then set Settings/Enabled to false')) {
        [System.IO.File]::WriteAllBytes($backupPath, $originalBytes)
    }
    else {
        $result['result'] = 'NotApplicable'
        $result['reason'] = 'Backup declined by ShouldProcess; task file left unchanged.'
        return [pscustomobject]$result
    }
    $result['backup_path'] = $backupPath
    [System.IO.File]::WriteAllBytes($taskFile, $probeBytes)
    $verifyBytes = [System.IO.File]::ReadAllBytes($taskFile)
    $shaV = [System.Security.Cryptography.SHA256]::Create()
    try { $afterHash = ([System.BitConverter]::ToString($shaV.ComputeHash($verifyBytes)) -replace '-', '').ToLowerInvariant() }
    finally { $shaV.Dispose() }
    $result['after_sha256'] = $afterHash
    $verifyText = $encoding.GetString($verifyBytes)
    if ($bomPrefix.Count -gt 0) { $verifyText = $verifyText.Substring(1) }
    $verifyMatch = [regex]::Match($verifyText, $settingsPattern)
    $result['passed'] = ($verifyMatch.Success -and $verifyMatch.Groups[2].Value -eq 'false')
    if ($result['passed']) {
        $result['result'] = 'AppliedOffline'
        $result['reason'] = 'Settings/Enabled flipped to false; original enrollment task XML backed up beside the evidence manifest or log.'
    }
    else {
        $result['result'] = 'Blocked'
        $result['reason'] = 'Task XML readback does not show Settings/Enabled=false; image must not commit on this state.'
    }
    return [pscustomobject]$result
}

# --- Post-setup verification kit (R06) --------------------------------------
# Nothing here runs automatically. The collector uses reg.exe and bcdedit.exe
# only, so it works where target policy does not permit PowerShell scripts; the
# servicing host evaluates its output with -VerificationEvidencePath.

function ConvertTo-VerificationRows {
    # Normalizes catalogue evidence rows and WS2 rows to {hive,path,name,type,
    # data}. A later row for the same value replaces an earlier one (write order).
    # Refuses anything that cannot be quoted safely on a batch command line.
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Values = @())

    $byIdentity = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($value in @($Values)) {
        if ($null -eq $value) { continue }
        $fields = @{}
        if ($value -is [System.Collections.IDictionary]) {
            foreach ($key in $value.Keys) { $fields[[string]$key] = $value[$key] }
        }
        else {
            foreach ($property in $value.PSObject.Properties) { $fields[$property.Name] = $property.Value }
        }
        $path = [string]$fields['Path']
        $name = [string]$fields['Name']
        if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($name)) {
            throw 'VerifyValues entries require Path and Name.'
        }
        $hive = 'HKLM'
        if ($path -match '^(HKLM|HKCU):?\\(.*)$') {
            $hive = $Matches[1].ToUpperInvariant()
            $path = $Matches[2]
        }
        else {
            switch ([string]$fields['Hive']) {
                'HKCU' { $hive = 'HKCU' }
                'SOFTWARE' { $path = 'SOFTWARE\' + $path }
                'SYSTEM' { $path = 'SYSTEM\' + $path }
            }
        }
        # Offline writes target ControlSet00N; a running system reads CurrentControlSet.
        $path = $path -replace '^SYSTEM\\ControlSet\d{3}\\', 'SYSTEM\CurrentControlSet\'
        if ($path -match '[^\x20-\x7E]|["%^]' -or $path.EndsWith('\')) {
            throw "Verification path cannot be quoted safely: '$path'."
        }
        $data = if ($fields.ContainsKey('Desired')) { $fields['Desired'] } else { $fields['Data'] }
        $type = [string]$fields['Type']
        if ([string]::IsNullOrEmpty($type)) {
            $type = if ($data -is [int] -or $data -is [long] -or $data -is [uint32]) { 'REG_DWORD' } else { 'REG_SZ' }
        }
        if ($type -ne 'REG_DWORD' -and $type -ne 'REG_SZ') { throw "Unsupported verification type '$type' for $path\$name." }
        $identity = ($hive + '|' + $path + '|' + $name).ToUpperInvariant()
        $byIdentity[$identity] = [ordered]@{ hive = $hive; path = $path; name = $name; type = $type; data = $data }
    }
    return @($byIdentity.Values)
}

function Get-VerificationCollectionKeys {
    # One reg.exe export per distinct key, numbered in first-appearance order.
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Rows = @())

    $seen = @{}
    $keys = New-Object System.Collections.ArrayList
    foreach ($row in @($Rows)) {
        $full = [string]$row.hive + '\' + [string]$row.path
        if ($seen.ContainsKey($full.ToUpperInvariant())) { continue }
        $seen[$full.ToUpperInvariant()] = $true
        $null = $keys.Add([ordered]@{ file = ('{0:D3}' -f ($keys.Count + 1)); key = $full })
    }
    return @($keys)
}

function New-VerificationCmdText {
    # Deterministic batch collector: a pure function of the collection keys.
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $CollectionKeys = @())

    $lines = New-Object System.Collections.ArrayList
    $null = $lines.AddRange([string[]]@(
            '@echo off'
            'rem WIM-Servicer post-setup verification. Emitted by WIM-Servicer; do not edit.'
            'rem Read-only collector using reg.exe and bcdedit.exe. No PowerShell is used.'
            'rem Usage: Verify-AfterSetup.cmd [/audit] [new-output-folder]'
            'rem   /audit  print the commands without running them or writing anything'
            'rem Run from an elevated 64-bit Command Prompt after the first sign-in.'
            'rem Exit codes: 0 collected, 1 refused, 2 collected with gaps.'
            'setlocal EnableExtensions DisableDelayedExpansion'
            'set "AUDIT="'
            'if /i "%~1"=="/audit" (set "AUDIT=1" & shift /1)'
            'set "OUT=%~1"'
            'if not defined OUT set "OUT=%ProgramData%\WimServicer\verify-%RANDOM%%RANDOM%"'
            'if defined PROCESSOR_ARCHITEW6432 (echo ERROR: run this from a 64-bit Command Prompt. & exit /b 1)'
            'if defined AUDIT goto :collect'
            'fltmc.exe >nul 2>&1'
            'if errorlevel 1 (echo ERROR: run this from an elevated Command Prompt. & exit /b 1)'
            'if exist "%OUT%" (echo ERROR: the output folder already exists: "%OUT%" & exit /b 1)'
            'mkdir "%OUT%"'
            'if errorlevel 1 exit /b 1'
            'copy /y "%~dp0WimServicer-Config.json" "%OUT%\" >nul'
            'if errorlevel 1 exit /b 1'
            ':collect'
            'set "INCOMPLETE="'
        ))
    foreach ($entry in @($CollectionKeys)) {
        $null = $lines.Add(('call :export {0} "{1}"' -f $entry.file, $entry.key))
    }
    $null = $lines.AddRange([string[]]@(
            'call :run bcdedit.txt bcdedit.exe /enum all'
            'call :run ver.txt cmd.exe /c ver'
            'if defined AUDIT (echo Audit only: nothing was run or written. & exit /b 0)'
            '>"%OUT%\complete.txt" echo complete'
            'if defined INCOMPLETE (echo Collected with gaps. Copy this folder to the servicing host: "%OUT%" & exit /b 2)'
            'echo Collected. Copy this folder to the servicing host: "%OUT%"'
            'exit /b 0'
            ''
            ':export'
            'if defined AUDIT (echo reg.exe export %2 "%OUT%\%~1.reg" /y & goto :eof)'
            'reg.exe export %2 "%OUT%\%~1.reg" /y >nul 2>&1'
            'set "RC=%errorlevel%"'
            '>>"%OUT%\results.txt" echo %~1^|%RC%'
            'if not "%RC%"=="0" set "INCOMPLETE=1"'
            'goto :eof'
            ''
            ':run'
            'if defined AUDIT (echo %2 %3 %4 & goto :eof)'
            '%2 %3 %4 >"%OUT%\%~1" 2>&1'
            'set "RC=%errorlevel%"'
            '>>"%OUT%\results.txt" echo %~1^|%RC%'
            'if not "%RC%"=="0" set "INCOMPLETE=1"'
            'goto :eof'
        ))
    return (($lines -join "`r`n") + "`r`n")
}

function Write-StagedFile {
    # Writes bytes only when they differ; a differing original is kept beside it.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][byte[]] $Bytes
    )
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $newHash = ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $action = 'Created'
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $oldHash = Get-Sha256FileHex -Path $Path
        if ($oldHash -eq $newHash) { return [pscustomobject]@{ Action = 'Unchanged'; Sha256 = $newHash } }
        $action = 'Updated'
        if (-not $PSCmdlet.ShouldProcess($Path, 'Back up and replace a staged verification file')) {
            return [pscustomobject]@{ Action = 'Declined'; Sha256 = $oldHash }
        }
        $backup = $Path + '.bak.' + $oldHash.Substring(0, 12)
        if (-not (Test-Path -LiteralPath $backup -PathType Leaf)) { [System.IO.File]::Copy($Path, $backup) }
    }
    elseif (-not $PSCmdlet.ShouldProcess($Path, 'Stage a verification file')) {
        return [pscustomobject]@{ Action = 'Declined'; Sha256 = $newHash }
    }
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
    if ((Get-Sha256FileHex -Path $Path) -ne $newHash) { throw "Readback mismatch after staging $Path." }
    return [pscustomobject]@{ Action = $action; Sha256 = $newHash }
}

function Read-RegistryExportString {
    # Reads a quoted .reg string whose opening quote is at $Start; \\ and \" escape.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Text,
        [Parameter(Mandatory = $true)][int] $Start
    )
    $builder = New-Object System.Text.StringBuilder
    $position = $Start + 1
    while ($position -lt $Text.Length) {
        $char = $Text[$position]
        if ($char -eq '\' -and $position + 1 -lt $Text.Length) {
            $null = $builder.Append($Text[$position + 1])
            $position += 2
            continue
        }
        if ($char -eq '"') { return [pscustomobject]@{ Value = $builder.ToString(); End = $position + 1 } }
        $null = $builder.Append($char)
        $position++
    }
    throw 'Unterminated string in registry export.'
}

function ConvertFrom-RegistryExportText {
    # Parses reg.exe export output (.reg version 5.00) into key -> value name ->
    # {Type, Data}. Keys and names are case-insensitive; '' is the default value.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string] $Text)

    $comparer = [System.StringComparer]::OrdinalIgnoreCase
    $keys = New-Object 'System.Collections.Generic.Dictionary[string,object]' $comparer
    $content = $Text.TrimStart([char]0xFEFF)
    $header = 'Windows Registry Editor Version 5.00'
    if (-not $content.StartsWith($header, [System.StringComparison]::Ordinal)) { throw 'Not a version 5.00 registry export.' }
    $position = $header.Length
    $current = $null
    while ($position -lt $content.Length) {
        $char = $content[$position]
        if ([char]::IsWhiteSpace($char)) { $position++; continue }
        $endOfLine = $content.IndexOf("`n", $position)
        if ($endOfLine -lt 0) { $endOfLine = $content.Length }
        if ($char -eq '[') {
            $line = $content.Substring($position, $endOfLine - $position).TrimEnd()
            if (-not $line.EndsWith(']')) { throw "Malformed key line: $line" }
            $keyName = $line.Substring(1, $line.Length - 2)
            if (-not $keys.ContainsKey($keyName)) { $keys[$keyName] = New-Object 'System.Collections.Generic.Dictionary[string,object]' $comparer }
            $current = $keys[$keyName]
            $position = $endOfLine + 1
            continue
        }
        if ($null -eq $current) { throw 'Registry value found before any key.' }
        if ($char -eq '@') { $valueName = ''; $position++ }
        elseif ($char -eq '"') {
            $parsedName = Read-RegistryExportString -Text $content -Start $position
            $valueName = $parsedName.Value
            $position = $parsedName.End
        }
        else { throw "Unexpected content at offset $position of the registry export." }
        if ($position -ge $content.Length -or $content[$position] -ne '=') { throw "Missing '=' after value '$valueName'." }
        $position++
        if ($position -lt $content.Length -and $content[$position] -eq '"') {
            $parsedData = Read-RegistryExportString -Text $content -Start $position
            $current[$valueName] = @{ Type = 'REG_SZ'; Data = $parsedData.Value }
            $position = $parsedData.End
            continue
        }
        $raw = ''
        do {
            $endOfLine = $content.IndexOf("`n", $position)
            if ($endOfLine -lt 0) { $endOfLine = $content.Length }
            $segment = $content.Substring($position, $endOfLine - $position).Trim()
            $position = $endOfLine + 1
            $continued = $segment.EndsWith('\')
            if ($continued) { $segment = $segment.Substring(0, $segment.Length - 1) }
            $raw += $segment
        } while ($continued -and $position -lt $content.Length)
        if ($raw -match '^dword:([0-9A-Fa-f]{8})$') { $current[$valueName] = @{ Type = 'REG_DWORD'; Data = [System.Convert]::ToUInt32($Matches[1], 16) } }
        else { $current[$valueName] = @{ Type = 'OTHER'; Data = $raw } }
    }
    return $keys
}

function Write-NewReportFile {
    # Report files are evidence: create-new only, so nothing is ever overwritten.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Json
    )
    $full = Get-FileSystemProviderPath -Path $Path
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Json)
    try { $stream = New-Object System.IO.FileStream($full, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write) }
    catch { throw "Report not written; the path must be a new file in an existing folder: $full (ParamError)" }
    try { $stream.Write($bytes, 0, $bytes.Length) }
    finally { $stream.Dispose() }
    return $full
}

function Invoke-OfflineSnapshotComparison {
    # Host-side, read-only comparison of two firmware observation snapshots
    # (inventory.json) collected by the operator-run assessment. Each file must match
    # the SHA-256 the operator supplies. Differences are reported, not judged: a
    # visibility change does not prove a physical storage change.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $BaselinePath,
        [Parameter(Mandatory = $true)][string] $BaselineSha256,
        [Parameter(Mandatory = $true)][string] $CurrentPath,
        [Parameter(Mandatory = $true)][string] $CurrentSha256,
        [switch] $CrossPlatformComparison
    )
    $documents = @{}
    $hashes = @{}
    foreach ($side in @(
            @{ Label = 'baseline'; Path = $BaselinePath; Expected = $BaselineSha256 },
            @{ Label = 'current'; Path = $CurrentPath; Expected = $CurrentSha256 })) {
        $label = [string]$side.Label
        if ($side.Expected -notmatch '^\s*[0-9A-Fa-f]{64}\s*$') { throw "The $label snapshot SHA-256 must be 64 hexadecimal characters. (ParamError)" }
        $full = Get-FileSystemProviderPath -Path $side.Path
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "The $label snapshot file does not exist: $full (ParamError)" }
        $actual = Get-ServicerFileHash -Path $full
        if ($actual -ine $side.Expected.Trim()) { throw "SnapshotHashMismatch: the $label snapshot does not match the supplied SHA-256. (ParamError)" }
        $usable = $false
        try {
            $document = [System.IO.File]::ReadAllText($full) | ConvertFrom-Json -ErrorAction Stop
            $usable = ([string]$document.schema_version -ceq 'firmware-observation/1.0') -and
                -not [string]::IsNullOrEmpty([string]$document.firmware_target.FirmwareTargetId) -and
                -not [string]::IsNullOrEmpty([string]$document.firmware_target.ObservationEpoch) -and
                $null -ne $document.observations
        }
        catch { $usable = $false }
        if (-not $usable) { throw "IncompleteSnapshot: the $label snapshot is not a firmware-observation/1.0 inventory. (ParamError)" }
        $documents[$label] = $document
        $hashes[$label] = $actual.ToLowerInvariant()
    }
    $bDoc = $documents['baseline']; $cDoc = $documents['current']
    $compat = 'Compatible'
    if ($bDoc.firmware_target.FirmwareTargetId -ne $cDoc.firmware_target.FirmwareTargetId) {
        if (-not $CrossPlatformComparison) { throw 'IncompatibleTarget: the snapshots describe different firmware targets; -CrossPlatformComparison labels the result as research only. (ParamError)' }
        $compat = 'IncompatibleTarget'
    }
    elseif ($bDoc.firmware_target.FirmwareRevision -ne $cDoc.firmware_target.FirmwareRevision) { $compat = 'RevisionChanged' }
    $bTime = $bDoc.firmware_target.PSObject.Properties['ObservationTimeUtc']; $cTime = $cDoc.firmware_target.PSObject.Properties['ObservationTimeUtc']
    $bAt = [System.DateTimeOffset]::MinValue; $cAt = [System.DateTimeOffset]::MinValue
    if ($compat -eq 'Compatible' -and $bTime -and $cTime -and [System.DateTimeOffset]::TryParse([string]$bTime.Value, [ref]$bAt) -and
        [System.DateTimeOffset]::TryParse([string]$cTime.Value, [ref]$cAt) -and $cAt -lt $bAt) { $compat = 'StaleObservation' }
    # BEGIN nvram-snapshot-diff (identical in the host servicer and this payload)
    # UEFI variable names are case-sensitive, so identity is compared ordinally.
    $bMap = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $cMap = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($o in @($bDoc.observations)) { $bMap[($o.VariableIdentity.NamespaceId + '|' + $o.VariableIdentity.ExactVariableName)] = $o }
    foreach ($o in @($cDoc.observations)) { $cMap[($o.VariableIdentity.NamespaceId + '|' + $o.VariableIdentity.ExactVariableName)] = $o }
    # A variable a snapshot could not query is unreadable there, not gone.
    $bBlind = @(); $cBlind = @()
    if ($bDoc.PSObject.Properties['coverage_dimensions'] -and $bDoc.coverage_dimensions.PSObject.Properties['InaccessibleScope']) { $bBlind = @($bDoc.coverage_dimensions.InaccessibleScope) }
    if ($cDoc.PSObject.Properties['coverage_dimensions'] -and $cDoc.coverage_dimensions.PSObject.Properties['InaccessibleScope']) { $cBlind = @($cDoc.coverage_dimensions.InaccessibleScope) }
    $field = {
        param($o, [string] $name)
        if ($name -eq 'Attributes') {
            $a = $o.PSObject.Properties['ObservedAttributes']
            if ($a -and $null -ne $a.Value -and $a.Value.PSObject.Properties['raw']) { return [string]$a.Value.raw }
            return ''
        }
        $property = $o.PSObject.Properties[$name]
        if ($property) { return [string]$property.Value }
        return ''
    }
    $diffs = @()
    foreach ($k in @(@($bMap.Keys) + @($cMap.Keys) | Sort-Object -Unique -CaseSensitive)) {
        $parts = $k -split '\|', 2; $b = $bMap[$k]; $c = $cMap[$k]
        $scopeKey = $parts[0] + ':' + $parts[1]
        $reason = $compat
        if ($null -eq $b) {
            $cls = 'NewlyObserved'; $bs = 'AbsentFromSnapshot'; $cs = [string]$c.PresenceObservation
            if ($bBlind -ccontains $scopeKey) { $cls = 'AccessChanged'; $bs = 'Inaccessible' }
        }
        elseif ($null -eq $c) {
            $cls = 'NoLongerObserved'; $bs = [string]$b.PresenceObservation; $cs = 'AbsentFromSnapshot'
            if ($cBlind -ccontains $scopeKey) { $cls = 'AccessChanged'; $cs = 'Inaccessible' }
        }
        elseif ($b.AccessResult -ne $c.AccessResult) { $cls = 'AccessChanged'; $bs = [string]$b.AccessResult; $cs = [string]$c.AccessResult }
        else {
            $bs = [string]$b.PresenceObservation; $cs = [string]$c.PresenceObservation
            if ($bs -ne $cs) {
                $cls = 'UnexpectedChange'
                # The firmware deletes BootNext once it has used it (UEFI 2.10 section 3.1).
                if ($parts[1] -ceq 'BootNext' -and $parts[0] -eq '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}' -and $bs -eq 'Present' -and $cs -eq 'NotObservedInProviderScope') {
                    $cls = 'ExpectedChange'; $reason = "$compat; BootNext is consumed at boot"
                }
            }
            else {
                $changed = @()
                foreach ($name in @('PermittedObservedValue', 'ObservedDataLength', 'Attributes')) {
                    $before = & $field $b $name; $after = & $field $c $name
                    if ($before -cne $after) { $changed += ('{0} {1} -> {2}' -f $name, $before, $after) }
                }
                if ($changed.Count -gt 0) { $cls = 'UnexpectedChange'; $reason = "$compat; changed: $($changed -join ', ')" }
                elseif ((& $field $b 'Classification') -cne (& $field $c 'Classification')) { $cls = 'Incomparable'; $reason = "$compat; the snapshots classify this variable differently" }
                else { $cls = 'Unchanged' }
            }
        }
        $diffs += [ordered]@{ NamespaceId = $parts[0]; ExactVariableName = $parts[1]; Classification = $cls; BaselineStatus = $bs; CurrentStatus = $cs; Reason = $reason }
    }
    # END nvram-snapshot-diff
    return [ordered]@{
        schema_version = 'firmware-comparison/1.0'; comparison_id = ('CMP-' + (New-HardeningRunId))
        cross_platform_comparison = [bool]$CrossPlatformComparison
        baseline_snapshot_sha256 = $hashes['baseline']; current_snapshot_sha256 = $hashes['current']
        baseline_firmware_target_id = [string]$bDoc.firmware_target.FirmwareTargetId
        current_firmware_target_id = [string]$cDoc.firmware_target.FirmwareTargetId
        baseline_epoch = [string]$bDoc.firmware_target.ObservationEpoch; current_epoch = [string]$cDoc.firmware_target.ObservationEpoch
        compatibility_status = $compat; variable_diffs = $diffs; lifecycle_verifications = @()
        boot_integrity_assessment = [ordered]@{ BootAssessmentStatus = 'ObservationOnly'; BootEntryEvidence = @(); SecureBootEvidence = @(); ExpectedConfiguration = 'BaselineSnapshot'; ObservedConfiguration = 'CurrentSnapshot'; UnexpectedChanges = @($diffs | Where-Object { $_.Classification -eq 'UnexpectedChange' } | ForEach-Object { $_.NamespaceId + ':' + $_.ExactVariableName }); RecoveryDependency = 'External'; ResidualRisk = 'Visibility change does not prove physical storage change.' }
        residuals = @('Comparison is strictly read-only.')
    }
}

function Test-VerificationEvidence {
    # Host-side judgement of a collector folder. Read-only. A value that could not
    # be collected is never counted as a match.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $EvidencePath)

    $directory = Get-FileSystemProviderPath -Path $EvidencePath
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw "Evidence folder not found: '$directory'. (ParamError)" }
    $configFile = Join-Path $directory 'WimServicer-Config.json'
    if (-not (Test-Path -LiteralPath $configFile -PathType Leaf)) { throw "No WimServicer-Config.json in '$directory'. (ParamError)" }
    $config = [System.IO.File]::ReadAllText($configFile) | ConvertFrom-Json
    if (-not $config.PSObject.Properties['schema'] -or [string]$config.schema -cne 'wimservicer-verify-config/3') {
        throw 'Unsupported verification config schema; re-stage with this servicer version. (ParamError)'
    }

    $exitCodes = @{}
    $resultsFile = Join-Path $directory 'results.txt'
    if (Test-Path -LiteralPath $resultsFile -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($resultsFile)) {
            if ($line -match '^([^|]+)\|(-?\d+)\s*$') { $exitCodes[$Matches[1]] = [int]$Matches[2] }
        }
    }

    $exports = @{}
    $failedKeys = @{}
    $problems = New-Object System.Collections.ArrayList
    foreach ($entry in @($config.collection_keys)) {
        $id = [string]$entry.file
        $file = Join-Path $directory ($id + '.reg')
        if (-not $exitCodes.ContainsKey($id)) { continue }
        if ($exitCodes[$id] -ne 0) { $failedKeys[([string]$entry.key).ToUpperInvariant()] = $true; continue }
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { $null = $problems.Add("$id.reg is missing"); continue }
        try { $exports[([string]$entry.key).ToUpperInvariant()] = ConvertFrom-RegistryExportText -Text ([System.IO.File]::ReadAllText($file)) }
        catch { $null = $problems.Add("$id.reg could not be parsed: $($_.Exception.Message)") }
    }

    $results = New-Object System.Collections.ArrayList
    foreach ($row in @($config.verify_values)) {
        $short = [string]$row.hive + '\' + [string]$row.path
        $long = $short -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU\\', 'HKEY_CURRENT_USER\'
        $status = 'NotCollected'
        $actual = $null
        $export = $exports[$short.ToUpperInvariant()]
        if ($null -eq $export) {
            if ($exports.Count -gt 0 -and $failedKeys.ContainsKey($short.ToUpperInvariant())) { $status = 'KeyNotExported' }
        }
        else {
            if (-not $export.ContainsKey($long) -or -not $export[$long].ContainsKey([string]$row.name)) { $status = 'Missing' }
            else {
                $found = $export[$long][[string]$row.name]
                $actual = $found.Data
                if ($found.Type -ne [string]$row.type) { $status = 'TypeMismatch' }
                elseif ([string]$row.type -eq 'REG_DWORD') {
                    $expected = [uint32]([long]$row.data -band 4294967295)
                    $status = if ([uint32]$found.Data -eq $expected) { 'Match' } else { 'Mismatch' }
                }
                else {
                    $status = if ([string]::Equals([string]$found.Data, [string]$row.data, [System.StringComparison]::Ordinal)) { 'Match' } else { 'Mismatch' }
                }
            }
        }
        $null = $results.Add([pscustomobject]@{ hive = [string]$row.hive; path = [string]$row.path; name = [string]$row.name; type = [string]$row.type; expected = $row.data; actual = $actual; status = $status })
    }

    $matched = @($results | Where-Object { $_.status -eq 'Match' }).Count
    $mismatched = @($results | Where-Object { $_.status -in @('Missing', 'KeyNotExported', 'Mismatch', 'TypeMismatch') }).Count
    $notCollected = @($results | Where-Object { $_.status -eq 'NotCollected' }).Count
    $complete = Test-Path -LiteralPath (Join-Path $directory 'complete.txt') -PathType Leaf
    $overall = 'Passed'
    if ($notCollected -gt 0 -or -not $complete -or $problems.Count -gt 0 -or $results.Count -eq 0) { $overall = 'Incomplete' }
    if ($mismatched -gt 0) { $overall = 'Failed' }
    return [pscustomobject][ordered]@{
        schema              = 'wimservicer-verify-report/1'
        evaluated_utc       = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        evidence_path       = $directory
        config_sha256       = Get-Sha256FileHex -Path $configFile
        servicer_sha256     = [string]$config.servicer_sha256
        overall             = $overall
        matched             = $matched
        mismatched          = $mismatched
        not_collected       = $notCollected
        collection_complete = $complete
        bcdedit_exit        = $(if ($exitCodes.ContainsKey('bcdedit.txt')) { $exitCodes['bcdedit.txt'] } else { $null })
        problems            = @($problems)
        values              = @($results)
        limitations         = @(
            'Presence of a policy value does not prove that Windows enforces it.',
            'KeyNotExported: reg.exe failed for that key while others exported; when elevated this normally means the key is absent.',
            'HKCU rows reflect the profile of the account that ran the collector.'
        )
    }
}

function New-WimServicerFirstBootPayload {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ImageRoot,

        [string] $ServicerSha256 = '',

        [ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]
        [string] $NvramMode = 'Off',

        [object[]] $VerifyValues = @(),

        [string[]] $NetworkVerifyTargets = @(),

        [ValidateRange(60, 7200)]
        [int] $BudgetSeconds = 900,

        [ValidateRange(10, 3600)]
        [int] $StepTimeoutSeconds = 120,

        [string] $RunId = ''
    )
    $ErrorActionPreference = 'Stop'

    $root = [System.IO.Path]::GetFullPath($ImageRoot)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw "ImageRoot not found: $root" }
    $windowsDir = Join-Path $root 'Windows'
    if (-not (Test-Path -LiteralPath $windowsDir -PathType Container)) {
        throw "ImageRoot is not a mounted Windows image root (no Windows directory): $root"
    }
    if ($BudgetSeconds -lt $StepTimeoutSeconds) { throw 'BudgetSeconds must be >= StepTimeoutSeconds.' }

    if ([string]::IsNullOrEmpty($ServicerSha256)) { $ServicerSha256 = Get-FileHashSha256Hex -Path $PSCommandPath }
    $ServicerSha256 = $ServicerSha256.ToLowerInvariant()
    if ($ServicerSha256 -notmatch '^[0-9a-f]{64}$') { throw 'ServicerSha256 must be a lowercase 64-hex SHA-256.' }
    if ([string]::IsNullOrEmpty($RunId)) { $RunId = New-HardeningRunId }

    $payloadTemplate = @'
#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
    WimServicer runtime assessment (Tier B). Emitted by WIM-Servicer-2.0.0.ps1; do not edit.
    Operator-run only: nothing registers or launches it. Run it only where this machine's
    execution policy permits; elsewhere use Verify-AfterSetup.cmd (reg.exe/bcdedit.exe).
    v8.0.0 SAFE-03 / FW-15 / FW-23: strictly read-only firmware evidence, recovery
    assessment, snapshot comparison, and administrative lifecycle verification.
    Never modifies or deletes UEFI/NVRAM variables, never exports raw sensitive or
    authentication payloads (.bin dumps removed), never executes bcdboot.exe, and
    never calls undocumented ntdll enumeration APIs. Default -NvramMode is Off.
    Idempotent via ProgramData\WimServicer\state.json. Bounded wall-clock budget,
    per-step timeout, one retry maximum.
#>
[CmdletBinding()]
param(
    [string] $RunId = '',
    [string] $Config = '',
    [switch] $Audit,
    [switch] $AllowNetworkVerify,
    [ValidateSet('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')]
    [string] $NvramMode = 'Off',
    [string] $BaselineObservation = '',
    [string] $BaselineObservationHash = '',
    [string] $CurrentObservation = '',
    [string] $CurrentObservationHash = '',
    [string] $AdminLifecycleEvidence = '',
    [switch] $CrossPlatformComparison,
    [string] $Step = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:PayloadVersion = '2.0.0'
$script:ServicerSha256 = '__WIM_SERVICER_SHA256__'
if ([string]::IsNullOrEmpty($RunId)) {
    $RunId = 'RUN-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
}
$script:RunId = $RunId
$script:AuditMode = [bool]$Audit
$script:SelfHash = ''
try {
    if (-not [string]::IsNullOrEmpty($PSCommandPath) -and (Test-Path -LiteralPath $PSCommandPath -PathType Leaf)) {
        $script:SelfHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
catch { }
$script:ProgramDataDir = Join-Path $env:ProgramData 'WimServicer'
$script:LogDir = Join-Path $env:SystemRoot 'Logs\WimServicer'
$script:StatePath = Join-Path $script:ProgramDataDir 'state.json'
$script:NvramDir = Join-Path $script:ProgramDataDir 'Nvram'
$script:StartTimeUtc = [DateTime]::UtcNow
$script:BudgetSeconds = 900
$script:StepTimeoutSeconds = 120
$script:ConfigObject = $null
$script:NvramModeParamBound = $PSBoundParameters.ContainsKey('NvramMode')
$script:NvramModeEffective = $NvramMode
$script:PrivTokenHandle = [IntPtr]::Zero
$script:PrivilegeEnabled = $false
$script:NvramApiLoaded = $false

function Test-PayloadBudgetExceeded {
    return (([DateTime]::UtcNow - $script:StartTimeUtc).TotalSeconds -gt $script:BudgetSeconds)
}

function Ensure-PayloadDirectory {
    param([string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    # Lock the payload state/evidence tree down (review P2-8): SYSTEM plus builtin
    # Administrators only, inheritance from the parent disabled (ProgramData is
    # user-writable by default). Applied on every call so directories created by
    # staging outside this function are hardened at first boot too; an ACL failure
    # is recorded as evidence, never as a step failure. SIDs are used instead of
    # account names so the rule survives locale differences.
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        $systemSid = New-Object System.Security.SecurityIdentifier('S-1-5-18')
        $adminSid = New-Object System.Security.SecurityIdentifier('S-1-5-32-544')
        $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $null = $acl.AddAccessRule($systemRule)
        $null = $acl.AddAccessRule($adminRule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    catch {
        try { Write-PayloadEvidence -Level 'warn' -Message ('ACL lock-down failed for ' + $Path + ': ' + $_.Exception.Message) -Data $null } catch { }
    }
}

function Write-JsonFileAtomic {
    param([string] $Path, [string] $Json)
    $tmp = $Path + '.tmp-' + [Guid]::NewGuid().ToString('N')
    [System.IO.File]::WriteAllText($tmp, $Json, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        [System.IO.File]::Replace($tmp, $Path, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($tmp, $Path)
    }
}

function Write-PayloadEvidence {
    param([string] $Level, [string] $Message, [object] $Data = $null)
    # v8.0.0 section 14.4: -Audit writes nothing to disk; emit bounded lines to stdout only.
    if ($script:AuditMode) {
        try { [Console]::Out.WriteLine('[AUDIT] ' + $Level.ToUpperInvariant() + ' ' + $Message) } catch { }
        return
    }
    # Evidence writes never abort the run: a log failure must not block OOBE or the steps.
    try {
        $ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $rec = [ordered]@{
            ts               = $ts
            run_id           = $script:RunId
            payload_version  = $script:PayloadVersion
            self_hash        = $script:SelfHash
            servicer_sha256  = $script:ServicerSha256
            level            = $Level
            message          = $Message
        }
        if ($null -ne $Data) { $rec['data'] = $Data }
        $json = ($rec | ConvertTo-Json -Compress -Depth 8)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        foreach ($dir in @($script:LogDir, $script:ProgramDataDir)) {
            try {
                Ensure-PayloadDirectory -Path $dir
                [System.IO.File]::AppendAllText((Join-Path $dir 'events.jsonl'), $json + [char]10, $utf8NoBom)
                [System.IO.File]::AppendAllText((Join-Path $dir 'transcript.log'), '[' + $ts + '] ' + $Level.ToUpperInvariant() + ' ' + $Message + [char]10, $utf8NoBom)
            }
            catch { }
        }
    }
    catch { }
}

function Write-PayloadEventLogSummary {
    param([string] $Message)
    if ($script:AuditMode) { return }
    # Graceful fallback: if the source cannot be created, file evidence already exists.
    try {
        $source = 'WimServicer'
        if (-not [System.Diagnostics.EventLog]::SourceExists($source)) {
            try { New-EventLog -LogName Application -Source $source -ErrorAction Stop }
            catch { return }
        }
        Write-EventLog -LogName Application -Source $source -EntryType Information -EventId 1000 -Message $Message -ErrorAction Stop
    }
    catch { }
}

function Read-StateMarker {
    if (-not (Test-Path -LiteralPath $script:StatePath -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $script:StatePath -Raw | ConvertFrom-Json) }
    catch { return $null }
}

function Get-PayloadTextHash {
    param([string] $Text)
    $algo = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($algo.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLowerInvariant() }
    finally { $algo.Dispose() }
}

function Get-PayloadIdentity {
    # A completion marker counts only for the same script, configuration, mode and machine.
    $configSha = ''
    try { $configSha = (Get-FileHash -LiteralPath $Config -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } catch { }
    $machineSha = ''
    try { $machineSha = Get-PayloadTextHash -Text ([string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid) } catch { }
    return [ordered]@{
        self_hash      = [string]$script:SelfHash
        config_sha256  = $configSha
        nvram_mode     = [string]$script:NvramModeEffective
        network_verify = [string][bool]$AllowNetworkVerify
        machine_sha256 = $machineSha
    }
}

function Test-StateMarkerCurrent {
    # Stale, foreign, unfinished or unidentifiable markers never suppress a run.
    param([object] $Marker, [System.Collections.IDictionary] $Identity)
    if ($null -eq $Marker) { return @{ Current = $false; Reason = 'no-marker' } }
    $status = ''
    if ($Marker.PSObject.Properties['status']) { $status = [string]$Marker.status }
    if ($status -ne 'completed') { return @{ Current = $false; Reason = ('status-' + $status) } }
    foreach ($key in @($Identity.Keys)) {
        $expected = [string]$Identity[$key]
        $property = $Marker.PSObject.Properties[$key]
        if ([string]::IsNullOrEmpty($expected)) { return @{ Current = $false; Reason = ($key + '-unavailable') } }
        if ($null -eq $property -or [string]$property.Value -cne $expected) { return @{ Current = $false; Reason = ($key + '-differs') } }
    }
    return @{ Current = $true; Reason = 'completed-and-identity-matches' }
}

function Enter-PayloadRunLock {
    # One run per machine: two runs would share the report, step files and marker.
    param([string] $Name = 'Global\WimServicerAssessment')
    try { $mutex = New-Object System.Threading.Mutex($false, $Name) }
    catch { return $null }
    try { if ($mutex.WaitOne(0)) { return $mutex } }
    catch [System.Threading.AbandonedMutexException] { return $mutex }
    $mutex.Dispose()
    return $null
}

function Write-StateMarker {
    param([string] $Status, [object] $Summary, [System.Collections.IDictionary] $Identity = @{})
    $marker = [ordered]@{
        schema           = 'wimservicer-state/1'
        run_id           = $script:RunId
        payload_version  = $script:PayloadVersion
        self_hash        = $script:SelfHash
        servicer_sha256  = $script:ServicerSha256
        status           = $Status
        updated_utc      = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        summary          = $Summary
    }
    foreach ($key in @($Identity.Keys)) { $marker[$key] = [string]$Identity[$key] }
    Ensure-PayloadDirectory -Path $script:ProgramDataDir
    Write-JsonFileAtomic -Path $script:StatePath -Json ($marker | ConvertTo-Json -Depth 8)
}

function Initialize-NvramApi {
    # Read-only P/Invoke only (v8.0.0 SAFE-03/FW-10): GetFirmwareEnvironmentVariableExW
    # plus token privilege helpers. NO SetFirmwareEnvironmentVariableEx, NO undocumented
    # NtEnumerateSystemEnvironmentValuesEx. ASCII-only C# source.
    if ($script:NvramApiLoaded) { return $true }
    $source = @"
using System;
using System.Runtime.InteropServices;
public static class WimServicerFirmware {
    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetFirmwareEnvironmentVariableEx(string lpName, string lpGuid, byte[] lpBuffer, uint nSize, out uint lpAttributes);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
}
"@
    try {
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
        $script:NvramApiLoaded = $true
        return $true
    }
    catch { return $false }
}

function Enable-NvramPrivilege {
    if (-not (Initialize-NvramApi)) { return $false }
    if ($script:PrivilegeEnabled) { return $true }
    $token = [IntPtr]::Zero
    $desired = 0x0020 -bor 0x0008
    if (-not [WimServicerFirmware]::OpenProcessToken([WimServicerFirmware]::GetCurrentProcess(), $desired, [ref]$token)) {
        return $false
    }
    $luid = New-Object WimServicerFirmware+LUID
    if (-not [WimServicerFirmware]::LookupPrivilegeValue($null, 'SeSystemEnvironmentPrivilege', [ref]$luid)) {
        [WimServicerFirmware]::CloseHandle($token) | Out-Null
        return $false
    }
    $tp = New-Object WimServicerFirmware+TOKEN_PRIVILEGES
    $tp.PrivilegeCount = 1
    $tp.Luid = $luid
    $tp.Attributes = 0x2
    $adjusted = [WimServicerFirmware]::AdjustTokenPrivileges($token, $false, [ref]$tp, 0, [IntPtr]::Zero, [IntPtr]::Zero)
    $lastError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ((-not $adjusted) -or ($lastError -eq 1300)) {
        [WimServicerFirmware]::CloseHandle($token) | Out-Null
        return $false
    }
    $script:PrivTokenHandle = $token
    $script:PrivilegeEnabled = $true
    return $true
}

function Disable-NvramPrivilege {
    if ($script:PrivTokenHandle -eq [IntPtr]::Zero) { return }
    if ($script:PrivilegeEnabled -and $script:NvramApiLoaded) {
        try {
            $luid = New-Object WimServicerFirmware+LUID
            [WimServicerFirmware]::LookupPrivilegeValue($null, 'SeSystemEnvironmentPrivilege', [ref]$luid) | Out-Null
            $tp = New-Object WimServicerFirmware+TOKEN_PRIVILEGES
            $tp.PrivilegeCount = 1
            $tp.Luid = $luid
            $tp.Attributes = 0
            [WimServicerFirmware]::AdjustTokenPrivileges($script:PrivTokenHandle, $false, [ref]$tp, 0, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        }
        catch { }
        try { [WimServicerFirmware]::CloseHandle($script:PrivTokenHandle) | Out-Null }
        catch { }
    }
    $script:PrivTokenHandle = [IntPtr]::Zero
    $script:PrivilegeEnabled = $false
}

function Get-UefiAttributeNames {
    param([uint32] $Attributes)
    # Decodes all 8 UEFI 2.10 section 8.2.1 attribute bits without inventing unknown meanings.
    $names = @()
    if (($Attributes -band 0x00000001) -ne 0) { $names += 'NON_VOLATILE' }
    if (($Attributes -band 0x00000002) -ne 0) { $names += 'BOOTSERVICE_ACCESS' }
    if (($Attributes -band 0x00000004) -ne 0) { $names += 'RUNTIME_ACCESS' }
    if (($Attributes -band 0x00000008) -ne 0) { $names += 'HARDWARE_ERROR_RECORD' }
    if (($Attributes -band 0x00000010) -ne 0) { $names += 'AUTHENTICATED_WRITE_ACCESS(deprecated)' }
    if (($Attributes -band 0x00000020) -ne 0) { $names += 'TIME_BASED_AUTHENTICATED_WRITE_ACCESS' }
    if (($Attributes -band 0x00000040) -ne 0) { $names += 'APPEND_WRITE(unexpected-from-GetVariable)' }
    if (($Attributes -band 0x00000080) -ne 0) { $names += 'ENHANCED_AUTHENTICATED_ACCESS' }
    $unknownBits = ([uint32]$Attributes) -band ([uint32]4294967040)
    if ($unknownBits -ne 0) { $names += ('UNKNOWN_BITS_0x{0:X8}' -f $unknownBits) }
    return ,$names
}

function Get-Win32ErrorInfo {
    param([int] $Code)
    # Verified Microsoft WinError.h mapping (v8.0.0 FW-08, MS-WINERR-FW-001/1300-001).
    switch ($Code) {
        0    { return [ordered]@{ number = 0;    symbol = 'NO_ERROR';                  hex = '0x0000'; classification = 'Success' } }
        1    { return [ordered]@{ number = 1;    symbol = 'ERROR_INVALID_FUNCTION';    hex = '0x0001'; classification = 'InterfaceUnsupported' } }
        5    { return [ordered]@{ number = 5;    symbol = 'ERROR_ACCESS_DENIED';       hex = '0x0005'; classification = 'AccessDenied' } }
        50   { return [ordered]@{ number = 50;   symbol = 'ERROR_NOT_SUPPORTED';       hex = '0x0032'; classification = 'InterfaceUnsupported' } }
        87   { return [ordered]@{ number = 87;   symbol = 'ERROR_INVALID_PARAMETER';   hex = '0x0057'; classification = 'InvalidRequest' } }
        122  { return [ordered]@{ number = 122;  symbol = 'ERROR_INSUFFICIENT_BUFFER'; hex = '0x007A'; classification = 'ResourceFailure' } }
        203  { return [ordered]@{ number = 203;  symbol = 'ERROR_ENVVAR_NOT_FOUND';    hex = '0x00CB'; classification = 'VariableNotObserved' } }
        1300 { return [ordered]@{ number = 1300; symbol = 'ERROR_NOT_ALL_ASSIGNED';    hex = '0x0514'; classification = 'PrivilegeUnavailable' } }
        1314 { return [ordered]@{ number = 1314; symbol = 'ERROR_PRIVILEGE_NOT_HELD';  hex = '0x0522'; classification = 'PrivilegeUnavailable' } }
        1450 { return [ordered]@{ number = 1450; symbol = 'ERROR_NO_SYSTEM_RESOURCES'; hex = '0x05AA'; classification = 'ResourceFailure' } }
        1460 { return [ordered]@{ number = 1460; symbol = 'ERROR_TIMEOUT';             hex = '0x05B4'; classification = 'Timeout' } }
        1470 { return [ordered]@{ number = 1470; symbol = 'ERROR_NO_NVRAM_RESOURCES';  hex = '0x05BE'; classification = 'ResourceFailure' } }
        default { return [ordered]@{ number = $Code; symbol = ('WIN32_' + $Code); hex = ('0x{0:X4}' -f $Code); classification = 'UnknownFailure' } }
    }
}

function Get-NvramClassification {
    param([string] $Name, [string] $GuidText)
    # Exact namespace + name policy matching catalog/firmware.json (v8.0.0 FW-05/07/09).
    # Fixes prior V5 bug: db, dbx, dbt, dbr reside in EFI_IMAGE_SECURITY_DATABASE_GUID
    # {D719B2CB-3D3A-4596-A3BC-DAD00E67656F} per UEFI 2.10 section 32.8.1.
    $g = $GuidText.ToUpperInvariant()
    $globalGuid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
    $secDbGuid  = '{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}'
    if ($g -eq $globalGuid) {
        $bootMeta = @('BootOrder', 'ConOut', 'ConIn', 'ErrOut', 'Lang')
        $bootPub  = @('BootNext', 'BootCurrent', 'Timeout', 'PlatformLang', 'BootOptionSupport')
        if ($bootMeta -contains $Name) {
            return [ordered]@{ class = 'boot-platform'; protection = 'boot-critical'; sensitivity = 'NonSensitiveMetadata'; policy = 'MetadataOnly'; removal = 'NoSupportedMethodEstablished'; recovery = 'RecoveryRequiresPhysicalAccess' }
        }
        if ($bootPub -contains $Name) {
            return [ordered]@{ class = 'boot-platform'; protection = 'boot-critical'; sensitivity = 'NonSensitiveMetadata'; policy = 'PermittedValue'; removal = 'NoSupportedMethodEstablished'; recovery = 'RecoveryRequiresPhysicalAccess' }
        }
        $patterns = @('^Boot[0-9A-F]{4}$', '^Key[0-9A-F]{4}$', '^Driver[0-9A-F]{4}$', '^SysPrep[0-9A-F]{4}$', '^PlatformRecovery[0-9A-F]{4}$')
        foreach ($p in $patterns) {
            if ($Name -match $p) {
                return [ordered]@{ class = 'boot-platform'; protection = 'boot-critical'; sensitivity = 'UnknownSensitivity'; policy = 'MetadataOnly'; removal = 'NoSupportedMethodEstablished'; recovery = 'RecoveryRequiresPhysicalAccess' }
            }
        }
        if (@('SecureBoot', 'SetupMode') -contains $Name) {
            return [ordered]@{ class = 'secure-boot-state'; protection = 'secure-boot-protected'; sensitivity = 'PublicState'; policy = 'PermittedValue'; removal = 'NoSupportedMethodEstablished'; recovery = 'EvidenceSnapshotOnly' }
        }
        if (@('PK', 'KEK', 'dbDefault') -contains $Name) {
            return [ordered]@{ class = 'secure-boot-database'; protection = 'secure-boot-protected'; sensitivity = 'NonSensitiveMetadata'; policy = 'MetadataOnly'; removal = 'RequiresPhysicalAccess'; recovery = 'RecoveryRequiresVendor' }
        }
        return [ordered]@{ class = 'unknown-vendor'; protection = 'retain-default'; sensitivity = 'UnknownSensitivity'; policy = 'MetadataOnly'; removal = 'Unknown'; recovery = 'RecoveryNotEstablished' }
    }
    if ($g -eq $secDbGuid) {
        if (@('db', 'dbx', 'dbt', 'dbr') -contains $Name) {
            return [ordered]@{ class = 'secure-boot-database'; protection = 'secure-boot-protected'; sensitivity = 'NonSensitiveMetadata'; policy = 'MetadataOnly'; removal = 'RequiresPhysicalAccess'; recovery = 'RecoveryRequiresVendor' }
        }
        return [ordered]@{ class = 'unknown-vendor'; protection = 'retain-default'; sensitivity = 'UnknownSensitivity'; policy = 'MetadataOnly'; removal = 'Unknown'; recovery = 'RecoveryNotEstablished' }
    }
    if ($g -eq '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}') {
        if ($Name -eq 'DeviceLinkJwtCompressed') {
            return [ordered]@{ class = 'device-association'; protection = 'managed-platform-retain'; sensitivity = 'AuthenticationMaterial'; policy = 'DoNotCollect'; removal = 'RequiresOrganizationAdministrator'; recovery = 'RecoveryRequiresAdministrator' }
        }
        if ($Name -eq 'DeviceLinkId') {
            return [ordered]@{ class = 'device-association'; protection = 'managed-platform-retain'; sensitivity = 'RestrictedIdentifier'; policy = 'PresenceOnly'; removal = 'RequiresOrganizationAdministrator'; recovery = 'RecoveryRequiresAdministrator' }
        }
        if (@('DeviceLinkJwtLastWrite', 'DeviceLinkCreationTimeUtc') -contains $Name) {
            return [ordered]@{ class = 'device-association'; protection = 'managed-platform-retain'; sensitivity = 'RestrictedIdentifier'; policy = 'MetadataOnly'; removal = 'RequiresOrganizationAdministrator'; recovery = 'RecoveryRequiresAdministrator' }
        }
        return [ordered]@{ class = 'unknown-vendor'; protection = 'retain-default'; sensitivity = 'UnknownSensitivity'; policy = 'MetadataOnly'; removal = 'Unknown'; recovery = 'RecoveryNotEstablished' }
    }
    $dfci = @(
        @{ Guid = '{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01}'; Names = @('UEFISettingsCurrent', 'DfciSettingsCurrent'); Sens = 'RestrictedIdentifier'; Pol = 'MetadataOnly' },
        @{ Guid = '{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}'; Names = @('DfciPermissionCurrent'); Sens = 'RestrictedIdentifier'; Pol = 'MetadataOnly' },
        @{ Guid = '{DE6A8726-05DF-43CE-B600-92BD5D286CFD}'; Names = @('DfciIdentityCurrent'); Sens = 'SensitivePayload'; Pol = 'DoNotCollect' },
        @{ Guid = '{4123A1A9-6F50-4B58-9C3D-56FC24C6C89E}'; Names = @('DfciDeviceIdentifier'); Sens = 'RestrictedIdentifier'; Pol = 'PresenceOnly' }
    )
    foreach ($d in $dfci) {
        if ($g -eq $d.Guid -and ($d.Names -contains $Name)) {
            return [ordered]@{ class = 'dfci-management'; protection = 'managed-platform-retain'; sensitivity = $d.Sens; policy = $d.Pol; removal = 'RequiresManufacturer'; recovery = 'RecoveryRequiresVendor' }
        }
    }
    return [ordered]@{ class = 'unknown-vendor'; protection = 'retain-default'; sensitivity = 'UnknownSensitivity'; policy = 'MetadataOnly'; removal = 'Unknown'; recovery = 'RecoveryNotEstablished' }
}
function ConvertTo-NvramPermittedValue {
    # Values of non-sensitive boot variables whose catalogue policy is PermittedValue
    # (UEFI 2.10 section 3.3 encodings). Anything that does not decode stays $null.
    param([string] $Name, [byte[]] $Bytes)
    if ($Name -ceq 'PlatformLang') {
        if ($Bytes.Length -lt 2 -or $Bytes.Length -gt 64 -or $Bytes[$Bytes.Length - 1] -ne 0) { return $null }
        $text = [System.Text.Encoding]::ASCII.GetString($Bytes, 0, $Bytes.Length - 1)
        if ($text -cnotmatch '^[A-Za-z0-9-]+$') { return $null }
        return $text
    }
    if (@('BootNext', 'BootCurrent', 'Timeout') -ccontains $Name -and $Bytes.Length -eq 2) { return [int][System.BitConverter]::ToUInt16($Bytes, 0) }
    if ($Name -ceq 'BootOptionSupport' -and $Bytes.Length -eq 4) { return [long][System.BitConverter]::ToUInt32($Bytes, 0) }
    return $null
}

function Get-FirmwareTargetIdentity {
    param([string] $Epoch = 'InitialObservation')
    $vendor = 'unknown'; $rev = 'unknown'; $mfg = 'unknown'; $model = 'unknown'; $virt = 'Unknown'
    $osBuild = $null; $osUbr = $null
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        if ($null -ne $bios) {
            if ($bios.Manufacturer) { $vendor = [string]$bios.Manufacturer }
            if ($bios.SMBIOSBIOSVersion) { $rev = [string]$bios.SMBIOSBIOSVersion }
        }
    }
    catch { }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($null -ne $cs) {
            if ($cs.Manufacturer) { $mfg = [string]$cs.Manufacturer }
            if ($cs.Model) { $model = [string]$cs.Model }
            if (($mfg + ' ' + $model) -match 'Virtual|VMware|KVM|QEMU|Xen|Hyper-V|innotek|Parallels|Bochs') { $virt = 'VirtualMachine' }
            elseif ($cs.Manufacturer -and $cs.Model) { $virt = 'PhysicalOrUnknown' }
        }
    }
    catch { }
    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($null -ne $cv) {
            if ($cv.PSObject.Properties['CurrentBuildNumber']) { $osBuild = [string]$cv.CurrentBuildNumber }
            if ($cv.PSObject.Properties['UBR']) { $osUbr = [string]$cv.UBR }
        }
    }
    catch { }
    $targetId = ('{0}|{1}|{2}|{3}|{4}' -f $mfg, $model, $vendor, $rev, $env:PROCESSOR_ARCHITECTURE)
    return [ordered]@{
        FirmwareTargetId = $targetId; AssociatedTargetId = $null
        EnvironmentType = $(if ($virt -eq 'VirtualMachine') { 'VirtualFirmware' } elseif ($virt -eq 'PhysicalOrUnknown') { 'PhysicalHardware' } else { 'Unknown' })
        FirmwareType = 'UEFI-or-Legacy(see-provider-results)'; FirmwareVendor = $vendor; FirmwareRevision = $rev
        PlatformManufacturer = $mfg; PlatformModel = $model; Architecture = [string]$env:PROCESSOR_ARCHITECTURE
        BootMode = 'UnknownUntilProviderResolves'; OperatingSystemBuild = $osBuild; OperatingSystemUBR = $osUbr
        VirtualizationType = $virt; ProviderIdentity = 'WimServicer-FirstBoot-ReadOnly'
        ProviderVersion = $script:PayloadVersion; ObservationContext = 'OperatorInvoked'
        ObservationEpoch = $Epoch; ObservationTimeUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        KnownAccessLimitations = @('No supported Windows API enumerates all vendor UEFI variables (FW-11).', 'Get-SecureBootUEFI omits dbr.', 'EnvironmentType comes from SMBIOS manufacturer and model strings; it does not prove physical hardware.')
        EvidenceReferences = @('V8-FW-SAFE03-MIGRATION-001')
    }
}

function Get-Sha256StringHex {
    param([Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $Text)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $algo = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($algo.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant() }
    finally { $algo.Dispose() }
}

function Invoke-NvramInventoryStep {
    if ($script:NvramModeEffective -eq 'Off') {
        return [ordered]@{ status = 'skipped'; detail = 'nvram-mode-off (default safe read-only contract)' }
    }
    $target = Get-FirmwareTargetIdentity -Epoch 'InitialObservation'
    $enabled = Enable-NvramPrivilege
    $providerResults = @(); $observations = @(); $exclusions = @()
    $inaccessible = @(); $excludedSensitive = @(); $queriedOk = @()
    $unobservable = @('Key####', 'Driver####', 'SysPrep####', 'PlatformRecovery####', 'Boot#### (beyond bcdedit)', 'Unlisted OEM vendor namespaces')
    try {
        $sbConfirmOk = $false; $sbConfirmState = 'unavailable'
        if ($null -ne (Get-Command -Name 'Confirm-SecureBootUEFI' -ErrorAction SilentlyContinue)) {
            try { $sbVal = Confirm-SecureBootUEFI -ErrorAction Stop; $sbConfirmOk = $true; $sbConfirmState = [string]$sbVal; $target.BootMode = 'UEFI' }
            catch { $sbConfirmState = 'error:' + $_.Exception.Message; $inaccessible += 'Confirm-SecureBootUEFI' }
        }
        $providerResults += [ordered]@{
            ProviderId = 'Confirm-SecureBootUEFI'; ProviderVersion = 'SecureBoot-module'
            ProviderSupportStatus = $(if ($sbConfirmOk) { 'Supported' } else { 'UnavailableOrUnsupported' })
            RequestedClasses = @('secure-boot-state'); SupportedClasses = @('secure-boot-state')
            AttemptedQueries = 1; SuccessfulQueries = $(if ($sbConfirmOk) { 1 } else { 0 })
            FailedQueries = $(if ($sbConfirmOk) { 0 } else { 1 }); ReturnedMemberCount = $(if ($sbConfirmOk) { 1 } else { 0 })
            CoverageBoundary = 'Boolean Secure Boot active flag only'; TerminationReason = $sbConfirmState
            EvidenceReferences = @('MS-PS-CONFIRMSBPOWER-001')
        }
        $globalGuid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
        $secDbGuid  = '{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}'
        $sbNames = @('SecureBoot', 'SetupMode', 'PK', 'KEK', 'db', 'dbx', 'dbDefault', 'dbt')
        $sbOkCount = 0; $sbFailCount = 0
        $hasGetSb = $null -ne (Get-Command -Name 'Get-SecureBootUEFI' -ErrorAction SilentlyContinue)
        if ($hasGetSb) {
            foreach ($n in $sbNames) {
                $g = if (@('db', 'dbx', 'dbt') -contains $n) { $secDbGuid } else { $globalGuid }
                $cls = Get-NvramClassification -Name $n -GuidText $g
                try {
                    $item = Get-SecureBootUEFI -Name $n -ErrorAction Stop
                    $sbOkCount++; $queriedOk += ($g + ':' + $n)
                    $byteLen = if ($null -ne $item -and $item.PSObject.Properties['Bytes'] -and $null -ne $item.Bytes) { [int]$item.Bytes.Length } else { 0 }
                    $permitted = $null; $valStatus = 'MetadataOnly'
                    if ($cls.policy -eq 'PermittedValue' -and $byteLen -eq 1) {
                        $b = [int]$item.Bytes[0]
                        if ($b -eq 0 -or $b -eq 1) { $permitted = $b; $valStatus = 'Observed' } else { $valStatus = 'Malformed' }
                    }
                    $observations += [ordered]@{
                        ObservationId = ('OBS-' + $n); FirmwareTargetId = $target.FirmwareTargetId; ObservationEpoch = $target.ObservationEpoch
                        FirmwareEntryId = ('FW-SB-' + $n.ToUpperInvariant())
                        VariableIdentity = [ordered]@{ NamespaceId = $g; ExactVariableName = $n }
                        Classification = $cls.class; NameEvidence = 'Get-SecureBootUEFI'; NamespaceEvidence = 'UEFI-210'
                        PresenceObservation = 'Present'; AccessResult = 'Success'; NativeError = (Get-Win32ErrorInfo -Code 0)
                        ObservedAttributes = [ordered]@{ raw = [string]$item.Attributes }
                        ObservedDataLength = $byteLen; ValueObservationStatus = $valStatus; PermittedObservedValue = $permitted
                        SensitivityClass = $cls.sensitivity; CollectionPolicy = $cls.policy
                        OwnershipAssessment = 'PlatformOwner'; ProtectionClass = $cls.protection
                        Supportability = 'SupportedReadOnly'; RecoveryAuthority = $cls.recovery; RemovalSupportStatus = $cls.removal
                        ResidualRisk = 'Read-only observation.'; EvidenceReferences = @('MS-PS-GETSECUREBOOTUEFI-001')
                    }
                }
                catch { $sbFailCount++; $inaccessible += ($g + ':' + $n) }
            }
        }
        $providerResults += [ordered]@{
            ProviderId = 'Get-SecureBootUEFI'; ProviderVersion = 'SecureBoot-module'
            ProviderSupportStatus = $(if ($hasGetSb) { 'Supported' } else { 'Unavailable' })
            RequestedClasses = @('secure-boot-state', 'secure-boot-database')
            SupportedClasses = @('secure-boot-state', 'secure-boot-database (omits dbr)')
            AttemptedQueries = $(if ($hasGetSb) { $sbNames.Count } else { 0 }); SuccessfulQueries = $sbOkCount; FailedQueries = $sbFailCount
            ReturnedMemberCount = $sbOkCount; CoverageBoundary = 'Accepted Secure Boot names only; dbr omitted'
            TerminationReason = $(if ($hasGetSb) { 'CompletedCandidateList' } else { 'CmdletUnavailable' })
            EvidenceReferences = @('MS-PS-GETSECUREBOOTUEFI-001')
        }
        $candidates = @(
            @{ Guid = $globalGuid; Name = 'BootOrder' }, @{ Guid = $globalGuid; Name = 'BootCurrent' },
            @{ Guid = $globalGuid; Name = 'BootNext' },  @{ Guid = $globalGuid; Name = 'Timeout' },
            @{ Guid = $globalGuid; Name = 'PlatformLang' }, @{ Guid = $globalGuid; Name = 'BootOptionSupport' },
            @{ Guid = $secDbGuid;  Name = 'dbr' },
            @{ Guid = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'; Name = 'DeviceLinkId' },
            @{ Guid = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'; Name = 'DeviceLinkJwtCompressed' },
            @{ Guid = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'; Name = 'DeviceLinkJwtLastWrite' },
            @{ Guid = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'; Name = 'DeviceLinkCreationTimeUtc' },
            @{ Guid = '{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01}'; Name = 'UEFISettingsCurrent' },
            @{ Guid = '{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01}'; Name = 'DfciSettingsCurrent' },
            @{ Guid = '{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}'; Name = 'DfciPermissionCurrent' },
            @{ Guid = '{DE6A8726-05DF-43CE-B600-92BD5D286CFD}'; Name = 'DfciIdentityCurrent' },
            @{ Guid = '{4123A1A9-6F50-4B58-9C3D-56FC24C6C89E}'; Name = 'DfciDeviceIdentifier' }
        )
        $apiOk = Initialize-NvramApi; $pOk = 0; $pFail = 0
        foreach ($cand in $candidates) {
            $cls = Get-NvramClassification -Name $cand.Name -GuidText $cand.Guid
            if ($cls.policy -eq 'DoNotCollect') {
                $excludedSensitive += ($cand.Guid + ':' + $cand.Name)
                $exclusions += [ordered]@{ NamespaceId = $cand.Guid; ExactVariableName = $cand.Name; SensitivityClass = $cls.sensitivity; CollectionPolicy = 'DoNotCollect'; Reason = 'Excluded by DATA-01 / FW-09 / I45' }
                $observations += [ordered]@{
                    ObservationId = ('OBS-' + $cand.Name); FirmwareTargetId = $target.FirmwareTargetId; ObservationEpoch = $target.ObservationEpoch
                    FirmwareEntryId = ('FW-EXCL-' + $cand.Name.ToUpperInvariant())
                    VariableIdentity = [ordered]@{ NamespaceId = $cand.Guid; ExactVariableName = $cand.Name }
                    Classification = $cls.class; NameEvidence = 'Catalogue'; NamespaceEvidence = 'Catalogue'
                    PresenceObservation = 'NotQueriedDoNotCollect'; AccessResult = 'ExcludedSensitive'; NativeError = (Get-Win32ErrorInfo -Code 0)
                    ObservedAttributes = $null; ObservedDataLength = $null; ValueObservationStatus = 'ExcludedSensitive'; PermittedObservedValue = $null
                    SensitivityClass = $cls.sensitivity; CollectionPolicy = 'DoNotCollect'
                    OwnershipAssessment = 'RequiresExternalEvidence'; ProtectionClass = $cls.protection
                    Supportability = 'ExcludedByPolicy'; RecoveryAuthority = $cls.recovery; RemovalSupportStatus = $cls.removal
                    ResidualRisk = 'Sensitive payload intentionally excluded.'; EvidenceReferences = @('V8-FW-SAFE03-MIGRATION-001')
                }
                continue
            }
            if (-not $apiOk) { $pFail++; $inaccessible += ($cand.Guid + ':' + $cand.Name); continue }
            $buf = New-Object byte[] 16384; $attrs = [uint32]0
            $read = [WimServicerFirmware]::GetFirmwareEnvironmentVariableEx($cand.Name, $cand.Guid, $buf, [uint32]16384, [ref]$attrs)
            $errCode = if ($read -eq 0) { [Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
            $errInfo = Get-Win32ErrorInfo -Code $errCode
            if ($read -eq 0 -and $errCode -eq 203) {
                $pOk++; $queriedOk += ($cand.Guid + ':' + $cand.Name); $presence = 'NotObservedInProviderScope'; $access = 'VariableNotObserved'; $valStatus = 'MetadataOnly'
            }
            elseif ($read -eq 0) {
                $pFail++; $inaccessible += ($cand.Guid + ':' + $cand.Name); $presence = 'Inaccessible'; $access = $errInfo.classification; $valStatus = 'NotAccessible'
            }
            else {
                $pOk++; $queriedOk += ($cand.Guid + ':' + $cand.Name); $presence = 'Present'; $access = 'Success'; $valStatus = 'MetadataOnly'
            }
            $permitted = $null
            if ($read -gt 0 -and $cls.policy -eq 'PermittedValue') {
                $permitted = ConvertTo-NvramPermittedValue -Name $cand.Name -Bytes ([byte[]]$buf[0..([int]$read - 1)])
                $valStatus = if ($null -ne $permitted) { 'Observed' } else { 'Malformed' }
            }
            $observations += [ordered]@{
                ObservationId = ('OBS-' + $cand.Name); FirmwareTargetId = $target.FirmwareTargetId; ObservationEpoch = $target.ObservationEpoch
                FirmwareEntryId = ('FW-CAND-' + $cand.Name.ToUpperInvariant())
                VariableIdentity = [ordered]@{ NamespaceId = $cand.Guid; ExactVariableName = $cand.Name }
                Classification = $cls.class; NameEvidence = 'Catalogue'; NamespaceEvidence = 'Catalogue'
                PresenceObservation = $presence; AccessResult = $access; NativeError = $errInfo
                ObservedAttributes = [ordered]@{ raw = $attrs; decoded = (Get-UefiAttributeNames -Attributes $attrs) }
                ObservedDataLength = $(if ($read -gt 0) { [int]$read } else { $null })
                ValueObservationStatus = $valStatus; PermittedObservedValue = $permitted
                SensitivityClass = $cls.sensitivity; CollectionPolicy = $cls.policy
                OwnershipAssessment = 'RequiresExternalEvidence'; ProtectionClass = $cls.protection
                Supportability = 'ReadOnlyCandidateProbe'; RecoveryAuthority = $cls.recovery; RemovalSupportStatus = $cls.removal
                ResidualRisk = 'Candidate-list observation never proves store-wide absence (FW-11/I48).'; EvidenceReferences = @('MS-WIN32-GETFWVAREX-001')
            }
        }
        $providerResults += [ordered]@{
            ProviderId = 'GetFirmwareEnvironmentVariableExW'; ProviderVersion = 'kernel32.dll'
            ProviderSupportStatus = $(if ($apiOk) { 'CandidateListOnly' } else { 'Unavailable' })
            RequestedClasses = @('boot-platform', 'secure-boot-database(dbr)', 'device-association', 'dfci-management')
            SupportedClasses = @('NamedCataloguedCandidatesOnly')
            AttemptedQueries = ($pOk + $pFail); SuccessfulQueries = $pOk; FailedQueries = $pFail
            ReturnedMemberCount = $pOk; CoverageBoundary = 'Named non-sensitive candidates only; NEVER full-store enumeration'
            TerminationReason = $(if ($apiOk) { 'CompletedCandidateList' } else { 'AddTypeUnavailable' })
            EvidenceReferences = @('MS-WIN32-GETFWVAREX-001', 'MS-WINERR-FW-001')
        }
        $coverage = [ordered]@{
            RequestedScope = @('boot-platform', 'secure-boot-state', 'secure-boot-database', 'device-association', 'dfci-management')
            KnownCandidateScope = @($candidates | ForEach-Object { $_.Guid + ':' + $_.Name })
            SupportedProviderScope = @('Confirm-SecureBootUEFI', 'Get-SecureBootUEFI(no dbr)', 'bcdedit /enum firmware', 'GetFirmwareEnvironmentVariableExW(candidates)')
            ObservedNamespaceScope = @($globalGuid, $secDbGuid, '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}', '{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01}', '{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}', '{DE6A8726-05DF-43CE-B600-92BD5D286CFD}', '{4123A1A9-6F50-4B58-9C3D-56FC24C6C89E}')
            SuccessfullyQueriedScope = $queriedOk; InaccessibleScope = $inaccessible; ExcludedSensitiveScope = $excludedSensitive
            UnobservableScope = $unobservable; CoverageClassification = $(if ($queriedOk.Count -gt 0) { 'CandidateListOnly' } else { 'Unavailable' })
        }
        $summary = [ordered]@{
            mode = $script:NvramModeEffective; coverage_classification = $coverage.CoverageClassification
            privilege_enabled = [bool]$enabled; observation_count = $observations.Count
            excluded_sensitive_count = $excludedSensitive.Count; inaccessible_count = $inaccessible.Count
        }
        if ($script:AuditMode) { return [ordered]@{ status = 'ok'; detail = 'audit-read-only-no-files'; data = $summary } }
        $runDir = Join-Path $script:NvramDir $script:RunId
        Ensure-PayloadDirectory -Path $runDir
        $invDoc = [ordered]@{
            schema_version = 'firmware-observation/1.0'; runtime_run_id = $script:RunId; firmware_catalogue_version = '1.0.0'
            firmware_catalogue_sha256 = $(if ($script:ConfigObject -and $script:ConfigObject.PSObject.Properties['firmware_catalogue_sha256']) { [string]$script:ConfigObject.firmware_catalogue_sha256 } else { '0' * 64 })
            firmware_target = $target; coverage_dimensions = $coverage; provider_results = $providerResults
            observations = $observations; exclusions = $exclusions
            residuals = @('Candidate-list enumeration never establishes store-wide absence (FW-11/I48).', 'No raw firmware payload (.bin) or AuthenticationMaterial exported (DATA-01/FW-09/I45).')
        }
        $invJson = $invDoc | ConvertTo-Json -Depth 10
        Write-JsonFileAtomic -Path (Join-Path $runDir 'inventory.json') -Json $invJson
        Write-JsonFileAtomic -Path (Join-Path $runDir 'coverage.json') -Json ($coverage | ConvertTo-Json -Depth 6)
        Write-JsonFileAtomic -Path (Join-Path $runDir 'provider-results.json') -Json ($providerResults | ConvertTo-Json -Depth 6)
        $jsonlLines = if ($observations.Count -gt 0) { (($observations | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 8 }) -join [char]10) + [char]10 } else { '' }
        [System.IO.File]::WriteAllText((Join-Path $runDir 'observations.jsonl'), $jsonlLines, (New-Object System.Text.UTF8Encoding($false)))
        $invSha = Get-Sha256StringHex -Text $invJson
        $pkgManifest = [ordered]@{ schema = 'wimservicer-firmware-package/1'; run_id = $script:RunId; inventory_sha256 = $invSha; files = @('inventory.json', 'coverage.json', 'observations.jsonl', 'provider-results.json', 'manifest.json'); raw_binary_dumps = $false; snapshot_classification = 'EvidenceSnapshotOnly' }
        Write-JsonFileAtomic -Path (Join-Path $runDir 'manifest.json') -Json ($pkgManifest | ConvertTo-Json -Depth 6)
        $summary['package_dir'] = $runDir; $summary['inventory_sha256'] = $invSha
        return [ordered]@{ status = 'ok'; detail = 'inventory-written-readonly'; data = $summary }
    }
    finally { Disable-NvramPrivilege }
}

function Invoke-NvramRecoveryAssessmentStep {
    if ($script:NvramModeEffective -notin @('Inventory', 'RecoveryAssessment')) {
        return [ordered]@{ status = 'skipped'; detail = ('recovery-assessment-skipped-mode-' + $script:NvramModeEffective) }
    }
    $assessment = [ordered]@{
        schema = 'wimservicer-firmware-recovery-assessment/1'; run_id = $script:RunId
        snapshot_classification = 'EvidenceSnapshotOnly'; automated_restoration_supported = $false
        objects = @(
            [ordered]@{ id = 'REC-FW-SNAPSHOT'; restoration_support = 'EvidenceSnapshotOnly'; authority = 'LocalOperator'; physical_access = $false },
            [ordered]@{ id = 'REC-FW-BOOT-ENTRIES'; restoration_support = 'RecoveryRequiresPhysicalAccess'; authority = 'PlatformOwner'; physical_access = $true },
            [ordered]@{ id = 'REC-FW-SECUREBOOT'; restoration_support = 'RecoveryRequiresVendor'; authority = 'OEMOrPlatformOwner'; physical_access = $true },
            [ordered]@{ id = 'REC-FW-C32-DEVICELINK'; restoration_support = 'RecoveryRequiresAdministrator'; authority = 'OrganizationAdmin'; physical_access = $false },
            [ordered]@{ id = 'REC-FW-C33-DFCI'; restoration_support = 'RecoveryRequiresVendor'; authority = 'OrganizationAdminAndOEM'; physical_access = $true }
        )
    }
    if (-not $script:AuditMode) {
        $runDir = Join-Path $script:NvramDir $script:RunId
        Ensure-PayloadDirectory -Path $runDir
        Write-JsonFileAtomic -Path (Join-Path $runDir 'recovery-assessment.json') -Json ($assessment | ConvertTo-Json -Depth 6)
    }
    return [ordered]@{ status = 'ok'; detail = 'recovery-assessment-readonly'; data = $assessment }
}

function Invoke-NvramCompareStep {
    if ([string]::IsNullOrWhiteSpace($BaselineObservation) -or [string]::IsNullOrWhiteSpace($CurrentObservation)) {
        Write-PayloadEvidence -Level 'error' -Message 'Compare refused: -BaselineObservation and -CurrentObservation are required' -Data $null
        return 1
    }
    if ([string]::IsNullOrWhiteSpace($BaselineObservationHash) -or [string]::IsNullOrWhiteSpace($CurrentObservationHash)) {
        Write-PayloadEvidence -Level 'error' -Message 'Compare refused: SHA-256 hashes are required' -Data $null
        return 1
    }
    if (-not (Test-Path -LiteralPath $BaselineObservation -PathType Leaf) -or -not (Test-Path -LiteralPath $CurrentObservation -PathType Leaf)) {
        Write-PayloadEvidence -Level 'error' -Message 'Compare refused: observation file missing' -Data $null
        return 1
    }
    $bRaw = [System.IO.File]::ReadAllText($BaselineObservation); $cRaw = [System.IO.File]::ReadAllText($CurrentObservation)
    $bSha = Get-Sha256StringHex -Text $bRaw; $cSha = Get-Sha256StringHex -Text $cRaw
    if ($bSha -ne $BaselineObservationHash.Trim().ToLowerInvariant() -or $cSha -ne $CurrentObservationHash.Trim().ToLowerInvariant()) {
        Write-PayloadEvidence -Level 'error' -Message 'Compare refused: SnapshotHashMismatch' -Data @{ baseline_sha = $bSha; current_sha = $cSha }
        return 1
    }
    $bDoc = $bRaw | ConvertFrom-Json; $cDoc = $cRaw | ConvertFrom-Json
    $compat = 'Compatible'
    if ($bDoc.firmware_target.FirmwareTargetId -ne $cDoc.firmware_target.FirmwareTargetId) {
        if (-not $CrossPlatformComparison) { Write-PayloadEvidence -Level 'error' -Message 'Compare refused: IncompatibleTarget without -CrossPlatformComparison' -Data $null; return 1 }
        $compat = 'IncompatibleTarget'
    }
    elseif ($bDoc.firmware_target.FirmwareRevision -ne $cDoc.firmware_target.FirmwareRevision) { $compat = 'RevisionChanged' }
    $bTime = $bDoc.firmware_target.PSObject.Properties['ObservationTimeUtc']; $cTime = $cDoc.firmware_target.PSObject.Properties['ObservationTimeUtc']
    $bAt = [System.DateTimeOffset]::MinValue; $cAt = [System.DateTimeOffset]::MinValue
    if ($compat -eq 'Compatible' -and $bTime -and $cTime -and [System.DateTimeOffset]::TryParse([string]$bTime.Value, [ref]$bAt) -and
        [System.DateTimeOffset]::TryParse([string]$cTime.Value, [ref]$cAt) -and $cAt -lt $bAt) { $compat = 'StaleObservation' }
    # BEGIN nvram-snapshot-diff (identical in the host servicer and this payload)
    # UEFI variable names are case-sensitive, so identity is compared ordinally.
    $bMap = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $cMap = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($o in @($bDoc.observations)) { $bMap[($o.VariableIdentity.NamespaceId + '|' + $o.VariableIdentity.ExactVariableName)] = $o }
    foreach ($o in @($cDoc.observations)) { $cMap[($o.VariableIdentity.NamespaceId + '|' + $o.VariableIdentity.ExactVariableName)] = $o }
    # A variable a snapshot could not query is unreadable there, not gone.
    $bBlind = @(); $cBlind = @()
    if ($bDoc.PSObject.Properties['coverage_dimensions'] -and $bDoc.coverage_dimensions.PSObject.Properties['InaccessibleScope']) { $bBlind = @($bDoc.coverage_dimensions.InaccessibleScope) }
    if ($cDoc.PSObject.Properties['coverage_dimensions'] -and $cDoc.coverage_dimensions.PSObject.Properties['InaccessibleScope']) { $cBlind = @($cDoc.coverage_dimensions.InaccessibleScope) }
    $field = {
        param($o, [string] $name)
        if ($name -eq 'Attributes') {
            $a = $o.PSObject.Properties['ObservedAttributes']
            if ($a -and $null -ne $a.Value -and $a.Value.PSObject.Properties['raw']) { return [string]$a.Value.raw }
            return ''
        }
        $property = $o.PSObject.Properties[$name]
        if ($property) { return [string]$property.Value }
        return ''
    }
    $diffs = @()
    foreach ($k in @(@($bMap.Keys) + @($cMap.Keys) | Sort-Object -Unique -CaseSensitive)) {
        $parts = $k -split '\|', 2; $b = $bMap[$k]; $c = $cMap[$k]
        $scopeKey = $parts[0] + ':' + $parts[1]
        $reason = $compat
        if ($null -eq $b) {
            $cls = 'NewlyObserved'; $bs = 'AbsentFromSnapshot'; $cs = [string]$c.PresenceObservation
            if ($bBlind -ccontains $scopeKey) { $cls = 'AccessChanged'; $bs = 'Inaccessible' }
        }
        elseif ($null -eq $c) {
            $cls = 'NoLongerObserved'; $bs = [string]$b.PresenceObservation; $cs = 'AbsentFromSnapshot'
            if ($cBlind -ccontains $scopeKey) { $cls = 'AccessChanged'; $cs = 'Inaccessible' }
        }
        elseif ($b.AccessResult -ne $c.AccessResult) { $cls = 'AccessChanged'; $bs = [string]$b.AccessResult; $cs = [string]$c.AccessResult }
        else {
            $bs = [string]$b.PresenceObservation; $cs = [string]$c.PresenceObservation
            if ($bs -ne $cs) {
                $cls = 'UnexpectedChange'
                # The firmware deletes BootNext once it has used it (UEFI 2.10 section 3.1).
                if ($parts[1] -ceq 'BootNext' -and $parts[0] -eq '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}' -and $bs -eq 'Present' -and $cs -eq 'NotObservedInProviderScope') {
                    $cls = 'ExpectedChange'; $reason = "$compat; BootNext is consumed at boot"
                }
            }
            else {
                $changed = @()
                foreach ($name in @('PermittedObservedValue', 'ObservedDataLength', 'Attributes')) {
                    $before = & $field $b $name; $after = & $field $c $name
                    if ($before -cne $after) { $changed += ('{0} {1} -> {2}' -f $name, $before, $after) }
                }
                if ($changed.Count -gt 0) { $cls = 'UnexpectedChange'; $reason = "$compat; changed: $($changed -join ', ')" }
                elseif ((& $field $b 'Classification') -cne (& $field $c 'Classification')) { $cls = 'Incomparable'; $reason = "$compat; the snapshots classify this variable differently" }
                else { $cls = 'Unchanged' }
            }
        }
        $diffs += [ordered]@{ NamespaceId = $parts[0]; ExactVariableName = $parts[1]; Classification = $cls; BaselineStatus = $bs; CurrentStatus = $cs; Reason = $reason }
    }
    # END nvram-snapshot-diff
    $cmp = [ordered]@{
        schema_version = 'firmware-comparison/1.0'; comparison_id = ('CMP-' + $script:RunId)
        cross_platform_comparison = [bool]$CrossPlatformComparison
        baseline_snapshot_sha256 = $bSha; current_snapshot_sha256 = $cSha
        baseline_firmware_target_id = [string]$bDoc.firmware_target.FirmwareTargetId
        current_firmware_target_id = [string]$cDoc.firmware_target.FirmwareTargetId
        baseline_epoch = [string]$bDoc.firmware_target.ObservationEpoch; current_epoch = [string]$cDoc.firmware_target.ObservationEpoch
        compatibility_status = $compat; variable_diffs = $diffs; lifecycle_verifications = @()
        boot_integrity_assessment = [ordered]@{ BootAssessmentStatus = 'ObservationOnly'; BootEntryEvidence = @(); SecureBootEvidence = @(); ExpectedConfiguration = 'BaselineSnapshot'; ObservedConfiguration = 'CurrentSnapshot'; UnexpectedChanges = @($diffs | Where-Object { $_.Classification -eq 'UnexpectedChange' } | ForEach-Object { $_.NamespaceId + ':' + $_.ExactVariableName }); RecoveryDependency = 'External'; ResidualRisk = 'Visibility change does not prove physical storage change.' }
        residuals = @('Comparison is strictly read-only.')
    }
    if (-not $script:AuditMode) {
        $runDir = Join-Path $script:NvramDir $script:RunId
        Ensure-PayloadDirectory -Path $runDir
        Write-JsonFileAtomic -Path (Join-Path $runDir 'comparison.json') -Json ($cmp | ConvertTo-Json -Depth 8)
    }
    return 0
}

function Invoke-NvramLifecycleVerifyStep {
    if ([string]::IsNullOrWhiteSpace($AdminLifecycleEvidence) -or -not (Test-Path -LiteralPath $AdminLifecycleEvidence -PathType Leaf)) {
        Write-PayloadEvidence -Level 'error' -Message 'VerifyLifecycle refused: -AdminLifecycleEvidence JSON is required' -Data $null
        return 1
    }
    $evRaw = [System.IO.File]::ReadAllText($AdminLifecycleEvidence)
    $evSha = Get-Sha256StringHex -Text $evRaw
    $ev = $evRaw | ConvertFrom-Json
    $outcome = 'RemovalOutcomeInconclusive'
    $preVal = $null; $postVal = $null; $doneVal = $null
    if ($ev.PSObject.Properties['pre_presence'] -and $ev.PSObject.Properties['post_presence'] -and $ev.PSObject.Properties['authorized_operation_completed']) {
        $pre = [string]$ev.pre_presence; $post = [string]$ev.post_presence
        $preVal = $pre; $postVal = $post
        # Only a JSON boolean counts: the string "false" would cast to $true.
        if ($ev.authorized_operation_completed -is [bool]) {
            $doneVal = [bool]$ev.authorized_operation_completed
            if (-not $doneVal) { $outcome = 'RemovalVerificationPending' }
            elseif ($pre -eq 'Present' -and $post -eq 'NotObservedInProviderScope') { $outcome = 'RemovalVerifiedWithinScope' }
            elseif ($pre -eq 'Present' -and $post -eq 'Present') { $outcome = 'ResidualStateObserved' }
            elseif ($pre -eq 'NotObservedInProviderScope' -and $post -eq 'Present') { $outcome = 'StateReappeared' }
        }
    }
    $record = [ordered]@{
        schema = 'wimservicer-firmware-lifecycle-verification/1'
        run_id = [string]$script:RunId
        outcome = $outcome
        evidence_path = [string]$AdminLifecycleEvidence
        evidence_sha256 = $evSha
        pre_presence = $preVal
        post_presence = $postVal
        authorized_operation_completed = $doneVal
        residuals = @('Lifecycle verification evaluates submitted evidence only; no firmware writes performed.')
    }
    if ((-not $script:AuditMode) -and (-not [string]::IsNullOrWhiteSpace([string]$script:NvramDir)) -and (-not [string]::IsNullOrWhiteSpace([string]$script:RunId))) {
        $runDir = Join-Path $script:NvramDir $script:RunId
        Ensure-PayloadDirectory -Path $runDir
        Write-JsonFileAtomic -Path (Join-Path $runDir 'lifecycle-verification.json') -Json ($record | ConvertTo-Json -Depth 6)
    }
    Write-PayloadEvidence -Level 'info' -Message ('lifecycle verification outcome: ' + $outcome) -Data @{ outcome = $outcome; evidence_sha256 = $evSha }
    return 0
}

function Invoke-BcdEditEnumStep {
    # Read-only firmware boot entry listing; evidence only, never parsed into deletions.
    $exe = Join-Path $env:SystemRoot 'System32\bcdedit.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return [ordered]@{ status = 'blocked'; detail = 'bcdedit-not-present' } }
    $outFile = ''
    $errFile = ''
    try {
        $argList = [string[]]@('/enum', 'firmware')
        $raw = ''
        $errRaw = ''
        if ($script:AuditMode) {
            # Audit captures in memory: no temporary files.
            $run = Invoke-CapturedProcess -FilePath $exe -Arguments ($argList -join ' ') -TimeoutMs 60000
            $exitCode = $(if ($run.Finished) { $run.ExitCode } else { 'timeout' })
            $raw = $run.StdOut; $errRaw = $run.StdErr
        }
        else {
            $base = Join-Path $env:TEMP ('wimservicer-bcdedit-' + [Guid]::NewGuid().ToString('N'))
            $outFile = $base + '.txt'; $errFile = $base + '.err'
            $proc = Start-Process -FilePath $exe -ArgumentList $argList -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru -WindowStyle Hidden -Wait -ErrorAction Stop
            $exitCode = $proc.ExitCode
            if (Test-Path -LiteralPath $outFile -PathType Leaf) { $raw = [System.IO.File]::ReadAllText($outFile) }
            if (Test-Path -LiteralPath $errFile -PathType Leaf) { $errRaw = [System.IO.File]::ReadAllText($errFile) }
        }
        $text = [string]$raw; if ($text.Length -gt 65536) { $text = $text.Substring(0, 65536) }
        $errText = ([string]$errRaw).Trim(); if ($errText.Length -gt 4096) { $errText = $errText.Substring(0, 4096) }
        $target = $null
        if (-not $script:AuditMode) {
            $target = Join-Path $script:LogDir ('bcdedit-' + $script:RunId + '.txt')
            Ensure-PayloadDirectory -Path $script:LogDir
            [System.IO.File]::WriteAllText($target, $text, (New-Object System.Text.UTF8Encoding($false)))
            $mirror = Join-Path $script:ProgramDataDir ('bcdedit-' + $script:RunId + '.txt')
            [System.IO.File]::WriteAllText($mirror, $text, (New-Object System.Text.UTF8Encoding($false)))
        }
        $status = 'ok'
        $detail = 'bcdedit /enum firmware exit=' + $exitCode
        if ($exitCode -ne 0) {
            $status = 'failed'
            if ($errText) { $detail = $detail + '; stderr=' + $errText }
        }
        return [ordered]@{ status = $status; detail = $detail; data = @{ output_path = $target; output_sha256 = $(if ($text) { Get-Sha256StringHex -Text $text }); stderr = $errText } }
    }
    catch { return [ordered]@{ status = 'failed'; detail = ('bcdedit failed: ' + $_.Exception.Message) } }
    finally {
        foreach ($temporary in @($outFile, $errFile)) {
            try { if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue } } catch { }
        }
    }
}

function Invoke-PolicyVerifyStep {
    # Post-boot runtime readback of staged policy values (report only, never a write).
    $values = @()
    if ($null -ne $script:ConfigObject -and $script:ConfigObject.PSObject.Properties['verify_values']) {
        $values = @($script:ConfigObject.verify_values)
    }
    if ($values.Count -eq 0) { return [ordered]@{ status = 'skipped'; detail = 'no-verify-values-configured' } }
    $results = @()
    $mismatch = 0
    foreach ($v in $values) {
        $hive = 'HKLM'
        if ($v.PSObject.Properties['hive'] -and [string]$v.hive -eq 'HKCU') { $hive = 'HKCU' }
        $regPath = $hive + ':\' + [string]$v.path
        $expected = [string]$v.data
        $present = $false
        $actualText = ''
        try {
            $key = Get-Item -LiteralPath $regPath -ErrorAction Stop
            if (@($key.GetValueNames()) -contains [string]$v.name) {
                $present = $true
                $actual = $key.GetValue([string]$v.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $actualText = [string]$actual
            }
        }
        catch { $present = $false }
        $match = $false
        if ($present) { if ($actualText -eq $expected) { $match = $true } }
        if (-not $match) { $mismatch = $mismatch + 1 }
        $results += [ordered]@{ path = $regPath; name = [string]$v.name; present = $present; expected = $expected; actual = $actualText; match = $match }
    }
    $status = 'ok'
    if ($mismatch -gt 0) { $status = 'failed' }
    return [ordered]@{ status = $status; detail = ('verified=' + ($values.Count - $mismatch) + '; mismatched=' + $mismatch); data = @{ values = $results } }
}

function Invoke-NetworkVerifyStep {
    # Opt-in and failure-tolerant: no default targets, no dependency, never gates the run.
    if (-not $AllowNetworkVerify) { return [ordered]@{ status = 'skipped'; detail = 'network-verify-not-opted-in' } }
    $targets = @()
    if ($null -ne $script:ConfigObject -and $script:ConfigObject.PSObject.Properties['network_verify_targets']) {
        $targets = @($script:ConfigObject.network_verify_targets)
    }
    $targets = @($targets | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($targets.Count -eq 0) { return [ordered]@{ status = 'skipped'; detail = 'no-targets-configured' } }
    $results = @()
    foreach ($target in $targets) {
        $text = [string]$target
        $hostName = $text
        $port = 443
        $idx = $text.LastIndexOf(':')
        $parsed = $false
        if ($idx -gt 0) {
            $portCandidate = 0
            if ([int]::TryParse($text.Substring($idx + 1), [ref]$portCandidate) -and $portCandidate -gt 0 -and $portCandidate -le 65535) {
                $hostName = $text.Substring(0, $idx)
                $port = $portCandidate
                $parsed = $true
            }
        }
        $reachable = $false
        $note = ''
        if (-not $parsed) { $note = 'invalid-target-format' }
        elseif ([string]::IsNullOrWhiteSpace($hostName)) { $note = 'invalid-host' }
        else {
            $client = New-Object System.Net.Sockets.TcpClient
            try {
                $async = $client.BeginConnect($hostName, $port, $null, $null)
                $done = $async.AsyncWaitHandle.WaitOne(3000, $false)
                if ($done -and $client.Connected) { $reachable = $true }
                else { $note = 'connect-timeout-or-refused' }
                try { $client.EndConnect($async) } catch { }
            }
            catch { $note = 'connect-error' }
            finally { $client.Close() }
        }
        $results += [ordered]@{ target = $text; reachable = $reachable; note = $note }
    }
    # Failure-tolerant: per-target reachability is reported, the step itself succeeds.
    return [ordered]@{ status = 'ok'; detail = ('targets=' + $results.Count); data = @{ results = $results } }
}


function Load-PayloadConfig {
    if ([string]::IsNullOrEmpty($Config)) { throw 'Config path is required.' }
    if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) { throw ('Config not found: ' + $Config) }
    $raw = Get-Content -LiteralPath $Config -Raw -Encoding UTF8
    $cfg = $raw | ConvertFrom-Json
    $script:ConfigObject = $cfg
    if ($cfg.PSObject.Properties['budget_seconds']) { $script:BudgetSeconds = [int]$cfg.budget_seconds }
    if ($cfg.PSObject.Properties['step_timeout_seconds']) { $script:StepTimeoutSeconds = [int]$cfg.step_timeout_seconds }
    $configMode = 'Off'
    if ($cfg.PSObject.Properties['nvram_mode']) { $configMode = [string]$cfg.nvram_mode }
    if ($script:NvramModeParamBound) { $script:NvramModeEffective = $NvramMode }
    else { $script:NvramModeEffective = $configMode }
    if ($script:NvramModeEffective -notin @('Off', 'Inventory', 'RecoveryAssessment', 'Compare', 'VerifyLifecycle')) {
        throw ('Refused deprecated/unsupported NvramMode: ' + $script:NvramModeEffective)
    }
    return $cfg
}

function Get-StepTypeById {
    param([string] $StepId)
    if ($null -eq $script:ConfigObject) { return '' }
    if (-not $script:ConfigObject.PSObject.Properties['steps']) { return '' }
    foreach ($stepDef in @($script:ConfigObject.steps)) {
        if ([string]$stepDef.id -eq $StepId) { return [string]$stepDef.type }
    }
    return ''
}

function Invoke-ChildStep {
    # Child mode dispatcher: one step per process, one JSON result line on stdout.
    $null = Load-PayloadConfig
    $type = Get-StepTypeById -StepId $Step
    if ([string]::IsNullOrEmpty($type)) { $type = $Step }
    $result = $null
    switch ($type) {
        'nvram_inventory' { $result = Invoke-NvramInventoryStep; break }
        'nvram_recovery_assessment' { $result = Invoke-NvramRecoveryAssessmentStep; break }
        'bcdedit_enum' { $result = Invoke-BcdEditEnumStep; break }
        'verify_policy' { $result = Invoke-PolicyVerifyStep; break }
        'network_verify' { $result = Invoke-NetworkVerifyStep; break }
        default { $result = [ordered]@{ status = 'blocked'; detail = ('unknown-step:' + $Step) }; break }
    }
    $line = [ordered]@{
        step            = $Step
        run_id          = $script:RunId
        payload_version = $script:PayloadVersion
        self_hash       = $script:SelfHash
        status          = [string]$result.status
        detail          = [string]$result.detail
    }
    if ($result.Contains('data')) { $line['data'] = $result['data'] }
    Write-Output ($line | ConvertTo-Json -Compress -Depth 8)
    if ([string]$result.status -eq 'failed') { exit 1 }
    exit 0
}

function Invoke-CapturedProcess {
    # Audit mode: the child's output stays in memory, so nothing is written to disk.
    param([string] $FilePath, [string] $Arguments, [int] $TimeoutMs)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMs)) {
            try { $process.Kill() } catch { }
            return @{ Finished = $false; ExitCode = $null; StdOut = ''; StdErr = '' }
        }
        return @{ Finished = $true; ExitCode = $process.ExitCode; StdOut = [string]$out.Result; StdErr = [string]$err.Result }
    }
    finally { $process.Dispose() }
}

function Invoke-StepChildProcess {
    param([string] $StepId)
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $outPath = ''
    $errPath = ''
    if (-not $script:AuditMode) {
        $workDir = Join-Path $script:ProgramDataDir ('steps\' + $script:RunId)
        Ensure-PayloadDirectory -Path $workDir
        $outPath = Join-Path $workDir ($StepId + '.out.json')
        $errPath = Join-Path $workDir ($StepId + '.err.log')
    }
    $argList = @(
        '-NoLogo', '-NoProfile', '-NonInteractive',
        '-File', ('"{0}"' -f $PSCommandPath),
        '-Step', ('"{0}"' -f $StepId),
        '-RunId', ('"{0}"' -f $script:RunId),
        '-Config', ('"{0}"' -f $Config),
        '-NvramMode', $script:NvramModeEffective
    )
    if ($script:AuditMode) { $argList += '-Audit' }
    if ($AllowNetworkVerify) { $argList += '-AllowNetworkVerify' }
    $timeoutMs = $script:StepTimeoutSeconds * 1000
    $attempt = 0
    $lastOutcome = $null
    while ($attempt -lt 2) {
        $attempt = $attempt + 1
        try {
            $raw = ''
            $exitCode = $null
            if ($script:AuditMode) {
                $run = Invoke-CapturedProcess -FilePath $exe -Arguments ($argList -join ' ') -TimeoutMs $timeoutMs
                $finished = $run.Finished
                $exitCode = $run.ExitCode
                $raw = $run.StdOut
            }
            else {
                $proc = Start-Process -FilePath $exe -ArgumentList ([string[]]$argList) -RedirectStandardOutput $outPath -RedirectStandardError $errPath -PassThru -WindowStyle Hidden -ErrorAction Stop
                $null = $proc.Handle   # Windows PowerShell can otherwise report an empty ExitCode.
                $finished = $proc.WaitForExit($timeoutMs)
                if (-not $finished) { try { $proc.Kill() } catch { } }
                else { $exitCode = $proc.ExitCode }
            }
            if (-not $finished) {
                $lastOutcome = @{ status = 'timeout'; detail = ('step exceeded ' + $script:StepTimeoutSeconds + 's'); attempt = $attempt }
            }
            else {
                $status = 'failed'
                $detail = 'no-step-output'
                try {
                    if (-not $script:AuditMode -and (Test-Path -LiteralPath $outPath -PathType Leaf)) { $raw = [System.IO.File]::ReadAllText($outPath) }
                    $lastLine = ''
                    foreach ($line in ($raw -split "`r?`n")) { if (-not [string]::IsNullOrWhiteSpace($line)) { $lastLine = $line } }
                    if (-not [string]::IsNullOrWhiteSpace($lastLine)) {
                        $parsed = $lastLine | ConvertFrom-Json
                        $status = [string]$parsed.status
                        $detail = [string]$parsed.detail
                    }
                }
                catch { $status = 'failed'; $detail = 'unparseable-step-output' }
                if ($exitCode -ne 0) {
                    if ($status -eq 'ok' -or $status -eq 'skipped' -or $status -eq 'blocked') { $status = 'failed'; $detail = ('exit-code-' + $exitCode + ': ' + $detail) }
                }
                $lastOutcome = @{ status = $status; detail = $detail; attempt = $attempt; exit_code = $exitCode }
            }
        }
        catch { $lastOutcome = @{ status = 'failed'; detail = ('launch-failed: ' + $_.Exception.Message); attempt = $attempt } }
        if ($lastOutcome.status -ne 'failed' -and $lastOutcome.status -ne 'timeout') { break }
        if ($attempt -lt 2) {
            if (Test-PayloadBudgetExceeded) { break }
            Start-Sleep -Seconds 2
        }
    }
    return $lastOutcome
}

function Invoke-PayloadMain {
    $cfg = Load-PayloadConfig
    Write-PayloadEvidence -Level 'info' -Message 'first-boot payload starting' -Data @{
        audit             = $script:AuditMode
        nvram_mode        = $script:NvramModeEffective
        config            = $Config
        budget_seconds    = $script:BudgetSeconds
        step_timeout      = $script:StepTimeoutSeconds
        window            = 'OperatorInvoked'
    }
    $identity = Get-PayloadIdentity
    $lock = $null
    if (-not $script:AuditMode) {
        # Audit writes nothing, so it neither takes the lock nor honours the marker.
        $lock = Enter-PayloadRunLock
        if ($null -eq $lock) {
            Write-PayloadEvidence -Level 'warn' -Message 'refused: another run is in progress on this machine' -Data @{ reason = 'run-lock-held' }
            exit 1
        }
        $marker = Read-StateMarker
        $check = Test-StateMarkerCurrent -Marker $marker -Identity $identity
        $priorRun = ''
        if ($null -ne $marker -and $marker.PSObject.Properties['run_id']) { $priorRun = [string]$marker.run_id }
        if ($check.Current) {
            Write-PayloadEvidence -Level 'info' -Message ('short-circuit: completed marker from run ' + $priorRun) -Data @{ reason = 'completed-marker-present' }
            Write-PayloadEventLogSummary -Message ('WimServicer first-boot payload short-circuited (completed marker, prior run ' + $priorRun + ')')
            $lock.ReleaseMutex()
            exit 0
        }
        if ($null -ne $marker) { Write-PayloadEvidence -Level 'info' -Message ('earlier marker from run ' + $priorRun + ' does not count: ' + $check.Reason) -Data @{ reason = $check.Reason } }
        # An interrupted run leaves this marker; the next run repeats every step.
        try { Write-StateMarker -Status 'in_progress' -Summary @{} -Identity $identity }
        catch { Write-PayloadEvidence -Level 'error' -Message ('state marker write failed: ' + $_.Exception.Message) -Data $null }
    }
    $steps = @()
    if ($cfg.PSObject.Properties['steps']) { $steps = @($cfg.steps) }
    $outcomes = @()
    $deferred = 0
    $failedCount = 0
    $timeoutCount = 0
    $blockedCount = 0
    foreach ($stepDef in $steps) {
        if (Test-PayloadBudgetExceeded) {
            $deferred = $deferred + 1
            $outcomes += [ordered]@{ id = [string]$stepDef.id; type = [string]$stepDef.type; window = 'OperatorInvoked'; status = 'deferred-budget-exhausted'; detail = 'wall-clock budget exceeded before step start'; attempts = 0; duration_ms = 0 }
            Write-PayloadEvidence -Level 'warn' -Message ('step deferred (budget): ' + [string]$stepDef.id) -Data $null
            continue
        }
        $stepId = [string]$stepDef.id
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $outcome = Invoke-StepChildProcess -StepId $stepId
        $sw.Stop()
        $attempts = 0
        if ($outcome.ContainsKey('attempt')) { $attempts = [int]$outcome.attempt }
        $rec = [ordered]@{
            id          = $stepId
            type        = [string]$stepDef.type
            window      = 'OperatorInvoked'
            status      = [string]$outcome.status
            detail      = [string]$outcome.detail
            attempts    = $attempts
            duration_ms = [int]$sw.ElapsedMilliseconds
        }
        $outcomes += $rec
        if ($outcome.status -eq 'failed') { $failedCount = $failedCount + 1 }
        if ($outcome.status -eq 'timeout') { $timeoutCount = $timeoutCount + 1 }
        if ($outcome.status -eq 'blocked') { $blockedCount = $blockedCount + 1 }
        Write-PayloadEvidence -Level 'info' -Message ('step ' + $stepId + ': ' + [string]$outcome.status) -Data $rec
    }
    $overall = 'completed'
    if ($failedCount -gt 0 -or $timeoutCount -gt 0) { $overall = 'completed_with_failures' }
    if ($deferred -gt 0 -and $overall -eq 'completed') { $overall = 'completed_with_deferrals' }
    if ($blockedCount -gt 0 -and $overall -eq 'completed') { $overall = 'completed_with_blocked' }
    if ($script:AuditMode) { $overall = 'audit' }
    $report = [ordered]@{
        schema               = 'wimservicer-firstboot-report/1'
        run_id               = $script:RunId
        payload_version      = $script:PayloadVersion
        self_hash            = $script:SelfHash
        servicer_sha256      = $script:ServicerSha256
        audit                = $script:AuditMode
        window               = 'OperatorInvoked'
        auto_run             = 'DeferredBlocked'
        nvram_mode_effective = $script:NvramModeEffective
        started_utc          = $script:StartTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        finished_utc         = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        overall              = $overall
        steps                = $outcomes
        limitations          = @(
            'Local state only: no server-side enrollment, tenant record or hardware-attested state is changed.',
            'Operator-run: this reflects state at run time, not a first-boot observation.',
            'Firmware evidence is strictly read-only (v8.0.0 SAFE-03/FW-15); candidate-list absence never proves store-wide absence.'
        )
    }
    $reportJson = $report | ConvertTo-Json -Depth 8
    if ($script:AuditMode) {
        Write-Output $reportJson
    }
    else {
        try {
            Ensure-PayloadDirectory -Path $script:LogDir
            Ensure-PayloadDirectory -Path $script:ProgramDataDir
            Write-JsonFileAtomic -Path (Join-Path $script:LogDir ('report-' + $script:RunId + '.json')) -Json $reportJson
            Write-JsonFileAtomic -Path (Join-Path $script:ProgramDataDir ('report-' + $script:RunId + '.json')) -Json $reportJson
        }
        catch { Write-PayloadEvidence -Level 'error' -Message ('report write failed: ' + $_.Exception.Message) -Data $null }
        try { Write-StateMarker -Status $overall -Summary @{ steps = $outcomes.Count; failed = $failedCount; timeouts = $timeoutCount; deferred = $deferred; blocked = $blockedCount } -Identity $identity }
        catch { Write-PayloadEvidence -Level 'error' -Message ('state marker write failed: ' + $_.Exception.Message) -Data $null }
        Write-PayloadEventLogSummary -Message ('WimServicer first-boot payload finished: overall=' + $overall + '; steps=' + $outcomes.Count + '; failed=' + $failedCount + '; audit=' + $script:AuditMode)
    }
    Write-PayloadEvidence -Level 'info' -Message ('first-boot payload finished: ' + $overall) -Data @{ failed = $failedCount; timeouts = $timeoutCount; deferred = $deferred }
    if ($null -ne $lock) { $lock.ReleaseMutex() }
    exit 0
}

if ($NvramMode -eq 'Compare') {
    $restoreExit = 0
    try { $restoreExit = Invoke-NvramCompareStep }
    catch { Write-PayloadEvidence -Level 'error' -Message ('compare mode failed: ' + $_.Exception.Message) -Data $null; $restoreExit = 1 }
    exit $restoreExit
}
if ($NvramMode -eq 'VerifyLifecycle') {
    $restoreExit = 0
    try { $restoreExit = Invoke-NvramLifecycleVerifyStep }
    catch { Write-PayloadEvidence -Level 'error' -Message ('verify-lifecycle mode failed: ' + $_.Exception.Message) -Data $null; $restoreExit = 1 }
    exit $restoreExit
}
if (-not [string]::IsNullOrEmpty($Step)) {
    try { Invoke-ChildStep }
    catch { Write-Output (([ordered]@{ step = $Step; run_id = $script:RunId; payload_version = $script:PayloadVersion; self_hash = $script:SelfHash; status = 'failed'; detail = ('child-dispatch-failed: ' + $_.Exception.Message) }) | ConvertTo-Json -Compress -Depth 6); exit 1 }
    exit 0
}
try { Invoke-PayloadMain }
catch { Write-PayloadEvidence -Level 'error' -Message ('payload main failed: ' + $_.Exception.Message) -Data $null; exit 1 }
exit 0
'@
    # Byte-stability: the emitted payload is a pure function of this fixed template and the
    # servicer SHA-256. No timestamp, run id, path or random value is substituted.
    if ($payloadTemplate.IndexOf('__WIM_SERVICER_SHA256__', [System.StringComparison]::Ordinal) -lt 0) {
        throw 'First-boot payload template is missing its servicer hash placeholder.'
    }
    $payloadText = $payloadTemplate.Replace('__WIM_SERVICER_SHA256__', $ServicerSha256)
    if ($payloadText.IndexOf('__WIM_SERVICER_SHA256__', [System.StringComparison]::Ordinal) -ge 0) {
        throw 'First-boot payload placeholder substitution left a residual token.'
    }
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($payloadText)
    $payloadSha = Get-Sha256StringHex -Text $payloadText

    $verifyRows = @(ConvertTo-VerificationRows -Values $VerifyValues)
    $collectionKeys = @(Get-VerificationCollectionKeys -Rows $verifyRows)
    $targets = @()
    foreach ($t in @($NetworkVerifyTargets)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$t)) { $targets += [string]$t }
    }

    $fwCatFile = Join-Path $PSScriptRoot 'catalog\firmware.json'
    $fwCatSha = ''
    if (Test-Path -LiteralPath $fwCatFile -PathType Leaf) {
        $fwCatSha = (Get-Sha256FileHex -Path $fwCatFile).ToLowerInvariant()
    }
    elseif ($NvramMode -ne 'Off') {
        throw "First-boot staging refused: -NvramMode $NvramMode requires catalog\firmware.json adjacent to the servicer."
    }
    # R06/EXEC-01: the payload is unsigned and no ExecutionPolicy override is
    # ever used, so no first-boot window has a compliant execution method.
    $autoRunReason = 'No compliant automatic execution method (unsigned payload; no ExecutionPolicy override). Nothing is registered to run; run Verify-AfterSetup.cmd manually after setup.'
    $configObject = [ordered]@{
        schema                    = 'wimservicer-verify-config/3'
        payload_version           = '2.0.0'
        servicer_sha256           = $ServicerSha256
        firmware_catalogue_sha256 = $fwCatSha
        run_id                    = $RunId
        nvram_mode                = $NvramMode
        budget_seconds            = $BudgetSeconds
        step_timeout_seconds      = $StepTimeoutSeconds
        verify_values             = @($verifyRows)
        collection_keys           = @($collectionKeys)
        network_verify_targets    = @($targets)
        steps                     = @(
            [ordered]@{ id = 'nvram_inventory'; type = 'nvram_inventory' },
            [ordered]@{ id = 'nvram_recovery_assessment'; type = 'nvram_recovery_assessment' },
            [ordered]@{ id = 'bcdedit_enum'; type = 'bcdedit_enum' },
            [ordered]@{ id = 'verify_policy'; type = 'verify_policy' },
            [ordered]@{ id = 'network_verify'; type = 'network_verify' }
        )
        auto_run                  = [ordered]@{
            specialize     = 'DeferredBlocked'
            setup_complete = 'DeferredBlocked'
            first_logon    = 'DeferredBlocked'
            reason         = $autoRunReason
        }
    }
    $configText = ($configObject | ConvertTo-Json -Depth 8)
    $verifyCmdText = New-VerificationCmdText -CollectionKeys $collectionKeys

    $payloadDir = Join-Path $windowsDir 'Setup\Scripts\WimServicer'
    $payloadPath = Join-Path $payloadDir 'WimServicer-FirstBoot.ps1'
    $configPath = Join-Path $payloadDir 'WimServicer-Config.json'
    $verifyCmdPath = Join-Path $payloadDir 'Verify-AfterSetup.cmd'
    $manifestPath = Join-Path $payloadDir 'WimServicer-Emission.json'

    # Images serviced by 1.0.0 may still carry its auto-run entries. They are
    # reported, never edited: the chain may wrap an OEM script.
    $legacyAutoRun = @()
    $setupCmdPath = Join-Path $windowsDir 'Setup\Scripts\SetupComplete.cmd'
    if ((Test-Path -LiteralPath $setupCmdPath -PathType Leaf) -and [System.IO.File]::ReadAllText($setupCmdPath).Contains('WimServicer first-boot entry')) {
        $legacyAutoRun += 'Windows\Setup\Scripts\SetupComplete.cmd'
    }
    if (Test-Path -LiteralPath (Join-Path $windowsDir 'System32\Tasks\WimServicer\FirstBoot-User.xml') -PathType Leaf) {
        $legacyAutoRun += 'Windows\System32\Tasks\WimServicer\FirstBoot-User.xml'
    }
    $unattendPath = Join-Path $windowsDir 'Panther\unattend.xml'
    if ((Test-Path -LiteralPath $unattendPath -PathType Leaf) -and [System.IO.File]::ReadAllText($unattendPath).Contains('WimServicer-FirstBoot.ps1')) {
        $legacyAutoRun += 'Windows\Panther\unattend.xml'
    }
    if ($legacyAutoRun.Count -gt 0) {
        Write-Warning ('Auto-run entries staged by an earlier version remain and were not changed: ' + ($legacyAutoRun -join ', ') + '. Remove them, or service a clean copy of the source image.')
    }

    $result = [ordered]@{
        Result               = 'Planned'
        ImageRoot            = $root
        PayloadPath          = $payloadPath
        PayloadSha256        = $payloadSha
        ConfigPath           = $configPath
        ConfigSha256         = Get-Sha256StringHex -Text $configText
        VerifyCmdPath        = $verifyCmdPath
        VerifyCmdSha256      = Get-Sha256StringHex -Text $verifyCmdText
        VerifyValueCount     = $verifyRows.Count
        AutoRun              = 'DeferredBlocked'
        AutoRunReason        = $autoRunReason
        LegacyAutoRun        = @($legacyAutoRun)
        RunId                = $RunId
        NvramMode            = $NvramMode
        EmissionManifestPath = $manifestPath
        Actions              = @()
    }
    if ($WhatIfPreference) {
        Write-Host 'Verification kit staging plan (WhatIf; no writes, no directory creation):'
        Write-Host "  ImageRoot:     $root"
        Write-Host "  Payload:       $payloadPath (sha256 $payloadSha; operator-run only)"
        Write-Host "  Config:        $configPath"
        Write-Host "  Collector:     $verifyCmdPath ($($verifyRows.Count) values, $($collectionKeys.Count) keys)"
        Write-Host "  NVRAM mode:    $NvramMode"
        Write-Host "  Auto-run:      DeferredBlocked - $autoRunReason"
        return [pscustomobject]$result
    }
    if (-not $PSCmdlet.ShouldProcess($payloadDir, 'Stage the post-setup verification kit')) {
        Write-Host 'Verification kit staging declined by ShouldProcess; no writes performed.'
        $result['Result'] = 'Declined'
        return [pscustomobject]$result
    }

    foreach ($target in @($payloadPath, $configPath, $verifyCmdPath, $manifestPath)) {
        Assert-NoImageLinkPath -ImageRoot $root -RelativePath $target.Substring($root.Length)
    }
    if (-not (Test-Path -LiteralPath $payloadDir -PathType Container)) {
        New-Item -ItemType Directory -Path $payloadDir -Force -ErrorAction Stop | Out-Null
    }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $files = @(
        @{ Label = 'payload'; Path = $payloadPath; Bytes = [byte[]]$payloadBytes },
        @{ Label = 'config'; Path = $configPath; Bytes = [byte[]]$utf8.GetBytes($configText) },
        @{ Label = 'collector'; Path = $verifyCmdPath; Bytes = [byte[]][System.Text.Encoding]::ASCII.GetBytes($verifyCmdText) }
    )
    $actions = @()
    foreach ($file in $files) {
        $written = Write-StagedFile -Path $file.Path -Bytes $file.Bytes -Confirm:$false
        $actions += ($file.Label + ':' + $written.Action)
    }
    $result['Actions'] = @($actions)
    $changed = @($actions | Where-Object { $_ -notlike '*:Unchanged' }).Count -gt 0
    $result['Result'] = if ($changed) { 'Staged' } else { 'AlreadyStaged' }

    if ($changed -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $emission = [ordered]@{
            schema               = 'wimservicer-emission/2'
            run_id               = $RunId
            emitted_utc          = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            servicer_sha256      = $ServicerSha256
            payload_sha256       = $payloadSha
            config_sha256        = $result['ConfigSha256']
            collector_sha256     = $result['VerifyCmdSha256']
            nvram_mode           = $NvramMode
            verify_value_count   = $verifyRows.Count
            network_target_count = $targets.Count
            auto_run             = $configObject['auto_run']
            legacy_auto_run      = @($legacyAutoRun)
            limitations          = @(
                'Nothing runs automatically. Run Verify-AfterSetup.cmd after setup, then evaluate its folder on the servicing host.',
                'The PowerShell payload (firmware observation) is for machines whose policy permits it; it is read-only (SAFE-03/FW-15).',
                'Staging never embeds device IDs, UPNs, enrollment IDs or per-device hashes.'
            )
            actions              = @($actions)
        }
        $manifestTmp = $manifestPath + '.tmp-' + [guid]::NewGuid().ToString('N')
        [System.IO.File]::WriteAllText($manifestTmp, ($emission | ConvertTo-Json -Depth 8), $utf8)
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) { [System.IO.File]::Replace($manifestTmp, $manifestPath, [NullString]::Value) }
        else { [System.IO.File]::Move($manifestTmp, $manifestPath) }
    }
    Write-StatusLog "Verification kit $($result['Result'].ToLowerInvariant()) in $payloadDir; nothing is registered to auto-run." -Level Success
    return [pscustomobject]$result
}

# Main
# Dot-sourcing exposes definitions only; no operation is dispatched in that invocation mode.
# No dispatch, native command, output or exit is permitted in that invocation mode.
if ($MyInvocation.InvocationName -ne '.') {
    # Version contract (spec section 1): abort with exit 1 before any work if
    # the four declaration sites disagree. Read-only; runs for WS1 and WS2.
    Assert-VersionDeclarationAgreement
    if ($PSCmdlet.ParameterSetName -eq 'VerificationEvidence') {
        # Exit codes: 0 all values match, 1 mismatch, 2 incomplete evidence, 10 parameter refusal.
        try { $verification = Test-VerificationEvidence -EvidencePath $VerificationEvidencePath }
        catch {
            Write-Host ('Verification evaluation failed: ' + $_.Exception.Message) -ForegroundColor Red
            if ($_.Exception.Message -match '\bParamError\b') { exit 10 }
            exit 2
        }
        Write-Host ('Verification {0}: {1} matched, {2} mismatched, {3} not collected (collection complete: {4}).' -f $verification.overall, $verification.matched, $verification.mismatched, $verification.not_collected, $verification.collection_complete)
        foreach ($entry in @($verification.values | Where-Object { $_.status -ne 'Match' })) {
            Write-Host ('  {0}: {1}\{2}\{3} expected {4} actual {5}' -f $entry.status, $entry.hive, $entry.path, $entry.name, $entry.expected, $entry.actual)
        }
        foreach ($problem in @($verification.problems)) { Write-Host ('  problem: ' + $problem) }
        if (-not [string]::IsNullOrEmpty($VerificationReportPath)) {
            if (-not $WhatIfPreference) {
                try { $null = Write-NewReportFile -Path $VerificationReportPath -Json ($verification | ConvertTo-Json -Depth 8) }
                catch {
                    Write-Host $_.Exception.Message -ForegroundColor Red
                    exit 10
                }
            }
            else { Write-Host "WhatIf: report not written to $VerificationReportPath" }
        }
        if ($verification.overall -eq 'Passed') { exit 0 }
        if ($verification.overall -eq 'Failed') { exit 1 }
        exit 2
    }
    if ($PSCmdlet.ParameterSetName -eq 'SnapshotComparison') {
        # Exit codes: 0 compared, 10 refused (Blocked).
        try {
            $comparison = Invoke-OfflineSnapshotComparison -BaselinePath $BaselineObservation -BaselineSha256 $BaselineObservationHash `
                -CurrentPath $CurrentObservation -CurrentSha256 $CurrentObservationHash -CrossPlatformComparison:$CrossPlatformComparison
            if (-not [string]::IsNullOrEmpty($ComparisonReportPath)) {
                if (-not $WhatIfPreference) { $null = Write-NewReportFile -Path $ComparisonReportPath -Json ($comparison | ConvertTo-Json -Depth 8) }
                else { Write-Host "WhatIf: report not written to $ComparisonReportPath" }
            }
        }
        catch {
            Write-Host ('Snapshot comparison Blocked: ' + $_.Exception.Message) -ForegroundColor Red
            exit 10
        }
        $counts = @($comparison.variable_diffs | Group-Object -Property { $_.Classification } | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count })
        Write-Host ('Snapshot comparison Verified ({0}): {1}' -f $comparison.compatibility_status, ($counts -join ', '))
        foreach ($diff in @($comparison.variable_diffs | Where-Object { $_.Classification -ne 'Unchanged' })) {
            Write-Host ('  {0}: {1} {2} ({3} -> {4})' -f $diff.Classification, $diff.NamespaceId, $diff.ExactVariableName, $diff.BaselineStatus, $diff.CurrentStatus)
        }
        exit 0
    }
    if ($PSCmdlet.ParameterSetName -eq 'OfflineRemediation') {
        $offlineParameters = @{}
        foreach ($key in $PSBoundParameters.Keys) { $offlineParameters[$key] = $PSBoundParameters[$key] }
        if (-not $offlineParameters.ContainsKey('Phase')) { $offlineParameters['Phase'] = $Phase }
        if (-not $offlineParameters.ContainsKey('WhatIf')) { $offlineParameters['WhatIf'] = $WhatIfPreference }
        # Every failure class thrown by Invoke-WS2OfflineRemediation carries a class
        # marker in its message (ParamError, NotElevated, PhaseGate, PlanHashMismatch,
        # InventoryFailed, PlanFailed, ApplyFailed, RollbackFailed); map the marker to
        # the documented exit code instead of leaking PowerShell's generic exit 1
        # (review P1-2). Unmarked failures stay exit 1 with the message on stderr.
        $ws2Exit = 0
        try {
            $ws2Exit = Invoke-WS2ImageTransaction -BoundParameters $offlineParameters
            if ($null -eq $ws2Exit) { $ws2Exit = 0 }
        }
        catch {
            $ws2FailureMessage = $_.Exception.Message
            try { [Console]::Error.WriteLine(('WS2 offline {0} failed: {1}' -f $Phase, $ws2FailureMessage)) } catch { }
            $ws2FailureCode = 1
            if ($ws2FailureMessage -match '\bPlanHashMismatch\b') { $ws2FailureCode = 13 }
            elseif ($ws2FailureMessage -match '\bPhaseGate\b') { $ws2FailureCode = 12 }
            elseif ($ws2FailureMessage -match '\bPlanFailed\b') { $ws2FailureCode = 18 }
            elseif ($ws2FailureMessage -match '\bInventoryFailed\b') { $ws2FailureCode = 14 }
            elseif ($ws2FailureMessage -match '\bApplyFailed\b') { $ws2FailureCode = 15 }
            elseif ($ws2FailureMessage -match '\bRollbackFailed\b') { $ws2FailureCode = 17 }
            elseif ($ws2FailureMessage -match '\bNotElevated\b') { $ws2FailureCode = 11 }
            elseif ($ws2FailureMessage -match '\bParamError\b') { $ws2FailureCode = 10 }
            exit $ws2FailureCode
        }
        exit ([int]$ws2Exit)
    }
    if ([string]::IsNullOrEmpty($ImageFile)) {
        Write-Host 'No operation requested. Use -ImageFile <path> -Index 1 -Phase Inventory -WhatIf for offline WS2 preview, or -ImageFile <path> -Index 1 -WhatIf for WS1 preview; no endpoint or image was accessed.'
        return
    }
try {
    if ([string]::IsNullOrEmpty($ImageFile)) { throw 'ImageFile is required when invoking offline servicing.' }
    # -KitchenSink expansion (OfflineImage set only): enable every
    # non-mutually-exclusive explicit opt-in, unverified option, and
    # destructive-write capability in one flag (19th-increment operator
    # directive). Runs after parameter binding inside the non-dot-sourced
    # main path, so -WhatIf preview and real runs observe the same values,
    # and every downstream variable-based reader sees them.
    # Each assignment is guarded by a presence check: an operator who spelled
    # a flag explicitly (-EnableX:$false) keeps that choice; only unnamed
    # flags are filled in. Presence here is the deliberate mechanism (a
    # reader must never test presence after this expansion - the key stays
    # absent while the variable is $true; readers use the variables).
    # Deliberately NOT expanded (see the parameter HelpMessage): Skip*
    # (scope reducers - mutually exclusive with maximum scope), -Discard
    # (mode selector), -Force (rejected), -SkipVerification (weakens
    # verification), WS2 set parameters (Phase/PlanPath/authorizations/
    # risk-gate acknowledgments), and operator-supplied value parameters
    # such as -EgressBlockListPath (values are never invented). Any
    # operator-supplied Skip* still wins at catalogue-filter time.
    if ($KitchenSink) {
        if (-not $PSBoundParameters.ContainsKey('Backup')) { $Backup = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableWorkplacePageHide')) { $EnableWorkplacePageHide = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableStoreAutoUpdateRestriction')) { $EnableStoreAutoUpdateRestriction = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableNetworkProtection')) { $EnableNetworkProtection = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableBlockNtlm')) { $EnableBlockNtlm = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableCompatibilityPolicies')) { $EnableCompatibilityPolicies = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableBiometricPolicy')) { $EnableBiometricPolicy = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableRemoteManagementWinRM')) { $EnableRemoteManagementWinRM = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableNoAutoReboot')) { $EnableNoAutoReboot = $true }
        if (-not $PSBoundParameters.ContainsKey('DisableRemoteManagementServices')) { $DisableRemoteManagementServices = $true }
        if (-not $PSBoundParameters.ContainsKey('DisableMdmPlatformServices')) { $DisableMdmPlatformServices = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveCompanyPortalAppx')) { $RemoveCompanyPortalAppx = $true }
        if (-not $PSBoundParameters.ContainsKey('DisableEnrollmentUriHandler')) { $DisableEnrollmentUriHandler = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveEnrollmentResidue')) { $RemoveEnrollmentResidue = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveMdmEnrollmentCertificates')) { $RemoveMdmEnrollmentCertificates = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveLegacyMdmResidue')) { $RemoveLegacyMdmResidue = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveDeviceJoinIdentity')) { $RemoveDeviceJoinIdentity = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveAutopilotProfileResidue')) { $RemoveAutopilotProfileResidue = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveIntuneManagementExtension')) { $RemoveIntuneManagementExtension = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveNetworkResidue')) { $RemoveNetworkResidue = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveProvisioningPackages')) { $RemoveProvisioningPackages = $true }
        if (-not $PSBoundParameters.ContainsKey('RemovePolicyTattoo')) { $RemovePolicyTattoo = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveEnrollmentTaskCache')) { $RemoveEnrollmentTaskCache = $true }
        if (-not $PSBoundParameters.ContainsKey('RemoveTokenCache')) { $RemoveTokenCache = $true }
        if (-not $PSBoundParameters.ContainsKey('SetOobeUnattendAnswers')) { $SetOobeUnattendAnswers = $true }
        if (-not $PSBoundParameters.ContainsKey('DisableEnrollmentTasks')) { $DisableEnrollmentTasks = $true }
        if (-not $PSBoundParameters.ContainsKey('ExportCompressedCopy')) { $ExportCompressedCopy = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableUnverifiedWpbtValue')) { $EnableUnverifiedWpbtValue = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableUnverifiedWorkplaceJoinValue')) { $EnableUnverifiedWorkplaceJoinValue = $true }
        if (-not $PSBoundParameters.ContainsKey('EnableUnsourcedCatalogueRows')) { $EnableUnsourcedCatalogueRows = $true }
        if (-not $PSBoundParameters.ContainsKey('StageFirstBootPayload')) { $StageFirstBootPayload = $true }
        if (-not $PSBoundParameters.ContainsKey('NvramMode')) { $NvramMode = 'Inventory' }
        Write-StatusLog '-KitchenSink enabled maximum explicit opt-ins: Backup, EnableWorkplacePageHide, EnableStoreAutoUpdateRestriction, EnableNetworkProtection, EnableBlockNtlm, EnableCompatibilityPolicies, EnableBiometricPolicy, EnableRemoteManagementWinRM, EnableNoAutoReboot, DisableRemoteManagementServices, SetOobeUnattendAnswers, DisableEnrollmentTasks, DisableMdmPlatformServices, RemoveCompanyPortalAppx, DisableEnrollmentUriHandler, RemoveEnrollmentResidue, RemoveMdmEnrollmentCertificates, RemoveLegacyMdmResidue, RemoveDeviceJoinIdentity, RemoveAutopilotProfileResidue, RemoveIntuneManagementExtension, RemoveNetworkResidue, RemoveProvisioningPackages, RemovePolicyTattoo, RemoveEnrollmentTaskCache, RemoveTokenCache, ExportCompressedCopy, EnableUnverifiedWpbtValue, EnableUnverifiedWorkplaceJoinValue, EnableUnsourcedCatalogueRows, StageFirstBootPayload, NvramMode=Inventory (read-only v8.0.0 assessment; destructive firmware modes removed per SAFE-03; unverified/unsourced rows keep their evidence labels; an explicit -<name>:$false opts any enabled flag out and an explicit -NvramMode:<value> keeps the operator mode). Never set by -KitchenSink: Skip* (scope reducers; any operator-supplied Skip* still wins at catalogue-filter time), -Discard (mode selector), -Force (rejected), -SkipVerification (weakens verification), RiskGateOverride, AuthorizeOfflineApply, AuthorizeOfflinePolicyWrite, OfflineRecoverySourceAvailable, SkipCertificateInventory (WS2 set), -EgressBlockListPath (operator-supplied value; never invented).' -Level Warning
    }
    Write-StatusLog 'WIM-Servicer-2.0.0.ps1 offline WIM servicing starting.' -Level Success
    Write-StatusLog "ImageFile : $ImageFile"
    Write-StatusLog "Index     : $Index (0 = prompt on real runs; preview requires a positive index)"
    Write-StatusLog "Discard   : $Discard | Backup: $Backup | WhatIf: $WhatIfPreference"

    if (-not $SkipPrivacy) {
        if ($DODownloadMode -eq 99 -or $DODownloadMode -eq 100) {
            Write-StatusLog "DODownloadMode=$DODownloadMode is not recommended for internet-connected devices (99 = offline/Simple; 100 = deprecated Bypass). Prefer 0 (HTTP only)." -Level Warning
        }
        elseif ($DODownloadMode -in @(1, 2, 3)) {
            Write-StatusLog "DODownloadMode=$DODownloadMode permits peer-to-peer transfers (1 = LAN, 2 = group, 3 = Internet); review privacy and network requirements." -Level Warning
        }
        if ($AllowTelemetryValue -eq 0) {
            Write-StatusLog 'AllowTelemetry=0 is supported only on Enterprise/Education/Server; on other editions it may behave as 1 (Required). Microsoft recommends Required if relying on Windows Update.' -Level Warning
        }
        elseif ($AllowTelemetryValue -eq 3) {
            Write-StatusLog 'AllowTelemetry=3 permits optional Windows diagnostic data; other privacy policies may restrict specific data.' -Level Warning
        }
    }

    if (-not $SkipWindowsUpdate -and -not $SkipStoreAutoUpdate -and $EnableStoreAutoUpdateRestriction) {
        Write-StatusLog 'Store AutoDownload=2 is planned: automatic Store app updates can be disabled, including security fixes. Maintain an alternative patch plan; use -SkipStoreAutoUpdate to omit this write.' -Level Warning
    }
    elseif ($SkipStoreAutoUpdate) {
        Write-StatusLog '-SkipStoreAutoUpdate omits the Store auto-update write; it does not remove any existing AutoDownload value or guarantee updates.' -Level Warning
    }
    else { Write-StatusLog 'Store AutoDownload restriction is default off; it does not disable Windows Update.' -Level Verbose }

    if (-not $SkipHardening -and $EnableNetworkProtection) {
        Write-StatusLog 'Network Protection block mode (EnableNetworkProtection=1) is planned: connections Defender judges dangerous will be blocked and legitimate destinations can be caught as false positives; audit mode (2) is the safer first trial. Requires Defender active with real-time protection; use -SkipHardening to omit.' -Level Warning
    }

    Assert-WindowsHost
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) {
        throw 'Run in 64-bit Windows PowerShell 5.1 Desktop.'
    }
    Assert-Administrator
    if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.' }

    # --- Validate image file ---
    $imageProviderPath = Get-FileSystemProviderPath -Path $ImageFile
    $resolvedImage = Resolve-Path -LiteralPath $imageProviderPath -ErrorAction Stop
    if ($resolvedImage.Provider.Name -ne 'FileSystem') { throw 'ImageFile must resolve to the FileSystem provider.' }
    $ImageFile = $resolvedImage.ProviderPath
    $script:SourceImageFile = $ImageFile
    if (-not [string]::IsNullOrEmpty($WorkingCopyPath)) {
        $workingCopyFull = Get-FileSystemProviderPath -Path $WorkingCopyPath
        if ([System.IO.Path]::GetExtension($workingCopyFull).ToLowerInvariant() -ne '.wim') {
            throw 'WorkingCopyPath must name a .wim output file.'
        }
        if ([string]::Equals($workingCopyFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'WorkingCopyPath must differ from the source ImageFile.'
        }
        if (Test-Path -LiteralPath $workingCopyFull) {
            throw "WorkingCopyPath already exists: '$workingCopyFull'. The script never overwrites an existing destination."
        }
        $workingCopyParent = Split-Path -Parent $workingCopyFull
        if (-not (Test-Path -LiteralPath $workingCopyParent -PathType Container)) {
            throw "WorkingCopyPath parent directory does not exist: '$workingCopyParent'."
        }
        # Refuse redirected output locations. Check each existing ancestor,
        # including the parent, without creating directories or following links.
        $pathCursor = [System.IO.Path]::GetFullPath($workingCopyParent)
        $pathRoot = [System.IO.Path]::GetPathRoot($pathCursor)
        while (-not [string]::IsNullOrEmpty($pathCursor)) {
            $pathItem = Get-Item -LiteralPath $pathCursor -Force -ErrorAction Stop
            if (($pathItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "WorkingCopyPath parent contains a reparse-point directory: '$pathCursor'. Choose a normal directory path; redirected output locations are refused."
            }
            if ([string]::Equals($pathCursor, $pathRoot, [System.StringComparison]::OrdinalIgnoreCase)) { break }
            $nextPathCursor = Split-Path -Parent $pathCursor
            if ([string]::IsNullOrEmpty($nextPathCursor) -or [string]::Equals($nextPathCursor, $pathCursor, [System.StringComparison]::OrdinalIgnoreCase)) { break }
            $pathCursor = $nextPathCursor
        }
        $script:WorkingCopyPathResolved = $workingCopyFull
    }

    # Split WIM (.swm) is out of scope by default: detect and reject explicitly
    # (Part 11 step 2). The first .swm segment shares the WIM signature, so the
    # extension is the reliable signal for split media.
    if ([System.IO.Path]::GetExtension($ImageFile).ToLowerInvariant() -eq '.swm') {
        throw "Split WIM (.swm) images are out of scope for this script. Reassemble into a single .wim with Dism /Export-Image, or service the fully assembled image."
    }
    $ext = [System.IO.Path]::GetExtension($ImageFile).ToLowerInvariant()
    if ($ext -eq '.esd') {
        throw "ESD images are not supported directly. Export first: Dism /Export-Image /SourceImageFile:`"$ImageFile`" /SourceIndex:<N> /DestinationImageFile:install.wim /CheckIntegrity, then run this script on the .wim."
    }
    if ($ext -ne '.wim') {
        throw "ImageFile must have a .wim extension; '$ext' is outside this script's supported scope."
    }

    # By-inspection format validation (Part 11 step 2): confirm the file is a
    # WIM-family container via its 8-byte header signature, not the extension alone.
    $wimProbe = Test-WimContainer -LiteralPath $ImageFile
    if (-not $wimProbe.IsWimFamily) {
        throw "'$ImageFile' is not a recognized WIM-family image (header signature '$($wimProbe.MagicBytes)', expected 4D5357494D000000). Refusing to service a file that does not appear to be a Windows image, regardless of its extension."
    }
    Write-StatusLog "Format inspection: '$ImageFile' carries the WIM-family signature ($($wimProbe.MagicBytes)). ESD and the first split-WIM segment share this signature, so this confirms a WIM/ESD/SWM container, not a specific variant." -Level Verbose

    # --- Source SHA-256 (Part 11 step 1): always record for chain-of-custody ---
    $script:SourceSha256 = (Get-ServicerFileHash -Path $ImageFile)
    Write-StatusLog "Source image SHA-256: $($script:SourceSha256)"
    if (-not [string]::IsNullOrEmpty($ReferenceSha256)) {
        if ($script:SourceSha256 -cne $ReferenceSha256.ToUpperInvariant()) {
            throw "Source SHA-256 ($($script:SourceSha256)) does not match the supplied reference ($ReferenceSha256). Refusing to service an image whose hash differs from the expected value."
        }
        Write-StatusLog 'Source SHA-256 matches the supplied reference hash.' -Level Success
    }
    else {
        Write-StatusLog 'No -ReferenceSha256 supplied: source authenticity is not independently verified. Record this SHA-256 in your own chain-of-custody; the script does not claim the image is genuine.' -Level Warning
    }

    # --- Resolve index (real runs list + validate; strict preview only accepts a positive operator input) ---
    if ($WhatIfPreference) {
        Write-StatusLog 'Preview: no native DISM command is invoked; index metadata validation is deferred to a real servicing run.' -Level Warning
    }
    $resolvedIndex = Resolve-ImageIndex -WimPath $ImageFile -RequestedIndex $Index -WhatIf:$WhatIfPreference
    if ($WhatIfPreference) {
        Write-StatusLog "Preview index $resolvedIndex is operator-supplied, not DISM-validated. This script does not validate target OS version, architecture, edition, intended role or policy applicability." -Level Warning
    }
    else {
        Write-StatusLog "Selected index $resolvedIndex. Review the DISM details above: this script does not validate the target OS version, architecture, edition, intended role or policy applicability. The reference target of every sourced mapping is Windows 11 x64 IoT Enterprise LTSC 2024; on any other edition or build, per-row applicability stays UNVERIFIED (see README support matrix)." -Level Warning
    }
    if (-not $SkipHardening) {
        Write-StatusLog 'Hardening includes RestrictRemoteClients=2: do not apply it to a domain controller. Validate the intended deployment role and RPC compatibility before proceeding.' -Level Warning
    }

    # Preview is deliberately before every filesystem or registry write, including logging.
    $script:CatalogueSnapshot = Read-OfflineCatalogueSnapshot -Path $CataloguePath
    Write-StatusLog "Catalogue: '$($script:CatalogueSnapshot.Path)' SHA-256 $($script:CatalogueSnapshot.Sha256) (schema $($script:CatalogueSnapshot.SchemaVersion))."
    $script:ClassRegistrySnapshot = Read-ClassRegistrySnapshot -Path $ClassRegistryPath
    Write-StatusLog "Class registry: '$($script:ClassRegistrySnapshot.Path)' SHA-256 $($script:ClassRegistrySnapshot.Sha256) ($($script:ClassRegistrySnapshot.RowCount) classes, schema $($script:ClassRegistrySnapshot.SchemaVersion))."
    $catalog = @(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)
    $script:CatalogueSelectedCount = $catalog.Count
    # Egress block list: parsed and validated while the run is still read-only, so a
    # malformed list fails before any write. Absent path means zero firewall writes.
    $script:EgressRules = @()
    if (-not [string]::IsNullOrWhiteSpace($EgressBlockListPath)) {
        $script:EgressRules = @(Get-EgressBlockRulesFromList -ListPath $EgressBlockListPath)
        Write-StatusLog "Egress block list: $($script:EgressRules.Count) rule(s) parsed from '$EgressBlockListPath'; every target is a bare IP address carrying its own evidence field."
    }
    Write-StatusLog "Temporary hive names: HKLM\$($script:SystemHiveName) and HKLM\$($script:SoftwareHiveName)."
    $plannedImage = $ImageFile
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) { $plannedImage = $script:WorkingCopyPathResolved }
    $wpbtPlan = if ($EnableUnverifiedWpbtValue) { 'opt-in write of unverified DisableWpbtExecution value' } else { 'WPBT value unchanged (opt-in not selected)' }
    Write-StatusLog "Plan: source '$ImageFile'; servicing target '$plannedImage', index $resolvedIndex; $wpbtPlan; $($catalog.Count) policy values (SOFTWARE + default-user); discard=$Discard; backup=$Backup; backup overwrite=never; verification=$(-not $SkipVerification)."
    $plannedMount = if ([string]::IsNullOrEmpty($MountDir)) { '<automatic path under system temporary directory, chosen after approval>' } else { $MountDir }
    $plannedScratch = if ([string]::IsNullOrEmpty($ScratchDir)) { '<DISM default>' } else { $ScratchDir }
    $plannedLog = if ([string]::IsNullOrEmpty($LogPath)) { '<none>' } else { $LogPath }
    Write-StatusLog "Requested paths: mount='$plannedMount'; scratch='$plannedScratch'; script log='$plannedLog'."
    Write-StatusLog 'Explicit paths above are caller inputs, not proof of locality, uniqueness, accessibility or validity. Scratch applies to DISM mount only; other DISM calls use their defaults.' -Level Warning
    Write-StatusLog 'Use a local WIM and an empty local NTFS mount directory; if specifying scratch, use a separate empty local directory. DISM may delete scratch contents. Physical locality, filesystem type and path aliases are not fully verified.' -Level Warning
    Write-StatusLog "Omissions: Edge=$SkipEdge; WindowsAI=$SkipWindowsAI; Privacy=$SkipPrivacy; AntiMDM=$SkipAntiMDM; Hardening=$SkipHardening; WindowsUpdate=$SkipWindowsUpdate; StoreAutoUpdate=$SkipStoreAutoUpdate. Existing values are not cleared."
    # Disclose, before any write, every row whose evidence label is UNVERIFIED and every row
    # whose effect must be confirmed on a booted image. This is what makes the documented
    # per-row fields operator-visible instead of schema decoration.
    if ($script:CatalogueUnverifiedRows.Count -gt 0) {
        Write-StatusLog "UNVERIFIED catalogue rows in this effective plan ($($script:CatalogueUnverifiedRows.Count)): the value is included only because its specific opt-in was selected; runtime behavior remains unproven." -Level Warning
        foreach ($unverifiedRow in $script:CatalogueUnverifiedRows) {
            Write-StatusLog ("  Unverified row: " + ($unverifiedRow | ConvertTo-Json -Compress -Depth 3)) -Level Warning
        }
    }
    Write-StatusLog "Catalogue rows requiring a write before first boot: $($script:CatalogueRowsRequiringBeforeFirstBoot). Every row carries an R7 runtime-validation gate; readback proves bytes, not enforced behaviour." -Level Warning
    if ($Backup) { Write-StatusLog "Planned backup: $plannedImage.bak" }
    Write-StatusLog 'Policy registry writes are not GPOs and may be ignored or overridden. Review README and catalog; restore the WIM backup to undo a commit.' -Level Warning
    if ($WhatIfPreference) {
        if ($EnableUnverifiedWpbtValue) {
            Write-StatusLog 'Would write DisableWpbtExecution=1 (UNVERIFIED/community-consistent; value presence only, not proof of WPBT suppression).'
        }
        else {
            Write-StatusLog 'Would leave DisableWpbtExecution unchanged; opt-in switch not selected.'
        }
        foreach ($item in $catalog) {
            $unverifiedSuffix = if ([string]$item.Label -like 'UNVERIFIED*') { ' [UNVERIFIED: ' + [string]$item.CatalogueId + ']' } else { '' }
            $itemHivePrefix = if ([string]$item.Hive -eq 'HKCU') { 'HKCU (default-user template)' } else { 'HKLM\SOFTWARE' }
            Write-StatusLog "Would set $itemHivePrefix\$($item.Path)\$($item.Name) = $($item.Data) ($($item.Type)) [$($item.Category)]$unverifiedSuffix"
        }
        if ($script:EgressRules.Count -gt 0) {
            foreach ($egressRule in $script:EgressRules) {
                Write-StatusLog ("Would add outbound firewall block rule '" + (Get-EgressFirewallValueName -Rule $egressRule) + "' for " + [string]::Join(', ', $egressRule.remote_addresses) + " (v2.30 string tagged with the run; enforcement stays UNVERIFIED until a runtime observation).")
            }
        }
        else {
            Write-StatusLog 'No egress block list supplied; zero firewall rules would be written.'
        }
        if ($EnableWorkplacePageHide) {
            Write-StatusLog 'Would write hide:ms-settings:workplace into the machine SettingsPageVisibility policy only when no such value exists; existing content is never merged or overwritten.'
        }
        else {
            Write-StatusLog 'Workplace Settings page hide not requested; SettingsPageVisibility would stay unchanged.'
        }
        if (-not $SkipAntiMDM) {
            Write-StatusLog 'Would disable the Automatic-Device-Join task in the image (Settings/Enabled=false) after backing up the original XML; absent or already-disabled tasks are left alone.'
        }
        else {
            Write-StatusLog 'AntiMDM skipped; the Automatic-Device-Join task would stay unchanged.'
        }
        if ($StageFirstBootPayload) {
            Write-StatusLog "Would stage the post-setup verification kit into <mount>\Windows\Setup\Scripts\WimServicer\ (Verify-AfterSetup.cmd, config, manifest, and an operator-run read-only assessment with NvramMode=$NvramMode). Nothing would be registered to run automatically."
        }
        else {
            Write-StatusLog 'Verification kit staging not requested.'
        }
        if ($DisableRemoteManagementServices) {
            $svcPlanNames = (@($script:RemoteManagementServiceTargets | ForEach-Object { $_.Name })) -join ', '
            Write-StatusLog "Would disable remote management services (set Start=4 under the offline SYSTEM hive; presence-guarded, absent services stay NotApplicable): $svcPlanNames. Opt-in not executed under -WhatIf." -Level Warning
        }
        if ($DisableMdmPlatformServices) {
            $mdmSvcPlanNames = (@($script:MdmPlatformServiceTargets | ForEach-Object { $_.Name })) -join ', '
            Write-StatusLog "Would disable MDM platform services (set Start=4 under the offline SYSTEM hive; presence-guarded, absent services stay NotApplicable): $mdmSvcPlanNames. Opt-in not executed under -WhatIf." -Level Warning
        }
        if ($RemoveCompanyPortalAppx) {
            Write-StatusLog 'Would remove provisioned Company Portal app packages (DISM /Image /Remove-ProvisionedAppxPackage for Package Name prefix Microsoft.CompanyPortal_; presence-guarded with pre/post inventory evidence and readback); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($DisableEnrollmentUriHandler) {
            Write-StatusLog 'Would remove the ms-device-enrollment deep-link protocol handler key (SOFTWARE\Classes\ms-device-enrollment; snapshot to evidence JSON first, reg.exe DELETE /f, readback; absent key stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveEnrollmentResidue) {
            Write-StatusLog 'Would remove MDM enrollment residue (canonical-GUID subkey trees under Microsoft\Enrollments, Enrollments\Status, EnterpriseResourceManager\Tracked, PolicyManager\AdmxInstalled, PolicyManager\Providers and Provisioning\OMADM\Accounts/Logger/Sessions; housekeeping subkeys and non-GUID children preserved; snapshot to evidence JSON first, reg.exe DELETE /f per GUID, all-roots readback; no GUID anywhere stays NotApplicable; Logger CurrentEnrollmentId removed only when it matches a deleted GUID); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveMdmEnrollmentCertificates) {
            Write-StatusLog 'Would remove MDM enrollment certificate entries (issuer-family match CN=Microsoft Intune MDM Device CA or CN=SC_Online_Issuing under the machine and machine-policy My and CA SystemCertificates stores; MS-Organization-Access and unparsable entries preserved; snapshot to evidence JSON first, reg.exe DELETE /f per thumbprint subkey, all-roots readback; zero matches anywhere stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveLegacyMdmResidue) {
            Write-StatusLog 'Would remove legacy MDM/Intune agent residue (delete Microsoft\OnlineManagement tree; delete Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95 if present; set Microsoft\Enrollments MmpcEnrollmentFlag DWORD to 0 if present - Enrollments key and GUID children untouched; snapshot to evidence JSON first, reg.exe DELETE /f or reg.exe ADD with before/after readback; zero targets anywhere stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveDeviceJoinIdentity) {
            Write-StatusLog 'Would remove device join identity residue (delete SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD, SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin, and SYSTEM control-set Control\CloudDomainJoin\JoinInfo + TenantInfo subtrees when present - CDJ/CloudDomainJoin parents and all other join keys untouched; snapshot to evidence JSON first, reg.exe DELETE /f per subtree, readback; zero targets anywhere stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveAutopilotProfileResidue) {
            Write-StatusLog 'Would remove tenant-bound Autopilot profile residue (delete documented values AadTenantId/CloudAssignedTenantDomain/CloudAssignedTenantId/TenantMatched/CloudAssignedOobeConfig under SOFTWARE\Microsoft\Provisioning\Diagnostics\AutoPilot - key and IsAutopilotDisabled retained; delete staged file Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json when present; snapshot to evidence JSON first, reg.exe DELETE /v per value plus file delete, readback; zero targets anywhere stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveIntuneManagementExtension) {
            Write-StatusLog 'Would remove Intune Management Extension agent state (delete mounted-image Program Files (x86)\Microsoft Intune Management Extension, Program Files\Microsoft Intune Management Extension and ProgramData\Microsoft\IntuneManagementExtension directories plus SOFTWARE\Microsoft\IntuneManagementExtension subtree when present - service untouched, IMECache untouched; bounded metadata snapshot first, reg.exe DELETE /f plus Remove-Item, readback; zero targets anywhere stays NotApplicable); opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($RemoveNetworkResidue) {
            Write-StatusLog 'Would remove network profile residue (delete WLAN profile XML files under ProgramData\Microsoft\Wlansvc\Profiles\Interfaces, per-interface WLansvc Profiles registry subtrees, NetworkList profile subkeys and rasphone.pbk phonebooks when present; proxy values untouched - opt-in, not executed under -WhatIf).' -Level Warning
        }
        if ($RemoveProvisioningPackages) {
            Write-StatusLog 'Would remove baked-in provisioning packages (delete *.ppkg files under Recovery\Customizations and ProgramData\Microsoft\Provisioning when present; other files untouched - opt-in, not executed under -WhatIf).' -Level Warning
        }
        if ($RemovePolicyTattoo) {
            Write-StatusLog 'Would remove applied-policy tattoo records (delete the SOFTWARE\Microsoft\PolicyManager\current\device subtree when present; providers/AdmxInstalled/Policies keys untouched - opt-in, not executed under -WhatIf).' -Level Warning
        }
        if ($RemoveEnrollmentTaskCache) {
            Write-StatusLog 'Would remove enrollment scheduled-task registry cache (delete TaskCache Tree EnterpriseMgmt/EnterpriseMgmtNonCritical subtrees and Id-linked Tasks GUID entries when present; task XML untouched - opt-in, not executed under -WhatIf).' -Level Warning
        }
        if ($RemoveTokenCache) {
            Write-StatusLog 'Would remove WAM/token-broker cache residue (delete per-profile TokenBroker\Cache *.tbres files, OneAuth and IdentityCache folders and Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker subtrees when present; token contents never opened, read, hashed or copied; machine CloudAPCache untouched - opt-in, not executed under -WhatIf).' -Level Warning
        }
        if ($SetOobeUnattendAnswers) {
            Write-StatusLog 'Would write OOBE unattend answers (HideEULAPage, HideOEMRegistrationScreen, HideOnlineAccountScreens, HideWirelessSetupInOOBE = true, ProtectYourPC = 3) into Windows\Panther\unattend.xml - create-or-merge with backup, validation and readback; opt-in, not executed under -WhatIf.' -Level Warning
        }
        if ($DisableEnrollmentTasks) {
            Write-StatusLog 'Would disable EnterpriseMgmt enrollment task XML files under Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt (presence-guarded; per-file backup, Settings/Enabled=false, readback); opt-in, not executed under -WhatIf.' -Level Warning
        }
        Write-StatusLog 'Would inventory provisioned Appx packages and capabilities (read-only DISM /Image /Get-ProvisionedAppxPackages and /Get-Capabilities; nothing removed).' -Level Warning
        if ($ExportCompressedCopy) {
            Write-StatusLog 'Would export the committed servicing result to a sibling *-compressed.wim (DISM /Export-Image /Compress:Max /CheckIntegrity) with SHA-256 report after commit; opt-in, not executed under -WhatIf.' -Level Warning
        }
        Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'
        return
    }
    # A source image is never a mount target, even with -Discard: DISM may mutate
    # mounted WIM metadata before discard. Every stateful run must name a distinct
    # copy; -WhatIf alone may omit it because it never mounts an image.
    if ([string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        throw 'Commit refused: -WorkingCopyPath is required for every mount, including -Discard, so the source image remains unchanged. Select a new .wim destination; -WhatIf may omit it for read-only preview.'
    }
    # Require a verified backup before any stateful activity; discard and
    # WhatIf remain available without creating that backup.
    if (-not $Discard -and $SkipVerification) { throw 'Commit refused: -SkipVerification is allowed only for discard rehearsal; commit requires typed verification.' }
    if (-not $Discard -and -not $Backup) {
        throw 'A commit-capable run requires -Backup. The servicing target will be modified; use -Backup to create and hash-verify a non-overwriting .bak copy, or use -Discard for a non-committing run.'
    }
    if ($Backup -and (Test-Path -LiteralPath "$plannedImage.bak")) {
        throw "Backup destination already exists: '$plannedImage.bak'. Refusing before creating a working copy, log, or manifest; select a new servicing target or preserve the existing backup."
    }
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        $sourceBytes = (Get-Item -LiteralPath $script:SourceImageFile -Force -ErrorAction Stop).Length
        $workingCopyRoot = [System.IO.Path]::GetPathRoot($script:WorkingCopyPathResolved)
        $workingCopyDrive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $workingCopyRoot
        if (-not $workingCopyDrive.IsReady) {
            throw "WorkingCopyPath volume is not ready: '$workingCopyRoot'. Refusing before any output creation."
        }
        if ($workingCopyDrive.AvailableFreeSpace -lt $sourceBytes) {
            throw "Insufficient free space for working-copy bytes: need at least $sourceBytes bytes at '$workingCopyRoot', have $($workingCopyDrive.AvailableFreeSpace). Refusing before any output creation."
        }
        Write-StatusLog "Working-copy volume preflight: $($workingCopyDrive.AvailableFreeSpace) bytes free; source size $sourceBytes bytes. This checks copy capacity only, not DISM mount/scratch space."
    }

    $operation = if ($Discard) { 'Mount, modify and discard image changes' } else { "Mount, modify and COMMIT to '$plannedImage'" }
    $operation += "; backup=$Backup; verification=$(-not $SkipVerification)"
    if (-not $PSCmdlet.ShouldProcess("source '$ImageFile'; target '$plannedImage' (index $resolvedIndex)", $operation)) {
        Write-StatusLog 'Operation declined; no script changes made. DISM may have written image-info diagnostic logs.' -Level Warning
        return
    }
    # Choose a unique mount path in memory and refuse a stale DISM mount before
    # creating any log, manifest, working copy, backup, or directory.
    if (-not [string]::IsNullOrEmpty($MountDir)) {
        $script:MountDirPath = [System.IO.Path]::GetFullPath((Get-FileSystemProviderPath -Path $MountDir)).TrimEnd('\')
    }
    else {
        # GetFullPath expands 8.3 segments (common in %TEMP%): DISM lists long paths.
        $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
        $script:MountDirPath = Join-Path $tempRoot ([System.Guid]::NewGuid().ToString())
    }
    Assert-NoReparsePointPath -Path $script:MountDirPath -Label 'MountDir'
    if ([string]::Equals($script:MountDirPath.TrimEnd('\'), [System.IO.Path]::GetPathRoot($script:MountDirPath).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as MountDir.' }
    if (Test-Path -LiteralPath $script:MountDirPath) {
        $preflightMountItem = Get-Item -LiteralPath $script:MountDirPath -Force -ErrorAction Stop
        if (-not $preflightMountItem.PSIsContainer -or ($preflightMountItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'MountDir must be a normal directory, not a file or reparse point.' }
        if (@(Get-ChildItem -LiteralPath $script:MountDirPath -Force -ErrorAction Stop).Count -gt 0) { throw "MountDir '$script:MountDirPath' is not empty (DISM requires an empty mount directory). Empty it or supply a different directory." }
    }
    $mountedInfoPreflight = Get-DismMountedImageInfoText
    if ($mountedInfoPreflight.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "MountDir '$($script:MountDirPath)' is already listed by DISM as mounted. Inspect and recover that specific mount before retrying; no script outputs were created."
    }
    Write-StatusLog 'DISM mounted-image preflight passed for the selected MountDir.' -Level Success

    # All remaining operations are part of the one approved transaction. Cleanup
    # must not prompt because leaving a hive or mount behind is unsafe.
    $ConfirmPreference = 'None'
    if (-not [string]::IsNullOrEmpty($LogPath)) {
        $logFull = (Get-FileSystemProviderPath -Path $LogPath)
        if (Test-Path -LiteralPath $logFull) { throw "LogPath already exists: '$logFull'. Choose a new log file." }
        if ([string]::Equals($logFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, $script:SourceImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, "$ImageFile.bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($logFull, "$($script:SourceImageFile).bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved) -and ([string]::Equals($logFull, $script:WorkingCopyPathResolved, [System.StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($logFull, "$($script:WorkingCopyPathResolved).bak", [System.StringComparison]::OrdinalIgnoreCase)))) {
            throw 'LogPath must not be the image or its backup.'
        }
        $logDir = Split-Path -Parent $logFull
        if (-not (Test-Path -LiteralPath $logDir -PathType Container)) { throw "Log directory does not exist: '$logDir'." }
        # CreateNew prevents accidental clobbering of an existing file.
        $stream = [System.IO.File]::Open($logFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $stream.Dispose()
        $script:LogPathResolved = $logFull
        Write-StatusLog 'Log started.'
    }

    # --- Evidence manifest path (Part 11 step 9): validate, never overwrite ---
    if (-not [string]::IsNullOrEmpty($EvidenceManifestPath)) {
        $manifestFull = (Get-FileSystemProviderPath -Path $EvidenceManifestPath)
        if (Test-Path -LiteralPath $manifestFull) { throw "EvidenceManifestPath already exists: '$manifestFull'. Choose a new path; the manifest is never overwritten." }
        if ([string]::Equals($manifestFull, $ImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, $script:SourceImageFile, [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, "$ImageFile.bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($manifestFull, "$($script:SourceImageFile).bak", [System.StringComparison]::OrdinalIgnoreCase) -or
            (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved) -and ([string]::Equals($manifestFull, $script:WorkingCopyPathResolved, [System.StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($manifestFull, "$($script:WorkingCopyPathResolved).bak", [System.StringComparison]::OrdinalIgnoreCase))) -or
            (-not [string]::IsNullOrEmpty($LogPath) -and [string]::Equals($manifestFull, (Get-FileSystemProviderPath -Path $LogPath), [System.StringComparison]::OrdinalIgnoreCase))) {
            throw 'EvidenceManifestPath must not be the image, its backup, or the log file.'
        }
        if (Test-Path -LiteralPath $manifestFull -PathType Container) { throw "EvidenceManifestPath is a directory: '$manifestFull'. Supply a file path." }
        $manifestDir = Split-Path -Parent $manifestFull
        if (-not (Test-Path -LiteralPath $manifestDir -PathType Container)) { throw "Evidence manifest directory does not exist: '$manifestDir'." }
        # Reserve the path now (CreateNew) so a later write cannot clobber an existing file.
        $mstream = [System.IO.File]::Open($manifestFull, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $mstream.Dispose()
        $script:ManifestPathResolved = $manifestFull
        Write-StatusLog "Evidence manifest reserved: $manifestFull (written at end of run)."
    }

    # Copy only after output/log/manifest paths have been validated and reserved.
    # CreateNew semantics are provided by File.Copy(..., false); never overwrite.
    if (-not [string]::IsNullOrEmpty($script:WorkingCopyPathResolved)) {
        $script:ServicingJournal = New-ServicingJournal -Path ($script:WorkingCopyPathResolved + '.TRANSACTIONS.jsonl') -TransactionId ('TX-' + $runId) -OwningRunId $runId -SourcePath $script:SourceImageFile -SourceSha256 $script:SourceSha256 -WorkingCopyPath $script:WorkingCopyPathResolved -Index $resolvedIndex -Confirm:$false
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CopyWorkingImage' -RecordType 'IntentRecorded' -Intended 'WorkingCopyVerified' -Resources @($script:WorkingCopyPathResolved) -Required
        [System.IO.File]::Copy($script:SourceImageFile, $script:WorkingCopyPathResolved, $false)
        $workingCopyHash = (Get-ServicerFileHash -Path $script:WorkingCopyPathResolved)
        if ($script:SourceSha256 -cne $workingCopyHash) {
            throw "Working-copy SHA-256 mismatch for '$($script:WorkingCopyPathResolved)'. Do not mount or use this copy; preserve it for investigation."
        }
        $script:WorkingCopyHashVerified = $true
        if ($script:ServicingJournal) { $script:ServicingJournal['WorkingCopy']['sha256'] = $workingCopyHash }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CopyWorkingImage' -RecordType 'PostconditionVerified' -Observed 'WorkingCopyVerified'
        $ImageFile = $script:WorkingCopyPathResolved
        Write-StatusLog "Working copy created and hash-verified against source: '$ImageFile'."
    }

    # --- Backup (before any mount) ---
    if ($Backup) {
        $backupPath = "$ImageFile.bak"
        # File.Copy without overwrite fails if the destination exists, including
        # if it appears between a pre-check and the copy. Never truncate it.
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CreateBackup' -RecordType 'IntentRecorded' -Intended 'BackupVerified' -Resources @($backupPath) -Required
        [System.IO.File]::Copy($ImageFile, $backupPath, $false)
        # Compare against the source SHA-256 computed at validation time (Part 11 step 1).
        $backupHash = (Get-ServicerFileHash -Path $backupPath)
        if ($script:SourceSha256 -cne $backupHash) { throw "Backup hash mismatch: '$backupPath'. Do not use it; investigate before retrying." }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CreateBackup' -RecordType 'PostconditionVerified' -Observed 'BackupVerified' -Resources @($backupPath)
        Write-StatusLog "Backup created and SHA-256 matched source: '$backupPath'." -Level Success
    }

    # --- Mount directory ---
    if (-not [string]::IsNullOrEmpty($MountDir)) {
        # Recheck ancestors immediately before directory use to narrow path races.
        Assert-NoReparsePointPath -Path $script:MountDirPath -Label 'MountDir'
        if ([string]::Equals($script:MountDirPath.TrimEnd('\'), [System.IO.Path]::GetPathRoot($script:MountDirPath).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as MountDir.' }
        if (Test-Path -LiteralPath $script:MountDirPath) {
            $mountItem = Get-Item -LiteralPath $script:MountDirPath -Force -ErrorAction Stop
            if (-not $mountItem.PSIsContainer -or ($mountItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'MountDir must be a normal directory, not a file or reparse point.' }
            $existing = @(Get-ChildItem -LiteralPath $script:MountDirPath -Force -ErrorAction Stop)
            if ($existing.Count -gt 0) {
                throw "MountDir '$script:MountDirPath' is not empty (DISM requires an empty mount directory). Empty it or supply a different directory."
            }
        }
        else {
            [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
            $script:MountDirCreatedByScript = $true
        }
    }
    else {
        if (Test-Path -LiteralPath $script:MountDirPath) { throw 'Generated mount directory already exists; retry.' }
        [System.IO.Directory]::CreateDirectory($script:MountDirPath) | Out-Null
        $script:MountDirCreatedByScript = $true
    }
    Write-StatusLog "MountDir: $($script:MountDirPath)"

    # --- Scratch directory (optional) ---
    if (-not [string]::IsNullOrEmpty($ScratchDir)) {
        $script:ScratchDirPath = (Get-FileSystemProviderPath -Path $ScratchDir).TrimEnd('\')
        Assert-NoReparsePointPath -Path $script:ScratchDirPath -Label 'ScratchDir'
        # DISM requires local scratch. Reject UNC/device paths and network/unknown
        # drive roots. DriveInfo checks the root only, not mounted-folder targets.
        $scratchRoot = [System.IO.Path]::GetPathRoot($script:ScratchDirPath)
        if ($scratchRoot -notmatch '^[A-Za-z]:\\$') { throw 'ScratchDir must use a local drive-letter path, not a UNC or device path.' }
        $scratchDrive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $scratchRoot
        if ($scratchDrive.DriveType -notin @([System.IO.DriveType]::Fixed, [System.IO.DriveType]::Removable, [System.IO.DriveType]::Ram)) {
            throw "ScratchDir drive type '$($scratchDrive.DriveType)' is not a supported local drive."
        }
        if ([string]::Equals($script:ScratchDirPath.TrimEnd('\'), $scratchRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { throw 'A filesystem root cannot be used as ScratchDir.' }
        $mountPrefix = $script:MountDirPath.TrimEnd('\') + '\'
        $scratchPrefix = $script:ScratchDirPath.TrimEnd('\') + '\'
        if ($scratchPrefix.StartsWith($mountPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or $mountPrefix.StartsWith($scratchPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'ScratchDir and MountDir must not overlap.' }
        if (Test-Path -LiteralPath $script:ScratchDirPath) {
            $scratchItem = Get-Item -LiteralPath $script:ScratchDirPath -Force -ErrorAction Stop
            if (-not $scratchItem.PSIsContainer -or ($scratchItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw 'ScratchDir must be a normal directory, not a file or reparse point.' }
            if (@(Get-ChildItem -LiteralPath $script:ScratchDirPath -Force -ErrorAction Stop).Count -gt 0) { throw 'ScratchDir must be empty; DISM may delete scratch contents.' }
        }
        else {
            [System.IO.Directory]::CreateDirectory($script:ScratchDirPath) | Out-Null
        }
        Write-StatusLog "ScratchDir: $($script:ScratchDirPath)"
    }

    # --- Free-space observations (no universal threshold asserted) ---
    $spaceChecks = @(@{ Label = 'mount'; Path = $script:MountDirPath })
    if (-not [string]::IsNullOrEmpty($script:ScratchDirPath)) {
        $spaceChecks += @{ Label = 'scratch'; Path = $script:ScratchDirPath }
    }
    foreach ($spaceCheck in $spaceChecks) {
        try {
            $driveName = (Split-Path -Qualifier $spaceCheck.Path)
            if ([string]::IsNullOrEmpty($driveName)) {
                Write-StatusLog "Could not identify a drive for $($spaceCheck.Label) path '$($spaceCheck.Path)'; verify free space manually." -Level Warning
                continue
            }
            $drive = Get-PSDrive -Name ($driveName.TrimEnd(':')) -ErrorAction Stop
            if ($null -eq $drive.Free) {
                Write-StatusLog "Free space is not exposed for $($spaceCheck.Label) drive '$driveName'; verify capacity manually." -Level Warning
                continue
            }
            $freeGB = [math]::Round($drive.Free / 1GB, 1)
            Write-StatusLog "Available free space on $($spaceCheck.Label) drive '$driveName': $freeGB GB."
        }
        catch {
            Write-StatusLog "Could not check free space for $($spaceCheck.Label) path '$($spaceCheck.Path)': $($_.Exception.Message)" -Level Warning
        }
    }
    Write-StatusLog 'Microsoft documents that image servicing requires additional temporary storage, but the inspected guidance gives no general free-space threshold. No universal mount/scratch threshold is enforced; operator must assess capacity for the intended operation (see MS-DISM-TEMP-SPACE-087-CORR).' -Level Warning

    # --- Mount ---
    $mountArgs = @('/Mount-Image', "/ImageFile:`"$ImageFile`"", "/Index:$resolvedIndex", "/MountDir:`"$($script:MountDirPath)`"", '/Optimize', '/CheckIntegrity')
    if (-not [string]::IsNullOrEmpty($script:ScratchDirPath)) {
        $mountArgs += "/ScratchDir:`"$($script:ScratchDirPath)`""
    }
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'IntentRecorded' -Intended 'Mounted' -Resources @($script:MountDirPath) -Detail @{ MountIdentity = "$($script:MountDirPath)#$resolvedIndex"; MountPath = $script:MountDirPath; CleanupContract = $script:MountCleanupContract } -Required
    $script:MountAttempted = $true
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'ExecutionStarted' -Resources @($script:MountDirPath)
    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList $mountArgs -Description 'DISM /Mount-Image'
    $script:Mounted = $true
    $script:MountAttempted = $false
    Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'MountImage' -RecordType 'OutcomeObserved' -Observed 'Mounted' -Resources @($script:MountDirPath)
    Write-StatusLog 'Image mounted successfully.' -Level Success

    if ($script:Mounted) {
        # --- Verify mount contents ---
        Assert-NoImageLinkPath -ImageRoot $script:MountDirPath -RelativePath 'Windows\System32\config\SYSTEM'
        Assert-NoImageLinkPath -ImageRoot $script:MountDirPath -RelativePath 'Windows\System32\config\SOFTWARE'
        $systemHiveFile = Join-Path $script:MountDirPath 'Windows\System32\config\SYSTEM'
        $softwareHiveFile = Join-Path $script:MountDirPath 'Windows\System32\config\SOFTWARE'
        if (-not (Test-Path -LiteralPath $systemHiveFile -PathType Leaf)) {
            throw "Mounted image is missing '$systemHiveFile'. Mount may have failed or the index is not a Windows OS image."
        }
        if (-not (Test-Path -LiteralPath $softwareHiveFile -PathType Leaf)) {
            throw "Mounted image is missing '$softwareHiveFile'. Mount may have failed or the index is not a Windows OS image."
        }

        # --- Read-only task persistence inventory (not a malware verdict/removal) ---
        $taskRoot = Join-Path $script:MountDirPath 'Windows\System32\Tasks'
        if (Test-Path -LiteralPath $taskRoot -PathType Container) {
            try {
                $taskInventory = @(Get-OfflineScheduledTaskInventory -TaskRoot $taskRoot)
                $reviewItems = @($taskInventory | Where-Object { $_.Status -ne 'Parsed' })
                Write-StatusLog "Offline scheduled-task inventory: $($taskInventory.Count) item(s); $($reviewItems.Count) item(s) need review. This is not malware classification and no task was removed."
                foreach ($taskItem in $taskInventory) {
                    Write-StatusLog ("Task inventory record: " + ($taskItem | ConvertTo-Json -Compress))
                }
            }
            catch {
                Write-StatusLog "Scheduled-task inventory failed; no task was changed: $($_.Exception.Message)" -Level Warning
            }
        }
        else {
            Write-StatusLog "Scheduled-task directory not present: '$taskRoot'. Inventory unavailable; no task was changed." -Level Warning
        }

        # --- Read-only conventional common/per-profile Startup folder inventory ---
        try {
            $startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)
            $startupReview = @($startupInventory | Where-Object {
                $_.Status -notin @('File', 'FolderPresent', 'EmptyDirectory')
            })
            Write-StatusLog "Offline Startup-folder inventory: $($startupInventory.Count) record(s); $($startupReview.Count) need review. Files are metadata-only; no shortcut was resolved or launched, and no item was changed."
            foreach ($startupRecord in $startupInventory) {
                Write-StatusLog ("Startup inventory record: " + ($startupRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Startup-folder inventory failed; no files were changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only conventional provisioning-package metadata; never opened or removed ---
        try {
            $provisioningInventory = @(Get-OfflineProvisioningPackageInventory -ImageRoot $script:MountDirPath)
            $provisioningReview = @($provisioningInventory | Where-Object { $_.Status -notin @('FolderPresent', 'EmptyDirectory', 'NoPackageEntries', 'PackagePresent') })
            Write-StatusLog "Offline provisioning-package inventory: $($provisioningInventory.Count) record(s); $($provisioningReview.Count) need review. Immediate .ppkg metadata only; no package contents were opened and no package was changed. Attribution remains unknown."
            foreach ($provisioningRecord in $provisioningInventory) {
                Write-StatusLog ("Provisioning-package inventory record: " + ($provisioningRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Provisioning-package inventory failed; no package was opened or changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only ProgramData provisioning-package metadata; never opened or removed ---
        try {
            $programDataProvisioningInventory = @(Get-OfflineProgramDataProvisioningInventory -ImageRoot $script:MountDirPath)
            $programDataProvisioningReview = @($programDataProvisioningInventory | Where-Object { $_.Status -notin @('FolderPresent', 'EmptyDirectory', 'NoPackageEntries', 'PackagePresent', 'SubdirectoryPresent') })
            Write-StatusLog "Offline ProgramData provisioning inventory: $($programDataProvisioningInventory.Count) record(s); $($programDataProvisioningReview.Count) need review. Immediate .ppkg metadata only; no package contents were opened and no package was changed. Attribution remains unknown."
            foreach ($programDataProvisioningRecord in $programDataProvisioningInventory) {
                Write-StatusLog ("ProgramData provisioning inventory record: " + ($programDataProvisioningRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "ProgramData provisioning inventory failed; no package was opened or changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only WAM/token-broker presence inventory; token files never opened ---
        try {
            $tokenBrokerInventory = @(Get-OfflineTokenBrokerInventory -ImageRoot $script:MountDirPath)
            $tokenBrokerReview = @($tokenBrokerInventory | Where-Object { $_.Status -notin @('Present', 'MissingOrInaccessible', 'NoPresentEntries', 'NoProfileDirectories') })
            Write-StatusLog "Offline token-broker inventory: $($tokenBrokerInventory.Count) record(s); $($tokenBrokerReview.Count) need review. Presence/count metadata only; token files were never opened, read, hashed or copied and profile names are redacted."
            foreach ($tokenBrokerRecord in $tokenBrokerInventory) {
                Write-StatusLog ("Token-broker inventory record: " + ($tokenBrokerRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Token-broker inventory failed; no token material was read: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only event-channel file-presence inventory; channels never opened ---
        try {
            $eventLogInventory = @(Get-OfflineEventLogInventory -ImageRoot $script:MountDirPath)
            $eventLogReview = @($eventLogInventory | Where-Object { $_.Status -notin @('Present', 'MissingOrInaccessible') })
            Write-StatusLog "Offline event-channel inventory: $($eventLogInventory.Count) record(s); $($eventLogReview.Count) need review. File presence and metadata only; .evtx channels were never opened, parsed, exported or copied."
            foreach ($eventLogRecord in $eventLogInventory) {
                Write-StatusLog ("Event-channel inventory record: " + ($eventLogRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Event-channel inventory failed; no channel was opened: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only hosts-file watchlist flags; other content never emitted ---
        try {
            $hostsInventory = @(Get-OfflineHostsFileInventory -ImageRoot $script:MountDirPath)
            $hostsReview = @($hostsInventory | Where-Object { $_.Status -notin @('Read', 'MissingOrInaccessible') })
            Write-StatusLog "Offline hosts watchlist inventory: $($hostsInventory.Count) record(s); $($hostsReview.Count) need review. Watched-host flags only; hosts lines were never emitted, and a flag is not proof of effective blocking (DoH/direct-IP bypass hosts lookups). No file was changed."
            foreach ($hostsRecord in $hostsInventory) {
                Write-StatusLog ("Hosts watchlist inventory record: " + ($hostsRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Hosts watchlist inventory failed; no hosts file was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only local Group Policy file-store presence; never parsed/edited ---
        try {
            $groupPolicyFileInventory = @(Get-OfflineGroupPolicyFileInventory -ImageRoot $script:MountDirPath)
            $groupPolicyFileReview = @($groupPolicyFileInventory | Where-Object { $_.Status -notin @('Present', 'MissingOrInaccessible') })
            Write-StatusLog "Offline local Group Policy file inventory: $($groupPolicyFileInventory.Count) record(s); $($groupPolicyFileReview.Count) need review. Presence and metadata only; Registry.pol content was never parsed, decoded, edited or deleted (direct Registry.pol editing is out of operator scope). No file was changed."
            foreach ($groupPolicyFileRecord in $groupPolicyFileInventory) {
                Write-StatusLog ("Group Policy file inventory record: " + ($groupPolicyFileRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Group Policy file inventory failed; no policy file was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Default-profile hive candidate metadata only; never loaded ---
        $defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath
        Write-StatusLog ("Default-profile hive candidate (not loaded or validated): " + ($defaultHiveCandidate | ConvertTo-Json -Compress))

        # --- SYSTEM hive: WPBT (core goal) ---
        Write-StatusLog '--- SYSTEM hive: WPBT ---'
        Mount-OfflineHive -HiveName $script:SystemHiveName -HiveFile $systemHiveFile -Confirm:$false

        $controlSet = Get-OfflineControlSet -HiveName $script:SystemHiveName

        # --- Read-only SYSTEM firewall-rule inventory; this does not block traffic ---
        try {
            $firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $firewallReview = @($firewallInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
            Write-StatusLog "Offline FirewallRules inventory: $($firewallInventory.Count) record(s); $($firewallReview.Count) need review. Raw values only; no rule was created, changed, or evaluated for containment."
            foreach ($firewallRecord in $firewallInventory) {
                Write-StatusLog ("FirewallRules inventory record: " + ($firewallRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "FirewallRules inventory failed; no firewall setting was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only service/driver inventory from the selected SYSTEM control set ---
        try {
            $serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath)
                $maximumSubKeys = 256
                if ($KeyPath -eq "$controlSet\Services") { $maximumSubKeys = 2049 }
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $maximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $serviceReview = @($serviceInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline service/driver inventory: $($serviceInventory.Count) record(s); $($serviceReview.Count) need review. Raw selected-control-set values only; no service was classified, changed, or removed."
            foreach ($serviceRecord in $serviceInventory) {
                Write-StatusLog ("Service inventory record: " + ($serviceRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Service/driver inventory failed; no service configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only LSA SSP/AP persistence inventory before any SYSTEM writes ---
        try {
            $lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {
                param($HiveName, $KeyPath, $MaximumValues)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
            })
            $lsaReview = @($lsaInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
            Write-StatusLog "Offline LSA persistence inventory: $($lsaInventory.Count) record(s); $($lsaReview.Count) need review. Read-only named-value probe (Authentication/Notification/Security Packages); no LSA configuration was changed or classified."
            foreach ($lsaRecord in $lsaInventory) {
                Write-StatusLog ("LSA persistence inventory record: " + ($lsaRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "LSA persistence inventory failed; no LSA configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only print monitor inventory before any SYSTEM writes ---
        try {
            $printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath, $MaximumSubKeys)
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $printMonitorReview = @($printMonitorInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline print-monitor inventory: $($printMonitorInventory.Count) record(s); $($printMonitorReview.Count) need review. Read-only monitor-name/value probe; no print configuration was changed or classified."
            foreach ($printMonitorRecord in $printMonitorInventory) {
                Write-StatusLog ("Print-monitor inventory record: " + ($printMonitorRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Print-monitor inventory failed; no print configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only W32Time time-provider inventory before any SYSTEM writes ---
        try {
            $timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {
                param($HiveName, $KeyPath, $MaximumSubKeys)
                Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
            } -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
            })
            $timeProviderReview = @($timeProviderInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
            Write-StatusLog "Offline time-provider inventory: $($timeProviderInventory.Count) record(s); $($timeProviderReview.Count) need review. Read-only provider-name/value probe; no time-provider configuration was changed or classified."
            foreach ($timeProviderRecord in $timeProviderInventory) {
                Write-StatusLog ("Time-provider inventory record: " + ($timeProviderRecord | ConvertTo-Json -Compress -Depth 5))
            }
        }
        catch {
            Write-StatusLog "Time-provider inventory failed; no time-provider configuration was changed: $($_.Exception.Message)" -Level Warning
        }

        # --- Read-only provisioned Appx + capability inventories (21st increment;
        # SOURCED DISM app-package servicing docs, claim C-0031: /Get-ProvisionedAppxPackages
        # and /Get-Capabilities are documented for offline /Image servicing). Read-only:
        # presence/state records only. No package or capability is added, removed or
        # classified here; removals are operator-scope with curated lists (dossier:
        # docs/antimdm-artifact-dossier.md).
        try {
            $appxLines = @(Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$($script:MountDirPath)`"", '/English', '/Get-ProvisionedAppxPackages') -Description 'DISM /Get-ProvisionedAppxPackages (read-only inventory)')
            $appxNames = @(Get-DismAppxPackageName -Lines $appxLines)
            Write-StatusLog "Offline provisioned-Appx inventory: $($appxNames.Count) package(s); names only, no classification or removal (read-only)."
            foreach ($appxName in $appxNames) {
                Write-StatusLog ('ProvisionedAppx record: ' + (ConvertTo-Json -Compress -Depth 3 -InputObject @{ package = $appxName; status = 'Inventoried' }))
            }
        }
        catch {
            Write-StatusLog "Provisioned-Appx inventory failed; nothing was removed: $($_.Exception.Message)" -Level Warning
        }

        # --- Opt-in Company Portal provisioned-appx removal (23rd increment,
        # anti-MDM framing): Company Portal is the Microsoft-documented Intune
        # client app for Windows (claim C-0038 SOURCED, Microsoft Learn) and
        # DISM /Remove-ProvisionedAppxPackage is the documented offline
        # removal (claim C-0031 SOURCED). The package-name prefix match
        # Microsoft.CompanyPortal_ is UNVERIFIED community-consistent (claim
        # C-0039), which is why this is opt-in and default-off. Presence-
        # guarded: only provisioned packages whose Package Name starts with
        # the prefix are removed; images without Company Portal record
        # NotApplicable. The pre-removal list is stored in evidence, absence
        # is read back with a fresh /Get-ProvisionedAppxPackages, and any
        # failed removal refuses the commit. Per-user registrations in
        # existing profiles are not touched; restore = the working copy or
        # re-provision from an operator-retained package source.
        if ($RemoveCompanyPortalAppx) {
            $cpEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($cpEvidenceDir)) {
                throw 'Company Portal removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the pre-removal package snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $cpEvidenceDir -PathType Container)) {
                throw "Company Portal evidence directory does not exist: '$cpEvidenceDir'."
            }
            $cpPreLines = @(Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$($script:MountDirPath)`"", '/English', '/Get-ProvisionedAppxPackages') -Description 'DISM /Get-ProvisionedAppxPackages (Company Portal pre-removal snapshot)')
            $cpPreNames = @(Get-DismAppxPackageName -Lines $cpPreLines)
            $cpMatches = @($cpPreNames | Where-Object { $_ -like 'Microsoft.CompanyPortal_*' })
            $cpPrestatePath = Join-Path $cpEvidenceDir ("companyportal-appx-prestate-" + $runId + ".json")
            $cpPrestateJson = ConvertTo-Json -InputObject @($cpPreNames) -Depth 4
            $utf8NoBomCp = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($cpPrestatePath, $cpPrestateJson, $utf8NoBomCp)
            Write-StatusLog "Company Portal pre-removal provisioned-package snapshot: $(@($cpPreNames).Count) package name(s) stored at '$cpPrestatePath'."
            if ($cpMatches.Count -eq 0) {
                $script:CompanyPortalAppxResults += [ordered]@{ removed = @(); before_count = @($cpPreNames).Count; after_missing = @(); result = 'NotApplicable'; note = 'No provisioned package with Package Name prefix Microsoft.CompanyPortal_ in this image; nothing removed.' }
                Write-StatusLog 'Company Portal provisioned-Appx: no matching package in this image (NotApplicable; no removal attempted).'
            }
            else {
                foreach ($cpName in $cpMatches) {
                    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$($script:MountDirPath)`"", '/Remove-ProvisionedAppxPackage', "/PackageName:$cpName") -Description "DISM /Remove-ProvisionedAppxPackage $cpName (Company Portal, opt-in)"
                    Write-StatusLog "Company Portal provisioned package removed: $cpName"
                }
                $cpPostLines = @(Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$($script:MountDirPath)`"", '/English', '/Get-ProvisionedAppxPackages') -Description 'DISM /Get-ProvisionedAppxPackages (Company Portal readback)')
                $cpPostNames = @(Get-DismAppxPackageName -Lines $cpPostLines)
                $cpStillPresent = @($cpMatches | Where-Object { $cpPostNames -contains $_ })
                if ($cpStillPresent.Count -gt 0) {
                    $script:CompanyPortalAppxResults += [ordered]@{ removed = @($cpMatches); before_count = @($cpPreNames).Count; after_missing = @(); result = 'Blocked'; note = 'Package(s) still present after /Remove-ProvisionedAppxPackage readback; refusing to commit.' }
                    throw "Company Portal removal readback failed: $($cpStillPresent.Count) package(s) still present after /Remove-ProvisionedAppxPackage. Refusing to commit."
                }
                $script:VerifyPassed++
                $script:CompanyPortalAppxResults += [ordered]@{ removed = @($cpMatches); before_count = @($cpPreNames).Count; after_missing = @($cpMatches); result = 'AppliedOffline'; note = 'Provisioned package(s) removed with DISM; fresh /Get-ProvisionedAppxPackages confirms absence (provisioning record only; per-user registrations untouched).' }
                Write-StatusLog "Company Portal removal readback confirmed: $(@($cpMatches).Count) provisioned package(s) absent after removal." -Level Success
            }
        }
        else {
            Write-StatusLog 'Company Portal provisioned-Appx removal skipped: opt-in switch not selected; no package was removed.'
        }
        try {
            $capLines = @(Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @("/Image:`"$($script:MountDirPath)`"", '/English', '/Get-Capabilities') -Description 'DISM /Get-Capabilities (read-only inventory)')
            $capRecords = @()
            $currentCap = $null
            foreach ($capLine in ($capLines | ForEach-Object { [string]$_ })) {
                if ($capLine -match '^\s*Capability Identity\s*:\s*(.+)\s*$') {
                    if ($null -ne $currentCap) { $capRecords += $currentCap }
                    $currentCap = @{ capability = $Matches[1].Trim(); state = 'unknown' }
                }
                elseif ($null -ne $currentCap -and $capLine -match '^\s*State\s*:\s*(.+)\s*$') {
                    $currentCap['state'] = $Matches[1].Trim()
                }
            }
            if ($null -ne $currentCap) { $capRecords += $currentCap }
            Write-StatusLog "Offline capability inventory: $($capRecords.Count) capability record(s); identity/state only, no add or remove (read-only)."
            foreach ($capRecord in $capRecords) {
                Write-StatusLog ('Capability record: ' + (ConvertTo-Json -Compress -Depth 3 -InputObject @{ capability = [string]$capRecord.capability; state = [string]$capRecord.state; status = 'Inventoried' }))
            }
        }
        catch {
            Write-StatusLog "Capability inventory failed; nothing was changed: $($_.Exception.Message)" -Level Warning
        }

        # UNVERIFIED C-0012: community recipe, not a supported behavior contract.
        # See docs/live-lab-validation-plan.md and docs/antimdm-scope.md. Readback proves
        # bytes, not WPBT suppression;
        # this does not remediate firmware persistence or previously run payloads.
        $wpbtPolicy = @{ Hive = 'SYSTEM'; Path = "$controlSet\Control\Session Manager"; Name = 'DisableWpbtExecution'; Type = 'REG_DWORD'; Data = 1; Category = 'Core'; OriginalLine = 36 }
        $wpbtBefore = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
        if ($EnableUnverifiedWpbtValue) {
            Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy -Confirm:$false
        }
        else {
            Write-StatusLog 'WPBT value write skipped: opt-in switch not selected; existing value remains unchanged.'
        }

        if ($EnableUnverifiedWpbtValue -and -not $SkipVerification -and -not $WhatIfPreference) {
            $check = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $wpbtPolicy
            if ($check.Passed) {
                $script:VerifyPassed++
                Write-StatusLog 'Registry readback confirmed DisableWpbtExecution=1 (value present only; WPBT suppression is UNVERIFIED/community-consistent, readback!=behavior).' -Level Success
            }
            else {
                $script:VerifyFailed++
                throw "Registry readback verification failed for DisableWpbtExecution (actual: $($check.Actual) [$($check.ActualKind)], expected: 1 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit."
            }
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $wpbtPolicy.Data; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = $check.Actual; AfterKind = $check.ActualKind; Passed = $check.Passed
                Note = 'Opt-in requested; registry readback confirms value presence only, not WPBT behavior.'
            }
        }
        elseif ($EnableUnverifiedWpbtValue) {
            # SkipVerification: record the requested value and prior state without claiming behavior.
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $wpbtPolicy.Data; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = '<verification skipped>'; AfterKind = $null; Passed = $null
                Note = 'Opt-in requested; value write attempted. Verification skipped; WPBT behavior UNVERIFIED.'
            }
        }
        else {
            $script:WpbtEvidence = @{
                Hive = 'SYSTEM'; Path = $wpbtPolicy.Path; Name = $wpbtPolicy.Name; Type = $wpbtPolicy.Type
                Desired = $null; Before = $wpbtBefore.Actual; BeforeKind = $wpbtBefore.ActualKind
                After = $wpbtBefore.Actual; AfterKind = $wpbtBefore.ActualKind; Passed = $null
                Note = 'Not applied: opt-in switch not selected; existing value left unchanged. WPBT behavior UNVERIFIED.'
            }
        }

        # --- AntiMDM: disable the Automatic-Device-Join task (default-on behind -SkipAntiMDM).
        # The task's registration role is SOURCED (C-0019) and 'a disabled task cannot run'
        # is SOURCED (C-0020); readback proves Enabled=false bytes, runtime non-execution is
        # an R7 observation. Pre-write refusals are recorded, not silent; a failed readback
        # after a write refuses the commit.
        $script:DeviceJoinTaskResult = $null
        if ($SkipAntiMDM) {
            $script:DeviceJoinTaskResult = [pscustomobject]@{ task = 'Automatic-Device-Join'; result = 'NotApplicable'; reason = 'AntiMDM category skipped via -SkipAntiMDM; task file unchanged.' }
            Write-StatusLog 'Automatic-Device-Join task disable skipped: -SkipAntiMDM selected.'
        }
        else {
            $taskEvidenceDir = Get-Ws1EvidenceDirectory
            $taskAction = Disable-OfflineDeviceJoinTask -ImageRoot $script:MountDirPath -RunId $runId -EvidenceDirectory $taskEvidenceDir -TaskRelativePath 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join' -Confirm:$false
            $script:DeviceJoinTaskResult = $taskAction
            if ([string]$taskAction.result -eq 'AppliedOffline') {
                Write-StatusLog ("Automatic-Device-Join task disabled in the mounted image; original XML backed up at '" + [string]$taskAction.backup_path + "'.") -Level Success
            }
            elseif ([string]$taskAction.result -eq 'NotApplicable') {
                Write-StatusLog ("Automatic-Device-Join task: " + [string]$taskAction.reason)
            }
            elseif ([string]$taskAction.result -eq 'Blocked' -and $null -eq $taskAction.backup_path) {
                Write-StatusLog ("Automatic-Device-Join task NOT changed (recorded as Blocked): " + [string]$taskAction.reason) -Level Warning
            }
            else {
                Write-StatusLog ("Automatic-Device-Join task action failed: " + [string]$taskAction.reason) -Level Error
                throw ("Automatic-Device-Join task readback failed after a write: " + [string]$taskAction.reason)
            }
        }

        # --- Anti-MDM: OOBE unattend answers (opt-in -SetOobeUnattendAnswers, 21st
        # increment; claim C-0028 SOURCED, Microsoft Learn ADK unattend OOBE docs).
        # Create-or-merge with backup, validation and hash readback; existing answer
        # values are never overwritten; unsafe files record Blocked and nothing is
        # written. Default off; -WhatIf discloses the plan only.
        $script:OobeAnswersResult = $null
        if ($SetOobeUnattendAnswers) {
            $oobeEvidenceDir = Get-Ws1EvidenceDirectory
            $oobeAction = Add-OfflineOobeUnattendAnswers -WindowsDir (Join-Path $script:MountDirPath 'Windows') -RunId $runId -EvidenceDirectory $oobeEvidenceDir -Confirm:$false
            $script:OobeAnswersResult = $oobeAction
            if ([string]$oobeAction.result -eq 'AppliedOffline') {
                Write-StatusLog ("OOBE unattend answers applied (added: " + (@($oobeAction.added) -join ', ') + "); original backed up at '" + [string]$oobeAction.backup_path + "'.") -Level Success
            }
            elseif ([string]$oobeAction.result -eq 'NoChange') {
                Write-StatusLog ("OOBE unattend answers: " + [string]$oobeAction.reason)
            }
            elseif ([string]$oobeAction.result -eq 'Blocked') {
                Write-StatusLog ("OOBE unattend answers NOT changed (recorded as Blocked): " + [string]$oobeAction.reason) -Level Warning
            }
            else {
                Write-StatusLog ("OOBE unattend answers action: " + [string]$oobeAction.result + ' - ' + [string]$oobeAction.reason)
            }
        }
        else {
            Write-StatusLog 'OOBE unattend answers skipped: opt-in switch not selected; answer file unchanged.'
        }

        # --- Anti-MDM: EnterpriseMgmt enrollment-task disable (opt-in
        # -DisableEnrollmentTasks, 21st increment; claim C-0030 SOURCED, Microsoft
        # Learn Intune auto-enrollment troubleshooting; extended 24th increment to
        # the sibling EnterpriseMgmtNonCritical root, claim C-0045 SOURCED,
        # Microsoft Windows IT Pro Blog: Config Refresh creates its refresh task
        # in the Microsoft/Windows/EnterpriseMgmtNonCritical node and executes
        # deviceenroller.exe). Presence-guarded per root: no task root ->
        # NotApplicable; per-file backup + Settings/Enabled flip + readback;
        # any Blocked file refuses the commit at the aggregate gate.
        # Default off; -WhatIf discloses the plan only.
        $script:EnrollmentTaskResults = @()
        if ($DisableEnrollmentTasks) {
            $enrollTaskRoots = @(
                @{ Label = 'EnterpriseMgmt'; Relative = 'Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt' },
                @{ Label = 'EnterpriseMgmtNonCritical'; Relative = 'Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmtNonCritical' }
            )
            $enrollTaskEvidenceDir = Get-Ws1EvidenceDirectory
            foreach ($enrollTaskRootSpec in $enrollTaskRoots) {
            $enrollTaskRootLabel = [string]$enrollTaskRootSpec.Label
            $enrollTaskRoot = Join-Path $script:MountDirPath ([string]$enrollTaskRootSpec.Relative)
            if (-not (Test-Path -LiteralPath $enrollTaskRoot -PathType Container)) {
                $script:EnrollmentTaskResults += [pscustomobject]@{ task = ('Microsoft\Windows\' + $enrollTaskRootLabel); claim = 'C-0030'; result = 'NotApplicable'; reason = 'No ' + $enrollTaskRootLabel + ' task directory in this image (no enrollment tasks present).'; passed = $true }
                Write-StatusLog ($enrollTaskRootLabel + ' enrollment tasks: no task directory in this image (NotApplicable; no write).')
            }
            else {
                $enrollTaskFiles = @(Get-ChildItem -LiteralPath $enrollTaskRoot -Recurse -File -ErrorAction Stop)
                if ($enrollTaskFiles.Count -eq 0) {
                    $script:EnrollmentTaskResults += [pscustomobject]@{ task = ('Microsoft\Windows\' + $enrollTaskRootLabel); claim = 'C-0030'; result = 'NotApplicable'; reason = $enrollTaskRootLabel + ' directory exists but contains no task files.'; passed = $true }
                    Write-StatusLog ($enrollTaskRootLabel + ' enrollment tasks: directory empty (NotApplicable; no write).')
                }
                else {
                    $enrollApplied = 0
                    $enrollNoChange = 0
                    $enrollNotApplicable = 0
                    $enrollBlocked = 0
                    foreach ($enrollTaskFile in $enrollTaskFiles) {
                        $enrollRel = $enrollTaskFile.FullName.Substring($script:MountDirPath.Length).TrimStart('\')
                        $enrollAction = Disable-OfflineEnrollmentTask -ImageRoot $script:MountDirPath -RunId $runId -EvidenceDirectory $enrollTaskEvidenceDir -TaskRelativePath $enrollRel -Confirm:$false
                        $script:EnrollmentTaskResults += $enrollAction
                        $enrollState = [string]$enrollAction.result
                        if ($enrollState -eq 'AppliedOffline') { $enrollApplied++ }
                        elseif ($enrollState -eq 'NotApplicable') { $enrollNotApplicable++ }
                        elseif ($enrollState -eq 'Blocked') { $enrollBlocked++ }
                        else { $enrollNoChange++ }
                        Write-StatusLog ("Enrollment task " + $enrollRel + ': ' + $enrollState + ' - ' + [string]$enrollAction.reason)
                    }
                    Write-StatusLog ($enrollTaskRootLabel + ' enrollment-task disable summary: applied=' + $enrollApplied + ', already-disabled/other=' + $enrollNoChange + ', not-present=' + $enrollNotApplicable + ', blocked=' + $enrollBlocked + ' (of ' + $enrollTaskFiles.Count + ' file(s)).')
                    if ($enrollBlocked -gt 0) {
                        throw ("$enrollBlocked " + $enrollTaskRootLabel + " enrollment task file(s) recorded Blocked (see log); refusing to commit on an unverified task state.")
                    }
                }
            }
            }
        }
        else {
            Write-StatusLog 'EnterpriseMgmt enrollment-task disable skipped: opt-in switch not selected; task files unchanged.'
        }

        # --- Anti-MDM: disable remote-management services (opt-in
        # -DisableRemoteManagementServices, 20th increment). Evidence: CIS Windows 11
        # benchmark mirrors recommend Disabled (Start REG_DWORD 4) for WinRM,
        # RemoteRegistry and PushToInstall - search-result leads, claims
        # C-0024..C-0026 UNVERIFIED (full CIS text not fetched); CcmExec (ConfigMgr)
        # and IntuneManagementExtension (Intune) exist only when the corresponding
        # management client is installed (claim C-0027). Microsoft's server guidance
        # says "do not disable" these services (server/client divergence recorded in
        # docs/antimdm-scope.md); this targets client images. Boot-critical and
        # never-disable services (RpcSs, HTTP, Lanman*, wuauserv, WinDefend, BFE, ...)
        # are excluded by the explicit target list. Readback proves Start bytes only
        # (runtime non-start is an R7 observation); a missing service key is
        # NotApplicable, never an error. Default off; -WhatIf discloses the plan only.
        if ($DisableRemoteManagementServices) {
            foreach ($svcTarget in $script:RemoteManagementServiceTargets) {
                $svcName = [string]$svcTarget.Name
                $svcPolicy = @{ Hive = 'SYSTEM'; Path = "$controlSet\Services\$svcName"; Name = 'Start'; Type = 'REG_DWORD'; Data = 4; Category = 'RemoteManagement'; OriginalLine = 0 }
                $svcBefore = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $svcPolicy
                if ([string]$svcBefore.Actual -eq '<missing key>' -or [string]$svcBefore.Actual -eq '<missing value>') {
                    $script:RemoteManagementServicesEvidence += [ordered]@{ name = $svcName; claim = [string]$svcTarget.Claim; path = $svcPolicy.Path; before = $svcBefore.Actual; after = $svcBefore.Actual; result = 'NotApplicable'; note = 'Service key or Start value absent in the offline SYSTEM hive; not present on this image; no write attempted.' }
                    Write-StatusLog "Remote-management service $svcName : not present on this image (NotApplicable; no write)."
                    continue
                }
                if ([string]$svcBefore.Actual -notmatch '^\d+$') {
                    $script:RemoteManagementServicesEvidence += [ordered]@{ name = $svcName; claim = [string]$svcTarget.Claim; path = $svcPolicy.Path; before = $svcBefore.Actual; after = $svcBefore.Actual; result = 'Blocked'; note = 'Existing Start value is not a numeric DWORD; refusing to overwrite without operator review.' }
                    Write-StatusLog "Remote-management service $svcName : existing Start value is not numeric; refusing to overwrite (recorded as Blocked)." -Level Warning
                    continue
                }
                if ([int]$svcBefore.Actual -eq 4) {
                    $script:RemoteManagementServicesEvidence += [ordered]@{ name = $svcName; claim = [string]$svcTarget.Claim; path = $svcPolicy.Path; before = $svcBefore.Actual; after = $svcBefore.Actual; result = 'NoChange'; note = 'Already Start=4 (Disabled); no write needed.' }
                    Write-StatusLog "Remote-management service $svcName : already Start=4 (Disabled); no change."
                    continue
                }
                Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $svcPolicy -Confirm:$false
                if ($SkipVerification) {
                    $script:RemoteManagementServicesEvidence += [ordered]@{ name = $svcName; claim = [string]$svcTarget.Claim; path = $svcPolicy.Path; before = $svcBefore.Actual; after = '<verification skipped>'; result = 'WriteAttempted'; note = 'Verification skipped; service Start write attempted; disable UNVERIFIED.' }
                    Write-StatusLog "Remote-management service $svcName : Start write attempted (verification skipped; UNVERIFIED)." -Level Warning
                    continue
                }
                $svcCheck = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $svcPolicy
                if ($svcCheck.Passed) {
                    $script:VerifyPassed++
                    $script:RemoteManagementServicesEvidence += [ordered]@{ name = $svcName; claim = [string]$svcTarget.Claim; path = $svcPolicy.Path; before = $svcBefore.Actual; after = $svcCheck.Actual; result = 'AppliedOffline'; note = 'Start set to 4 (Disabled); readback confirms bytes only; runtime non-start after reboot is an R7 observation.' }
                    Write-StatusLog "Remote-management service $svcName : Start $($svcBefore.Actual) -> 4 (Disabled); readback confirmed." -Level Success
                }
                else {
                    $script:VerifyFailed++
                    throw "Registry readback verification failed for remote-management service $svcName Start (actual: $($svcCheck.Actual) [$($svcCheck.ActualKind)], expected: 4 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit."
                }
            }
        }
        else {
            Write-StatusLog 'Remote-management service disable skipped: opt-in switch not selected; service configuration unchanged.'
        }

        # --- Opt-in MDM platform service disable (23rd increment, anti-MDM
        # framing; OMADMClient target added 24th increment): dmwappushservice
        # routes WAP push messages and synchronizes device-management sessions
        # and DmEnrollmentSvc performs device enrollment activities (both
        # SOURCED from the MicrosoftDocs service-guidelines table, claims
        # C-0035/C-0036); dcsvc is the third-party-documented service name for
        # the WinDC/Declared Configuration engine (claim C-0037
        # SOURCED-THIRD-PARTY; the WinDC dual-enrollment contract itself is
        # SOURCED on Microsoft Learn); OMADMClient is the third-party-
        # documented OMA-DM client service name from the same Patch My PC
        # article (claim C-0044 SOURCED-THIRD-PARTY - the MicrosoftDocs table
        # contains no OMADMClient row, recorded in the claim limits, and the
        # service key is presence-guarded exactly like dcsvc).
        # Same contract as the remote-management list: presence-guarded
        # Start=4 under the offline SYSTEM hive, absent key = NotApplicable,
        # non-numeric Start = Blocked, readback proves bytes only; default
        # off. Client-divergence, Windows-reversion and sysprep caveats are
        # recorded in docs/antimdm-scope.md. Boot-critical/never-disable
        # services are excluded by the explicit target list.
        if ($DisableMdmPlatformServices) {
            foreach ($mdmSvcTarget in $script:MdmPlatformServiceTargets) {
                $mdmSvcName = [string]$mdmSvcTarget.Name
                $mdmSvcPolicy = @{ Hive = 'SYSTEM'; Path = "$controlSet\Services\$mdmSvcName"; Name = 'Start'; Type = 'REG_DWORD'; Data = 4; Category = 'MdmPlatform'; OriginalLine = 0 }
                $mdmSvcBefore = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $mdmSvcPolicy
                if ([string]$mdmSvcBefore.Actual -eq '<missing key>' -or [string]$mdmSvcBefore.Actual -eq '<missing value>') {
                    $script:MdmPlatformServicesEvidence += [ordered]@{ name = $mdmSvcName; claim = [string]$mdmSvcTarget.Claim; label = [string]$mdmSvcTarget.Label; path = $mdmSvcPolicy.Path; before = $mdmSvcBefore.Actual; after = $mdmSvcBefore.Actual; result = 'NotApplicable'; note = 'Service key or Start value absent in the offline SYSTEM hive; not present on this image; no write attempted.' }
                    Write-StatusLog "MDM platform service $mdmSvcName : not present on this image (NotApplicable; no write)."
                    continue
                }
                if ([string]$mdmSvcBefore.Actual -notmatch '^\d+$') {
                    $script:MdmPlatformServicesEvidence += [ordered]@{ name = $mdmSvcName; claim = [string]$mdmSvcTarget.Claim; label = [string]$mdmSvcTarget.Label; path = $mdmSvcPolicy.Path; before = $mdmSvcBefore.Actual; after = $mdmSvcBefore.Actual; result = 'Blocked'; note = 'Existing Start value is not a numeric DWORD; refusing to overwrite without operator review.' }
                    Write-StatusLog "MDM platform service $mdmSvcName : existing Start value is not numeric; refusing to overwrite (recorded as Blocked)." -Level Warning
                    continue
                }
                if ([int]$mdmSvcBefore.Actual -eq 4) {
                    $script:MdmPlatformServicesEvidence += [ordered]@{ name = $mdmSvcName; claim = [string]$mdmSvcTarget.Claim; label = [string]$mdmSvcTarget.Label; path = $mdmSvcPolicy.Path; before = $mdmSvcBefore.Actual; after = $mdmSvcBefore.Actual; result = 'NoChange'; note = 'Already Start=4 (Disabled); no write needed.' }
                    Write-StatusLog "MDM platform service $mdmSvcName : already Start=4 (Disabled); no change."
                    continue
                }
                Add-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $mdmSvcPolicy -Confirm:$false
                if ($SkipVerification) {
                    $script:MdmPlatformServicesEvidence += [ordered]@{ name = $mdmSvcName; claim = [string]$mdmSvcTarget.Claim; label = [string]$mdmSvcTarget.Label; path = $mdmSvcPolicy.Path; before = $mdmSvcBefore.Actual; after = '<verification skipped>'; result = 'WriteAttempted'; note = 'Verification skipped; service Start write attempted; disable UNVERIFIED.' }
                    Write-StatusLog "MDM platform service $mdmSvcName : Start write attempted (verification skipped; UNVERIFIED)." -Level Warning
                    continue
                }
                $mdmSvcCheck = Test-OfflinePolicyValue -HiveName $script:SystemHiveName -Policy $mdmSvcPolicy
                if ($mdmSvcCheck.Passed) {
                    $script:VerifyPassed++
                    $script:MdmPlatformServicesEvidence += [ordered]@{ name = $mdmSvcName; claim = [string]$mdmSvcTarget.Claim; label = [string]$mdmSvcTarget.Label; path = $mdmSvcPolicy.Path; before = $mdmSvcBefore.Actual; after = $mdmSvcCheck.Actual; result = 'AppliedOffline'; note = 'Start set to 4 (Disabled); readback confirms bytes only; runtime non-start after reboot is an R7 observation.' }
                    Write-StatusLog "MDM platform service $mdmSvcName : Start $($mdmSvcBefore.Actual) -> 4 (Disabled); readback confirmed." -Level Success
                }
                else {
                    $script:VerifyFailed++
                    throw "Registry readback verification failed for MDM platform service $mdmSvcName Start (actual: $($mdmSvcCheck.Actual) [$($mdmSvcCheck.ActualKind)], expected: 4 [REG_DWORD]; value mismatch, not a behavior claim). Refusing to commit."
                }
            }
        }
        else {
            Write-StatusLog 'MDM platform service disable skipped: opt-in switch not selected; service configuration unchanged.'
        }

        # --- Opt-in egress block rules: outbound FirewallRules values in the offline
        # SYSTEM hive. Snapshot first, write only operator-supplied targets, reread every
        # value, and refuse the commit if any readback fails.
        $script:EgressResults = @()
        $script:EgressPrestatePath = $null
        if ($script:EgressRules.Count -gt 0) {
            $egressEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($egressEvidenceDir)) {
                throw 'Egress block list supplied but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the pre-write FirewallRules snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $egressEvidenceDir -PathType Container)) {
                throw "Egress evidence directory does not exist: '$egressEvidenceDir'."
            }
            $egressPrestate = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {
                param($HiveName, $KeyPath)
                Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues 4096
            })
            $prestatePath = Join-Path $egressEvidenceDir ("egress-firewall-prestate-" + $runId + ".json")
            $prestateJson = ConvertTo-Json -InputObject @($egressPrestate) -Depth 6
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($prestatePath, $prestateJson, $utf8NoBom)
            $script:EgressPrestatePath = $prestatePath
            Write-StatusLog "FirewallRules pre-write snapshot: $(@($egressPrestate).Count) value(s) stored at '$prestatePath' before any egress rule is added."
            foreach ($egressRule in $script:EgressRules) {
                $egressValueName = Get-EgressFirewallValueName -Rule $egressRule
                $egressExpected = ConvertTo-EgressFirewallRuleString -Rule $egressRule -RunId $runId
                $preHit = @($egressPrestate | Where-Object { [string]$_.ValueName -eq $egressValueName })
                $egressEntry = [ordered]@{
                    id = [string]$egressRule.id
                    value_name = $egressValueName
                    addresses = @($egressRule.remote_addresses)
                    existed_before = ($preHit.Count -gt 0)
                    wrote = $false
                    passed = $null
                }
                $wroteEgress = Add-OfflineEgressBlockRule -HiveName $script:SystemHiveName -ControlSet $controlSet -Rule $egressRule -RunId $runId -Confirm:$false
                $egressEntry['wrote'] = [bool]$wroteEgress
                $egressCheck = Test-OfflineEgressBlockRule -HiveName $script:SystemHiveName -ControlSet $controlSet -ValueName $egressValueName -ExpectedData $egressExpected
                $egressEntry['passed'] = [bool]$egressCheck.Passed
                $script:EgressResults += [pscustomobject]$egressEntry
                if ($egressCheck.Passed) {
                    $script:VerifyPassed++
                    Write-StatusLog ("Egress block rule readback confirmed: " + $egressValueName + " (" + [string]::Join(', ', $egressRule.remote_addresses) + "). Bytes only; enforcement is an R7 observation.") -Level Success
                }
                else {
                    $script:VerifyFailed++
                    Write-StatusLog ("Egress block rule readback FAILED: " + $egressValueName + " (actual: " + [string]$egressCheck.Actual + ")") -Level Error
                }
            }
            $egressFailed = @($script:EgressResults | Where-Object { $_.passed -ne $true }).Count
            if ($egressFailed -gt 0) {
                throw "Verification failed for $egressFailed egress block rule(s). Refusing to commit a partially-written image."
            }
        }

        # --- SOFTWARE hive: policy catalog (SYSTEM stays loaded for the opt-ins below) ---
        Write-StatusLog '--- SOFTWARE hive: policy registry values ---'
        $catalog = @(Get-PolicyCatalog -Snapshot $script:CatalogueSnapshot)
        # Split user-scope rows (hive HKCU) from machine-scope rows: the machine
        # loop below writes only SOFTWARE-hive rows; user rows are written against
        # the default-user NTUSER.DAT template after the profile inventory.
        $userCatalog = @($catalog | Where-Object { [string]$_.Hive -eq 'HKCU' })
        $catalog = @($catalog | Where-Object { [string]$_.Hive -ne 'HKCU' })
        Write-StatusLog "Policy catalog contains $($catalog.Count) machine-scope values after -Skip* filtering."
        if ($userCatalog.Count -gt 0) {
            Write-StatusLog "User-scope policy rows: $($userCatalog.Count) (default-user NTUSER.DAT template; written on a real apply only, read back before unload)."
        }
        if ($catalog.Count -eq 0) {
            Write-StatusLog 'Catalog is empty after filtering (all categories skipped). Nothing to write to SOFTWARE hive.' -Level Warning
        }

        Mount-OfflineHive -HiveName $script:SoftwareHiveName -HiveFile $softwareHiveFile -Confirm:$false

        # --- Read-only Image File Execution Options inventory before policy writes ---
        $ifeoRoots = @('Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
        $ifeoInventory = New-Object 'System.Collections.Generic.List[object]'
        foreach ($ifeoRoot in $ifeoRoots) {
            try {
                $ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {
                    param($HiveName, $KeyPath)
                    Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys 256
                } -KeyReader {
                    param($HiveName, $KeyPath, $MaximumValues)
                    Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
                } -MaximumEntries 256 -MaximumValues 64)
                foreach ($ifeoRow in $ifeoRows) { $ifeoInventory.Add($ifeoRow) }
            }
            catch {
                $ifeoInventory.Add([pscustomobject]@{
                    HiveName = $script:SoftwareHiveName; RootPath = $ifeoRoot; KeyPath = $ifeoRoot
                    ImageName = ''; ValueName = ''; Kind = ''; Data = $null
                    Status = 'ReadError'; Error = $_.Exception.Message
                })
            }
        }
        $ifeoReview = @($ifeoInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'SubKeyPresent') })
        Write-StatusLog "Offline IFEO inventory: $($ifeoInventory.Count) record(s); $($ifeoReview.Count) need review. Raw SOFTWARE values only; no launch configuration was classified or changed."
        foreach ($ifeoRecord in $ifeoInventory) {
            Write-StatusLog ("IFEO inventory record: " + ($ifeoRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only machine shell-folder values before policy writes ---
        $shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $shellFolderReview = @($shellFolderInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline machine shell-folder inventory: $($shellFolderInventory.Count) record(s); $($shellFolderReview.Count) need review. Raw values only; paths not expanded or followed; user hives excluded."
        foreach ($shellFolderRecord in $shellFolderInventory) {
            Write-StatusLog ("Shell-folder inventory record: " + ($shellFolderRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only certificate-store entry-name inventory before policy writes ---
        $certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        })
        $certificateReview = @($certificateInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline certificate-store inventory: $($certificateInventory.Count) record(s); $($certificateReview.Count) need review. Entry names only; no certificate data read, trust assessed, or entries changed."
        foreach ($certificateRecord in $certificateInventory) {
            Write-StatusLog ("Certificate-store inventory record: " + ($certificateRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only MDM enrollment metadata inventory before policy writes ---
        $enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        })
        $enrollmentReview = @($enrollmentInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'MissingOrInaccessible') })
        Write-StatusLog "Offline MDM enrollment inventory: $($enrollmentInventory.Count) record(s); $($enrollmentReview.Count) need review. Presence/count metadata only; enrollment entry names/values are not emitted, no enrollment state was changed or removed."
        foreach ($enrollmentRecord in $enrollmentInventory) {
            Write-StatusLog ("Enrollment inventory record: " + ($enrollmentRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # Read-only Autopilot / Autopilot device preparation local surfaces
        # (presence/count only; subkey names and values are never emitted).
        $autopilotInventory = @(Get-OfflineAutopilotInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        } -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $autopilotReview = @($autopilotInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'MissingOrInaccessible') })
        Write-StatusLog "Offline Autopilot/device-preparation inventory: $($autopilotInventory.Count) record(s); $($autopilotReview.Count) need review. Presence/count metadata only; subkey names and values are not emitted, no Autopilot or association state was changed. Service-side registration, device association, and tenant assignment remain Tier C."
        foreach ($autopilotRecord in $autopilotInventory) {
            Write-StatusLog ("Autopilot inventory record: " + ($autopilotRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # Read-only enrollment state/provider detection aggregates (section 8);
        # entry names and identity/provider text are never emitted.
        $enrollmentStateInventory = @(Get-OfflineEnrollmentStateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        } -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $enrollmentStateReview = @($enrollmentStateInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'MissingOrInaccessible') })
        Write-StatusLog "Offline enrollment-state detection: $($enrollmentStateInventory.Count) record(s); $($enrollmentStateReview.Count) need review. Aggregate EnrollmentState/ProviderID counts only; no entry names, identity values, or provider text emitted; detection is read-only and nothing was removed."
        foreach ($enrollmentStateRecord in $enrollmentStateInventory) {
            Write-StatusLog ("Enrollment-state detection record: " + ($enrollmentStateRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # Read-only MDM policy value-name presence (QuickNote section 1), including
        # the two JoinMDM element names; element data is never emitted.
        $mdmPolicyValueInventory = @(Get-OfflineMdmPolicyValueInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $mdmPolicyValueReview = @($mdmPolicyValueInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'MissingOrInaccessible') })
        Write-StatusLog "Offline MDM policy value-name inventory: $($mdmPolicyValueInventory.Count) record(s); $($mdmPolicyValueReview.Count) need review. Presence flags for the researched value-name set only; element data (incl. MDMApplicationId text) never emitted and nothing written or removed."
        foreach ($mdmPolicyValueRecord in $mdmPolicyValueInventory) {
            Write-StatusLog ("MDM policy value-name inventory record: " + ($mdmPolicyValueRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # Read-only Autopilot diagnostics probe + exact-name profile-file presence.
        $autopilotDiagnosticsInventory = @(Get-OfflineAutopilotDiagnosticsInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        } -ImageRoot $script:MountDirPath)
        $autopilotDiagnosticsReview = @($autopilotDiagnosticsInventory | Where-Object { $_.Status -notin @('Read', 'Present', 'MissingOrInaccessible') })
        Write-StatusLog "Offline Autopilot diagnostics/profile-file inventory: $($autopilotDiagnosticsInventory.Count) record(s); $($autopilotDiagnosticsReview.Count) need review. IsAutopilotDisabled 0/1 diagnostic and file metadata only; other value names/data and profile contents were never emitted; nothing was changed."
        foreach ($autopilotDiagnosticsRecord in $autopilotDiagnosticsInventory) {
            Write-StatusLog ("Autopilot diagnostics inventory record: " + ($autopilotDiagnosticsRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only AppInit-related value inventory before policy writes ---
        $appInitKeyPath = 'Microsoft\Windows NT\CurrentVersion\Windows'
        $appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        } -MaximumValues 64)
        $appInitReview = @($appInitInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty') })
        Write-StatusLog "Offline AppInit-related key inventory: $($appInitInventory.Count) record(s); $($appInitReview.Count) need review. Raw SOFTWARE values only; no DLL or load setting was classified or changed."
        foreach ($appInitRecord in $appInitInventory) {
            Write-StatusLog ("AppInit-related inventory record: " + ($appInitRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only machine SOFTWARE Run/RunOnce inventory before policy writes ---
        $runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath
        })
        $runKeyReview = @($runKeyInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'Missing') })
        Write-StatusLog "Offline machine Run/RunOnce inventory: $($runKeyInventory.Count) record(s); $($runKeyReview.Count) need review. Read-only inventory; no registry value was changed or classified."
        foreach ($runKeyRecord in $runKeyInventory) {
            Write-StatusLog ("Run/RunOnce inventory record: " + ($runKeyRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only Winlogon autologon metadata inventory before policy writes ---
        $autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeyMetadataSnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $autoLogonReview = @($autoLogonInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
        Write-StatusLog "Offline Winlogon AutoAdminLogon inventory: $($autoLogonInventory.Count) metadata record(s); $($autoLogonReview.Count) need review. Value data is deliberately omitted; no logon configuration was changed."
        foreach ($autoLogonRecord in $autoLogonInventory) {
            Write-StatusLog ("Winlogon AutoAdminLogon metadata: " + ($autoLogonRecord | ConvertTo-Json -Compress -Depth 5))
        }

        # --- Read-only Winlogon persistence-value inventory before policy writes ---
        $winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {
            param($HiveName, $KeyPath, $MaximumValues)
            Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues $MaximumValues
        })
        $winlogonPersistenceReview = @($winlogonPersistenceInventory | Where-Object { $_.Status -notin @('Present', 'Absent', 'KeyEmpty') })
        Write-StatusLog "Offline Winlogon persistence inventory: $($winlogonPersistenceInventory.Count) record(s); $($winlogonPersistenceReview.Count) need review. Read-only named-value probe (Shell/Userinit/Taskman); no logon configuration was changed or classified."
        foreach ($winlogonPersistenceRecord in $winlogonPersistenceInventory) {
            Write-StatusLog ("Winlogon persistence inventory record: " + ($winlogonPersistenceRecord | ConvertTo-Json -Compress -Depth 5))
        }

        foreach ($policy in $catalog) {
            $before = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
            $row = @{
                Hive = 'SOFTWARE'; Path = $policy.Path; Name = $policy.Name; Type = $policy.Type; Category = $policy.Category
                Desired = $policy.Data; Before = $before.Actual; BeforeKind = $before.ActualKind
                After = $null; AfterKind = $null; Passed = $null
                CatalogueId = $policy.CatalogueId; Claims = @($policy.Claims); Label = $policy.Label
                Goal = $policy.Goal; RuntimeValidation = $policy.RuntimeValidation; Applicability = $policy.Applicability
            }
            $null = $script:EvidenceRows.Add($row)
            Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy -Confirm:$false
        }
        Write-StatusLog "Writes complete: $($script:WriteSuccess) succeeded, $($script:WriteFailed) failed." -Level Success

        # --- Verify every value before unload/commit ---
        if (-not $SkipVerification -and -not $WhatIfPreference) {
            Write-StatusLog 'Verifying all written values with typed registry readback ...'
            $verifyFailures = @()
            $idx = -1
            foreach ($policy in $catalog) {
                $idx++
                $check = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $policy
                if ($check.Passed) {
                    $script:VerifyPassed++
                }
                else {
                    $script:VerifyFailed++
                    $verifyFailures += "$($policy.Path)\$($policy.Name) (expected $($policy.Data) [$($policy.Type)], actual $($check.Actual) [$($check.ActualKind)])"
                }
                $row = $script:EvidenceRows[$idx]
                $row.After = $check.Actual
                $row.AfterKind = $check.ActualKind
                $row.Passed = $check.Passed
            }
            if ($verifyFailures.Count -gt 0) {
                Write-StatusLog "Verification failures ($($verifyFailures.Count)):" -Level Error
                foreach ($failure in $verifyFailures) {
                    Write-StatusLog "  $failure" -Level Error
                }
                throw "Verification failed for $($verifyFailures.Count) value(s). Refusing to commit a partially-written image. Use -Discard to test, or investigate the failures above."
            }
            if ($EnableUnverifiedWpbtValue) {
                Write-StatusLog "Registry readback passed for all $($catalog.Count) SOFTWARE values and the opt-in DisableWpbtExecution value (presence only; WPBT behavior UNVERIFIED)." -Level Success
            }
            else {
                Write-StatusLog "Registry readback passed for all $($catalog.Count) SOFTWARE values; DisableWpbtExecution was not requested and was left unchanged." -Level Success
            }
        }
        elseif ($WhatIfPreference) {
            Write-StatusLog 'WhatIf: verification skipped (no writes performed).' -Level Warning
        }
        else {
            Write-StatusLog 'Verification skipped via -SkipVerification (not recommended).' -Level Warning
        }

        # --- Opt-in AntiMDM: hide the Access work or school Settings page (C-0023,
        # SOURCED-THIRD-PARTY). A brand-new machine SettingsPageVisibility value is the
        # only write; existing content is never merged or overwritten because the
        # multi-entry separator is not first-party documented. UI-only: the underlying
        # enrollment mechanisms are addressed by the policy rows above.
        $script:WorkplacePageHideEvidence = $null
        if ($EnableWorkplacePageHide) {
            $spvPolicyPath = 'Microsoft\Windows\CurrentVersion\Policies\Explorer'
            $spvExisting = $null
            $spvConflictReason = ''
            $spvKey = $null
            try {
                $spvKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$($script:SoftwareHiveName)\$spvPolicyPath")
                if ($null -ne $spvKey -and ($spvKey.GetValueNames() -contains 'SettingsPageVisibility')) {
                    $spvKind = $spvKey.GetValueKind('SettingsPageVisibility')
                    if ($spvKind -eq [Microsoft.Win32.RegistryValueKind]::String) {
                        $spvExisting = [string]$spvKey.GetValue('SettingsPageVisibility', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    }
                    else {
                        $spvConflictReason = "existing SettingsPageVisibility is $($spvKind.ToString()), not REG_SZ; left unchanged for the operator to resolve."
                    }
                }
            }
            finally { if ($null -ne $spvKey) { $spvKey.Dispose() } }
            $spvDecision = if ([string]::IsNullOrEmpty($spvConflictReason)) { Get-WorkplacePageHideDecision -ExistingValue $spvExisting } else { 'Conflict' }
            if ($spvDecision -eq 'Write') {
                $spvPolicy = @{ Hive = 'SOFTWARE'; Path = $spvPolicyPath; Name = 'SettingsPageVisibility'; Type = 'REG_SZ'; Data = 'hide:ms-settings:workplace'; Category = 'AntiMDM'; OriginalLine = 0 }
                Add-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $spvPolicy -Confirm:$false
                $spvCheck = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $spvPolicy
                if ($spvCheck.Passed) {
                    $script:VerifyPassed++
                    $script:WorkplacePageHideEvidence = @{ decision = 'Written'; path = $spvPolicyPath; value = 'hide:ms-settings:workplace'; passed = $true; note = 'UI-only page hide; bytes confirmed by readback.' }
                    Write-StatusLog 'SettingsPageVisibility written with hide:ms-settings:workplace (new value only; UI-level page hide, not an enrollment block).' -Level Success
                }
                else {
                    $script:VerifyFailed++
                    $script:WorkplacePageHideEvidence = @{ decision = 'Written'; value = 'hide:ms-settings:workplace'; passed = $false; note = "readback failed (actual: $($spvCheck.Actual))" }
                    Write-StatusLog "SettingsPageVisibility readback failed (actual: $($spvCheck.Actual))." -Level Error
                    throw 'Verification failed for SettingsPageVisibility. Refusing to commit a partially-written image.'
                }
            }
            elseif ($spvDecision -eq 'AlreadyPresent') {
                $spvPolicy = @{ Hive = 'SOFTWARE'; Path = $spvPolicyPath; Name = 'SettingsPageVisibility'; Type = 'REG_SZ'; Data = $spvExisting; Category = 'AntiMDM'; OriginalLine = 0 }
                $spvCheck = Test-OfflinePolicyValue -HiveName $script:SoftwareHiveName -Policy $spvPolicy
                $script:WorkplacePageHideEvidence = @{ decision = 'AlreadyPresent'; path = $spvPolicyPath; value = $spvExisting; passed = [bool]$spvCheck.Passed; note = 'workplace hide token already present; no write performed.' }
                if ($spvCheck.Passed) { $script:VerifyPassed++ }
                else { $script:VerifyFailed++ }
                Write-StatusLog 'SettingsPageVisibility already contains hide:ms-settings:workplace; no write performed.'
            }
            else {
                $reason = if ([string]::IsNullOrEmpty($spvConflictReason)) { 'existing SettingsPageVisibility content does not include the workplace token and is never extended or overwritten (merge separator is not first-party documented)' } else { $spvConflictReason }
                $script:WorkplacePageHideEvidence = @{ decision = 'Conflict'; passed = $null; note = $reason }
                Write-StatusLog ("SettingsPageVisibility NOT changed (recorded as Conflict): " + $reason) -Level Warning
            }
        }

        # --- Offline target metadata (provenance: mounted image; presence only) ---
        try {
            $targetMeta = [ordered]@{ status = 'read'; provenance = 'mounted-image offline read (SOFTWARE hive + ntdll.dll PE header); value presence/metadata only, not a runtime or authenticity claim' }
            $ntValues = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath 'Microsoft\Windows NT\CurrentVersion' -MaximumValues 128)
            foreach ($wantedName in @('ProductName', 'EditionID', 'DisplayVersion', 'CurrentBuild', 'UBR', 'BuildLabEx', 'InstallationType')) {
                $wantedHit = $ntValues | Where-Object { $_.ValueName -eq $wantedName -and $_.Status -eq 'Read' } | Select-Object -First 1
                if ($null -ne $wantedHit) { $targetMeta[$wantedName] = $wantedHit.Data }
            }
            $archPath = Join-Path $script:MountDirPath 'Windows\System32\ntdll.dll'
            $archValue = 'unavailable'
            if (Test-Path -LiteralPath $archPath -PathType Leaf) {
                try {
                    $archStream = [System.IO.File]::Open($archPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
                    try {
                        $archReader = New-Object System.IO.BinaryReader($archStream)
                        if ($archStream.Length -lt 0x40) {
                            $archValue = 'pe-header-too-short'
                        }
                        else {
                            $archStream.Position = 0x3C
                            $peOffset = $archReader.ReadUInt32()
                            if ($peOffset -gt ($archStream.Length - 6)) {
                                $archValue = 'pe-offset-out-of-bounds'
                            }
                            else {
                                $archStream.Position = $peOffset
                                $peSignature = $archReader.ReadUInt32()
                                if ($peSignature -eq 0x00004550) {
                                    $machine = $archReader.ReadUInt16()
                                    if ($machine -eq 0x8664) { $archValue = 'x64' }
                                    elseif ($machine -eq 0xAA64) { $archValue = 'arm64' }
                                    elseif ($machine -eq 0x014c) { $archValue = 'x86' }
                                    else { $archValue = 'machine-0x' + ('{0:X4}' -f $machine) }
                                }
                                else { $archValue = 'pe-signature-unexpected' }
                            }
                        }
                    }
                    finally { $archStream.Dispose() }
                }
                catch { $archValue = 'read-failed: ' + $_.Exception.Message }
            }
            $targetMeta['architecture_ntdll'] = $archValue
            $targetMeta['read_utc'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $script:TargetMetadata = $targetMeta
        }
        catch {
            $script:TargetMetadata = [ordered]@{ status = 'read-failed'; detail = $_.Exception.Message }
            Write-StatusLog "Target metadata read failed (image untouched): $($_.Exception.Message)" -Level Warning
        }

        # --- Default-User profile hive: read-only first-logon template inventory ---
        Assert-NoImageLinkPath -ImageRoot $script:MountDirPath -RelativePath 'Users\Default\NTUSER.DAT'
        $defaultUserHiveFile = Join-Path $script:MountDirPath 'Users\Default\NTUSER.DAT'
        if (Test-Path -LiteralPath $defaultUserHiveFile -PathType Leaf) {
            try {
                Mount-OfflineHive -HiveName $script:DefaultUserHiveName -HiveFile $defaultUserHiveFile -Confirm:$false
                try {
                    $duRunInventory = @(Get-OfflineRunKeyInventory -HiveName $script:DefaultUserHiveName -KeyReader {
                        param($HiveName, $KeyPath)
                        Get-OfflineRegistryKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumValues 64
                    })
                    $duRunReview = @($duRunInventory | Where-Object { $_.Status -notin @('Read', 'KeyEmpty', 'Missing', 'NoSnapshot') })
                    $duMdmPolicy = @(Get-OfflineRegistryKeySnapshot -HiveName $script:DefaultUserHiveName -KeyPath 'Software\Policies\Microsoft\Windows\CurrentVersion\MDM' -MaximumValues 32)
                    $duMdmStatus = 'absent'
                    if ($duMdmPolicy.Count -gt 0 -and $duMdmPolicy[0].Status -eq 'Read') { $duMdmStatus = 'present' }
                    $script:DefaultUserProfileSummary = [ordered]@{
                        status = 'inventoried'
                        hive = 'Users\Default\NTUSER.DAT'
                        run_records = $duRunInventory.Count
                        run_records_needing_review = $duRunReview.Count
                        mdm_policy_key = $duMdmStatus
                        note = 'read-only inventory of the first-logon template profile; no value was changed and no raw Run target is claimed as executed'
                    }
                    foreach ($duRecord in $duRunInventory) {
                        Write-StatusLog ("Default-User Run/RunOnce inventory record: " + ($duRecord | ConvertTo-Json -Compress -Depth 5))
                    }
                }
                finally {
                    Dismount-OfflineHive -HiveName $script:DefaultUserHiveName -Confirm:$false
                    $script:DefaultUserHiveLoaded = $false
                }
            }
            catch {
                $script:DefaultUserProfileSummary = [ordered]@{ status = 'read-failed'; hive = 'Users\Default\NTUSER.DAT'; detail = $_.Exception.Message }
                Write-StatusLog "Default-User hive inventory failed; no profile value was changed: $($_.Exception.Message)" -Level Warning
            }
        }
        else {
            $script:DefaultUserProfileSummary = [ordered]@{ status = 'absent'; hive = 'Users\Default\NTUSER.DAT'; note = 'no Default-User NTUSER.DAT present in the mounted image' }
        }

        # --- Default-User policy catalog: user-scope catalogue rows ----------------
        # The default-user template is the only profile namespace an offline image can
        # express: these writes affect profiles created after servicing. The hive is
        # mounted under the run-unique alias, every value is read back before unload,
        # and a failed unload surfaces through the run's cleanup path (same contract
        # as the SOFTWARE hive). An absent NTUSER.DAT refuses instead of skipping.
        if ($userCatalog.Count -gt 0) {
            Write-StatusLog "--- Default-User hive: user-scope policy registry values ($($userCatalog.Count)) ---"
            if (-not (Test-Path -LiteralPath $defaultUserHiveFile -PathType Leaf)) {
                throw "User-scope catalogue rows are selected but 'Users\Default\NTUSER.DAT' is missing from the mounted image; refusing to continue so default-on user-scope writes are never silently skipped."
            }
            Mount-OfflineHive -HiveName $script:DefaultUserHiveName -HiveFile $defaultUserHiveFile -Confirm:$false
            foreach ($policy in $userCatalog) {
                $before = Test-OfflinePolicyValue -HiveName $script:DefaultUserHiveName -Policy $policy
                $row = @{
                    Hive = 'HKCU'; Path = $policy.Path; Name = $policy.Name; Type = $policy.Type; Category = $policy.Category
                    Desired = $policy.Data; Before = $before.Actual; BeforeKind = $before.ActualKind
                    After = $null; AfterKind = $null; Passed = $null
                    CatalogueId = $policy.CatalogueId; Claims = @($policy.Claims); Label = $policy.Label
                    Goal = $policy.Goal; RuntimeValidation = $policy.RuntimeValidation; Applicability = $policy.Applicability
                }
                $null = $script:EvidenceRows.Add($row)
                Add-OfflinePolicyValue -HiveName $script:DefaultUserHiveName -Policy $policy -Confirm:$false
            }
            Write-StatusLog "Writes complete: $($script:WriteSuccess) succeeded, $($script:WriteFailed) failed (cumulative across all hives)." -Level Success
            if (-not $SkipVerification -and -not $WhatIfPreference) {
                Write-StatusLog 'Verifying default-user values with typed registry readback ...'
                $verifyFailures = @()
                $userIdx = -1
                foreach ($policy in $userCatalog) {
                    $userIdx++
                    $check = Test-OfflinePolicyValue -HiveName $script:DefaultUserHiveName -Policy $policy
                    if ($check.Passed) {
                        $script:VerifyPassed++
                    }
                    else {
                        $script:VerifyFailed++
                        $verifyFailures += "$($policy.Path)\$($policy.Name) (expected $($policy.Data) [$($policy.Type)], actual $($check.Actual) [$($check.ActualKind)])"
                    }
                    $row = $script:EvidenceRows[$catalog.Count + $userIdx]
                    $row.After = $check.Actual
                    $row.AfterKind = $check.ActualKind
                    $row.Passed = $check.Passed
                }
                if ($verifyFailures.Count -gt 0) {
                    Write-StatusLog "Default-user verification failures ($($verifyFailures.Count)):" -Level Error
                    foreach ($failure in $verifyFailures) {
                        Write-StatusLog "  $failure" -Level Error
                    }
                    throw "Default-user verification failed for $($verifyFailures.Count) value(s). Refusing to commit a partially-written image."
                }
                Write-StatusLog "Registry readback passed for all $($userCatalog.Count) default-user values." -Level Success
            }
            elseif ($WhatIfPreference) {
                Write-StatusLog 'WhatIf: default-user verification skipped (no writes performed).' -Level Warning
            }
            else {
                Write-StatusLog 'Default-user verification skipped via -SkipVerification (not recommended).' -Level Warning
            }
            Dismount-OfflineHive -HiveName $script:DefaultUserHiveName -Confirm:$false
            $script:DefaultUserHiveLoaded = $false
        }

        # --- Nested WS2 phases + optional Tier B staging while the mount is live ---
        # --- Opt-in enrollment deep-link handler disable (23rd increment,
        # anti-MDM framing): Microsoft Learn documents ms-device-enrollment:
        # deep links as a supported path into the built-in enrollment app
        # (claim C-0040 SOURCED); the machine-side protocol registration is
        # observed under HKEY_CLASSES_ROOT\ms-device-enrollment on a standard
        # image (claim C-0041 SOURCED-THIRD-PARTY), which maps to
        # SOFTWARE\Classes\ms-device-enrollment in the offline SOFTWARE hive.
        # Presence-guarded: snapshot the whole key tree to evidence JSON first
        # (bounded walk), reg.exe DELETE /f, then readback proves key absence;
        # an absent key is NotApplicable and is never guessed as a
        # manifest-based registration. Requires an evidence directory. The
        # snapshot records values only (no security descriptors); restore =
        # re-create keys/values from the snapshot or the working copy.
        if ($DisableEnrollmentUriHandler) {
            $uriEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($uriEvidenceDir)) {
                throw 'Enrollment URI handler removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the key-tree snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $uriEvidenceDir -PathType Container)) {
                throw "Enrollment URI handler evidence directory does not exist: '$uriEvidenceDir'."
            }
            $uriKeyPath = 'Classes\ms-device-enrollment'
            $uriTree = New-Object 'System.Collections.Generic.List[object]'
            $uriQueue = New-Object 'System.Collections.Queue'
            $uriQueue.Enqueue($uriKeyPath)
            $uriPresent = $false
            $uriVisited = 0
            while ($uriQueue.Count -gt 0 -and $uriVisited -lt 512 -and $uriTree.Count -lt 256) {
                $uriVisited++
                $uriCurrent = [string]$uriQueue.Dequeue()
                $uriValues = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $uriCurrent -MaximumValues 64)
                foreach ($uriValue in $uriValues) {
                    if ($uriValue.Status -eq 'Read') {
                        $uriPresent = $true
                        $uriTree.Add([ordered]@{ key = $uriCurrent; value = [string]$uriValue.ValueName; kind = [string]$uriValue.Kind; data = $uriValue.Data })
                    }
                    elseif ($uriValue.Status -eq 'KeyEmpty') {
                        $uriPresent = $true
                    }
                }
                $uriSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $uriCurrent -MaximumSubKeys 64)
                foreach ($uriSub in $uriSubs) {
                    if ($uriSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$uriSub.SubKeyName)) {
                        $uriQueue.Enqueue($uriCurrent + '\' + [string]$uriSub.SubKeyName)
                    }
                }
            }
            if (-not $uriPresent) {
                $script:EnrollmentUriHandlerEvidence = [ordered]@{ key = $uriKeyPath; before = 'absent'; after = 'absent'; result = 'NotApplicable'; note = 'ms-device-enrollment key absent from the offline SOFTWARE hive (a manifest-based registration, if any, is not offline-verifiable; recorded, never guessed).' }
                Write-StatusLog 'Enrollment deep-link handler: ms-device-enrollment key absent from the offline SOFTWARE hive (NotApplicable; no write).'
            }
            else {
                $uriPrestatePath = Join-Path $uriEvidenceDir ("enrollment-uri-handler-prestate-" + $runId + ".json")
                $uriPrestateJson = ConvertTo-Json -InputObject $uriTree.ToArray() -Depth 6
                $utf8NoBomUri = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($uriPrestatePath, $uriPrestateJson, $utf8NoBomUri)
                Write-StatusLog "Enrollment deep-link handler snapshot: $($uriTree.Count) value record(s) stored at '$uriPrestatePath' before any delete."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$uriKeyPath", '/f') -Description 'reg.exe DELETE ms-device-enrollment protocol handler key'
                $uriAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $uriKeyPath -MaximumValues 8)
                $uriStillThere = @($uriAfter | Where-Object { $_.Status -eq 'Read' -or $_.Status -eq 'KeyEmpty' }).Count -gt 0
                if ($uriStillThere) {
                    $script:EnrollmentUriHandlerEvidence = [ordered]@{ key = $uriKeyPath; before = 'present'; after = 'present'; result = 'Blocked'; note = 'Key still present after reg.exe DELETE readback; refusing to commit.'; snapshot = $uriPrestatePath }
                    throw "Enrollment deep-link handler readback failed: $uriKeyPath still present after reg.exe DELETE. Refusing to commit."
                }
                $script:VerifyPassed++
                $script:EnrollmentUriHandlerEvidence = [ordered]@{ key = $uriKeyPath; before = 'present'; after = 'absent'; result = 'AppliedOffline'; note = 'Key tree snapshotted to evidence then deleted; readback confirms key absence (bytes only; deep-link non-resolution is an R7 observation).'; snapshot = $uriPrestatePath }
                Write-StatusLog "Enrollment deep-link handler $uriKeyPath removed; readback confirms key absence (snapshot: $uriPrestatePath)." -Level Success
            }
        }
        else {
            Write-StatusLog 'Enrollment deep-link handler removal skipped: opt-in switch not selected; SOFTWARE\Classes\ms-device-enrollment unchanged.'
        }

        # --- Opt-in MDM enrollment-residue removal (24th increment, anti-MDM
        # framing): Microsoft Learn diagnose-enrollment documents that outdated
        # enrollment entries under HKLM\SOFTWARE\Microsoft\Enrollments can
        # survive unenrollment and that removing the registry key manually is
        # a resolution (claim C-0042 SOURCED); third-party removal scripts
        # delete exactly this per-enrollment GUID family - Enrollments\<ID>,
        # Enrollments\Status\<ID>, EnterpriseResourceManager\Tracked\<ID>,
        # PolicyManager\AdmxInstalled\<ID>, PolicyManager\Providers\<ID>,
        # Provisioning\OMADM\Accounts|Logger|Sessions\<ID> - while preserving
        # the housekeeping subkeys Context/Ownership/Status/ValidNodePaths
        # (claim C-0043 SOURCED-THIRD-PARTY). Shape-guarded: only canonical
        # [8,4,4,4,12] GUID children are ever deleted; housekeeping subkeys
        # and every non-GUID child (e.g. ExternallyManaged) are preserved by
        # construction. Every targeted tree is snapshotted to evidence JSON
        # first, deleted with reg.exe DELETE /f, and all roots are
        # re-enumerated so any surviving GUID (or an unreadable root, which
        # would make completeness unprovable) refuses the commit. The OMADM
        # Logger CurrentEnrollmentId value is removed only when its data
        # matches a GUID deleted in the same run; otherwise it is left and
        # recorded. Absence of every GUID target records NotApplicable.
        # Requires an evidence directory; default off.
        if ($RemoveEnrollmentResidue) {
            $residueEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($residueEvidenceDir)) {
                throw 'Enrollment residue removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $residueEvidenceDir -PathType Container)) {
                throw "Enrollment residue evidence directory does not exist: '$residueEvidenceDir'."
            }
            $residueGuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
            $residueRoots = @(
                'Microsoft\Enrollments',
                'Microsoft\Enrollments\Status',
                'Microsoft\EnterpriseResourceManager\Tracked',
                'Microsoft\PolicyManager\AdmxInstalled',
                'Microsoft\PolicyManager\Providers',
                'Microsoft\Provisioning\OMADM\Accounts',
                'Microsoft\Provisioning\OMADM\Logger',
                'Microsoft\Provisioning\OMADM\Sessions'
            )
            $residueTargetKeys = New-Object 'System.Collections.Generic.List[string]'
            $residueRootSummaries = New-Object 'System.Collections.Generic.List[object]'
            $residueScanBlocked = @()
            foreach ($residueRoot in $residueRoots) {
                $residueChildGuids = @()
                $residueRootStatus = 'unknown'
                $residueSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $residueRoot -MaximumSubKeys 128)
                foreach ($residueSub in $residueSubs) {
                    if ($null -eq $residueSub) { continue }
                    $residueSubStatus = [string]$residueSub.Status
                    if ($residueSubStatus -eq 'MissingOrInaccessible') { $residueRootStatus = 'absent'; continue }
                    if ($residueSubStatus -eq 'KeyEmpty') { if ($residueRootStatus -ne 'absent') { $residueRootStatus = 'empty' }; continue }
                    if ($residueSubStatus -eq 'LimitReached') { $residueRootStatus = 'LimitReached'; $residueScanBlocked += "$residueRoot : subkey limit reached before enumeration completed; completeness unprovable."; continue }
                    if ($residueSubStatus -eq 'ReadError') { $residueRootStatus = 'ReadError'; $residueScanBlocked += "$residueRoot : $($residueSub.Error)"; continue }
                    if ($residueSubStatus -eq 'Read') {
                        if ($residueRootStatus -ne 'LimitReached' -and $residueRootStatus -ne 'ReadError') { $residueRootStatus = 'present' }
                        $residueChildName = [string]$residueSub.SubKeyName
                        if (-not [string]::IsNullOrWhiteSpace($residueChildName) -and $residueChildName -match $residueGuidPattern) {
                            $residueChildGuids += $residueChildName
                        }
                    }
                }
                $residueRootSummaries.Add([ordered]@{ root = $residueRoot; status = $residueRootStatus; guid_children = @($residueChildGuids).Count })
                foreach ($residueChildGuid in $residueChildGuids) {
                    $residueTargetKeys.Add(($residueRoot + '\' + $residueChildGuid))
                }
            }
            if ($residueScanBlocked.Count -gt 0) {
                $script:EnrollmentResidueEvidence = [ordered]@{ result = 'Blocked'; roots = $residueRootSummaries.ToArray(); guid_keys_deleted = 0; snapshot = ''; logger_value = 'not evaluated'; note = ('Pre-delete scan blocked: ' + ($residueScanBlocked -join ' ')) }
                throw ('Enrollment residue pre-delete scan blocked (' + ($residueScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            # Logger CurrentEnrollmentId: capture before any delete; removed
            # later only when its data matches a GUID deleted in this run.
            $residueLoggerValue = $null
            $residueLoggerRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath 'Microsoft\Provisioning\OMADM\Logger' -MaximumValues 64)
            foreach ($residueLoggerRecord in $residueLoggerRecords) {
                if ($null -ne $residueLoggerRecord -and [string]$residueLoggerRecord.Status -eq 'Read' -and [string]$residueLoggerRecord.ValueName -eq 'CurrentEnrollmentId') {
                    $residueLoggerValue = ([string]$residueLoggerRecord.Data).TrimEnd([char]0)
                }
            }
            if ($residueTargetKeys.Count -eq 0) {
                $residueLoggerNote = ''
                if ($null -ne $residueLoggerValue -and -not [string]::IsNullOrWhiteSpace($residueLoggerValue)) {
                    $residueLoggerNote = ' Logger CurrentEnrollmentId is present but no canonical-GUID enrollment key exists anywhere in scope; value left in place (never deleted without a matching GUID removal).'
                }
                $script:EnrollmentResidueEvidence = [ordered]@{ result = 'NotApplicable'; roots = $residueRootSummaries.ToArray(); guid_keys_deleted = 0; snapshot = ''; logger_value = 'unchanged'; note = ('No canonical-GUID enrollment residue in any of the ' + @($residueRoots).Count + ' roots (NotApplicable; no write).' + $residueLoggerNote) }
                Write-StatusLog ('Enrollment residue: no canonical-GUID enrollment residue in any of the ' + @($residueRoots).Count + ' roots (NotApplicable; no write).' + $residueLoggerNote)
            }
            else {
                $residueSnapshotPath = Join-Path $residueEvidenceDir ("enrollment-residue-prestate-" + $runId + ".json")
                $residueSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $residueSnapshotBlocked = @()
                foreach ($residueTargetKey in $residueTargetKeys) {
                    $residueQueue = New-Object 'System.Collections.Queue'
                    $residueQueue.Enqueue([string]$residueTargetKey)
                    $residueVisited = 0
                    while ($residueQueue.Count -gt 0 -and $residueVisited -lt 256) {
                        $residueVisited++
                        $residueCurrent = [string]$residueQueue.Dequeue()
                        $residueValues = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $residueCurrent -MaximumValues 64)
                        $residueKeyHasValues = $false
                        foreach ($residueValue in $residueValues) {
                            if ($residueValue.Status -eq 'Read') {
                                $residueKeyHasValues = $true
                                if ($residueSnapshotRecords.Count -ge 4096) { $residueSnapshotBlocked += "snapshot record cap reached at $residueCurrent"; break }
                                $residueSnapshotRecords.Add([ordered]@{ key = $residueCurrent; value = [string]$residueValue.ValueName; kind = [string]$residueValue.Kind; data = $residueValue.Data })
                            }
                            elseif ($residueValue.Status -eq 'KeyEmpty') {
                                $residueSnapshotRecords.Add([ordered]@{ key = $residueCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($residueValue.Status -eq 'ReadError' -or $residueValue.Status -eq 'LimitReached') {
                                $residueSnapshotBlocked += "$residueCurrent : $($residueValue.Status) during prestate snapshot"
                            }
                        }
                        if ($residueSnapshotBlocked.Count -gt 0) { break }
                        $residueSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $residueCurrent -MaximumSubKeys 64)
                        foreach ($residueSub in $residueSubs) {
                            if ($null -eq $residueSub) { continue }
                            if ($residueSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$residueSub.SubKeyName)) {
                                $residueQueue.Enqueue($residueCurrent + '\' + [string]$residueSub.SubKeyName)
                            }
                            elseif ($residueSub.Status -eq 'LimitReached' -or $residueSub.Status -eq 'ReadError') {
                                $residueSnapshotBlocked += "$residueCurrent : $($residueSub.Status) during prestate snapshot"
                            }
                        }
                        if ($residueVisited -ge 256 -and $residueQueue.Count -gt 0) {
                            $residueSnapshotBlocked += "$residueTargetKey : snapshot walk visited-cap reached with keys remaining"
                        }
                    }
                    if ($residueSnapshotBlocked.Count -gt 0) { break }
                }
                if ($residueSnapshotBlocked.Count -gt 0) {
                    $script:EnrollmentResidueEvidence = [ordered]@{ result = 'Blocked'; roots = $residueRootSummaries.ToArray(); guid_keys_deleted = 0; snapshot = ''; logger_value = 'not evaluated'; note = ('Prestate snapshot incomplete: ' + ($residueSnapshotBlocked -join ' ')) }
                    throw ('Enrollment residue prestate snapshot incomplete (' + ($residueSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $residueLoggerMatchesGuid = $false
                if ($null -ne $residueLoggerValue -and -not [string]::IsNullOrWhiteSpace($residueLoggerValue)) {
                    foreach ($residueTargetKey in $residueTargetKeys) {
                        $residueTargetGuid = [string]$residueTargetKey.Substring($residueTargetKey.LastIndexOf('\') + 1)
                        if ([string]$residueLoggerValue -ieq $residueTargetGuid) { $residueLoggerMatchesGuid = $true; break }
                    }
                    if ($residueLoggerMatchesGuid) {
                        $residueSnapshotRecords.Add([ordered]@{ key = 'Microsoft\Provisioning\OMADM\Logger'; value = 'CurrentEnrollmentId'; kind = 'REG_SZ'; data = $residueLoggerValue })
                    }
                }
                $utf8NoBomResidue = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($residueSnapshotPath, (ConvertTo-Json -InputObject $residueSnapshotRecords.ToArray() -Depth 6), $utf8NoBomResidue)
                Write-StatusLog "Enrollment residue snapshot: $($residueSnapshotRecords.Count) value record(s) for $($residueTargetKeys.Count) GUID key tree(s) stored at '$residueSnapshotPath' before any delete."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($residueTargetKey in $residueTargetKeys) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$residueTargetKey", '/f') -Description 'reg.exe DELETE enrollment-residue GUID key'
                }
                $residueLoggerDeleted = $false
                if ($residueLoggerMatchesGuid) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\Microsoft\Provisioning\OMADM\Logger", '/v', 'CurrentEnrollmentId', '/f') -Description 'reg.exe DELETE matching CurrentEnrollmentId value'
                    $residueLoggerDeleted = $true
                }
                # Readback: every root re-enumerated; any surviving canonical
                # GUID (or an unreadable root) refuses the commit.
                $residueSurvivors = @()
                foreach ($residueRoot in $residueRoots) {
                    $residueSubsAfter = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $residueRoot -MaximumSubKeys 128)
                    foreach ($residueSub in $residueSubsAfter) {
                        if ($null -eq $residueSub) { continue }
                        $residueSubStatus = [string]$residueSub.Status
                        if ($residueSubStatus -eq 'LimitReached' -or $residueSubStatus -eq 'ReadError') {
                            $residueSurvivors += "$residueRoot : $residueSubStatus during readback"
                            continue
                        }
                        if ($residueSubStatus -eq 'Read') {
                            $residueChildName = [string]$residueSub.SubKeyName
                            if (-not [string]::IsNullOrWhiteSpace($residueChildName) -and $residueChildName -match $residueGuidPattern) {
                                $residueSurvivors += ($residueRoot + '\' + $residueChildName)
                            }
                        }
                    }
                }
                if ($residueLoggerDeleted) {
                    $residueLoggerAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath 'Microsoft\Provisioning\OMADM\Logger' -MaximumValues 64)
                    foreach ($residueLoggerRecord in $residueLoggerAfter) {
                        if ($null -ne $residueLoggerRecord -and [string]$residueLoggerRecord.Status -eq 'Read' -and [string]$residueLoggerRecord.ValueName -eq 'CurrentEnrollmentId') {
                            $residueSurvivors += 'Microsoft\Provisioning\OMADM\Logger\CurrentEnrollmentId'
                        }
                    }
                }
                if ($residueSurvivors.Count -gt 0) {
                    $script:EnrollmentResidueEvidence = [ordered]@{ result = 'Blocked'; roots = $residueRootSummaries.ToArray(); guid_keys_deleted = $residueTargetKeys.Count; snapshot = $residueSnapshotPath; logger_value = $(if ($residueLoggerDeleted) { 'delete attempted' } else { 'unchanged' }); note = ('Still present after reg.exe DELETE readback: ' + ($residueSurvivors -join ', ') + '; refusing to commit.') }
                    throw ('Enrollment residue readback failed: ' + ($residueSurvivors -join ', ') + ' still present after reg.exe DELETE. Refusing to commit.')
                }
                $script:VerifyPassed++
                $residueLoggerOutcome = 'unchanged (no GUID match in this run)'
                if ($residueLoggerDeleted) { $residueLoggerOutcome = 'removed (matched a GUID deleted in this run)' }
                elseif ($null -ne $residueLoggerValue -and -not [string]::IsNullOrWhiteSpace($residueLoggerValue)) { $residueLoggerOutcome = 'left in place (data did not match any GUID deleted in this run)' }
                $script:EnrollmentResidueEvidence = [ordered]@{ result = 'AppliedOffline'; roots = $residueRootSummaries.ToArray(); guid_keys_deleted = $residueTargetKeys.Count; snapshot = $residueSnapshotPath; logger_value = $residueLoggerOutcome; note = 'Canonical-GUID enrollment residue trees snapshotted to evidence then deleted; all-roots readback confirms zero surviving GUID children (bytes only; post-boot re-enrollment block removal is an R7 observation).' }
                Write-StatusLog ("Enrollment residue removed: " + ($residueTargetKeys.Count) + " canonical-GUID key tree(s) deleted; all-roots readback clean; Logger CurrentEnrollmentId: " + $residueLoggerOutcome + " (snapshot: $residueSnapshotPath).") -Level Success
            }
        }
        else {
            Write-StatusLog 'Enrollment residue removal skipped: opt-in switch not selected; SOFTWARE hive enrollment residue unchanged.'
        }

        # --- Opt-in MDM enrollment-certificate removal (25th increment,
        # claims C-0046/C-0047/C-0051/C-0053): issuer-family guarded.
        if ($RemoveMdmEnrollmentCertificates) {
            $mdmCertEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($mdmCertEvidenceDir)) {
                throw 'MDM enrollment certificate removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $mdmCertEvidenceDir -PathType Container)) {
                throw "MDM enrollment certificate evidence directory does not exist: '$mdmCertEvidenceDir'."
            }
            # Issuer-family match (claims C-0046/C-0047): only certificates whose
            # ISSUER carries one of the two documented MDM enrollment CA names are
            # ever candidates. MS-Organization-Access and every other issuer are
            # preserved by construction (claim C-0051).
            $mdmCertIssuers = @('CN=Microsoft Intune MDM Device CA', 'CN=SC_Online_Issuing')
            $mdmCertStoreRoots = @(
                'Microsoft\SystemCertificates\My\Certificates',
                'Microsoft\SystemCertificates\CA\Certificates',
                'Policies\Microsoft\SystemCertificates\My\Certificates',
                'Policies\Microsoft\SystemCertificates\CA\Certificates'
            )
            $mdmCertTargets = New-Object 'System.Collections.Generic.List[object]'
            $mdmCertRootSummaries = New-Object 'System.Collections.Generic.List[object]'
            $mdmCertPreserved = 0
            $mdmCertUnparsed = 0
            $mdmCertScanBlocked = @()
            foreach ($mdmCertRoot in $mdmCertStoreRoots) {
                $mdmCertRootStatus = 'unknown'
                $mdmCertMatchedInRoot = 0
                $mdmCertEntries = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $mdmCertRoot -MaximumSubKeys 128)
                foreach ($mdmCertEntry in $mdmCertEntries) {
                    if ($null -eq $mdmCertEntry) { continue }
                    $mdmCertEntryStatus = [string]$mdmCertEntry.Status
                    if ($mdmCertEntryStatus -eq 'MissingOrInaccessible') { if ($mdmCertRootStatus -ne 'present') { $mdmCertRootStatus = 'absent' }; continue }
                    if ($mdmCertEntryStatus -eq 'KeyEmpty') { if ($mdmCertRootStatus -ne 'present') { $mdmCertRootStatus = 'empty' }; continue }
                    if ($mdmCertEntryStatus -eq 'LimitReached') { $mdmCertRootStatus = 'LimitReached'; $mdmCertScanBlocked += ($mdmCertRoot + ' : subkey limit reached before enumeration completed; completeness unprovable.'); continue }
                    if ($mdmCertEntryStatus -eq 'ReadError') { $mdmCertRootStatus = 'ReadError'; $mdmCertScanBlocked += ($mdmCertRoot + ' : ' + [string]$mdmCertEntry.Error); continue }
                    if ($mdmCertEntryStatus -ne 'Read') { $mdmCertRootStatus = 'ReadError'; $mdmCertScanBlocked += ($mdmCertRoot + ' : unexpected entry status ' + $mdmCertEntryStatus); continue }
                    if ($mdmCertRootStatus -ne 'LimitReached' -and $mdmCertRootStatus -ne 'ReadError') { $mdmCertRootStatus = 'present' }
                    $mdmCertEntryName = [string]$mdmCertEntry.SubKeyName
                    if ([string]::IsNullOrWhiteSpace($mdmCertEntryName) -or $mdmCertEntryName -notmatch '^[0-9A-Fa-f]{40}$') {
                        $mdmCertUnparsed++
                        continue
                    }
                    $mdmCertBlobData = $null
                    $mdmCertBlobKind = ''
                    $mdmCertValueRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath ($mdmCertRoot + '\' + $mdmCertEntryName) -MaximumValues 16)
                    foreach ($mdmCertValueRecord in $mdmCertValueRecords) {
                        if ($null -ne $mdmCertValueRecord -and [string]$mdmCertValueRecord.Status -eq 'Read' -and [string]$mdmCertValueRecord.ValueName -eq 'Blob') {
                            $mdmCertBlobData = $mdmCertValueRecord.Data
                            $mdmCertBlobKind = [string]$mdmCertValueRecord.Kind
                        }
                    }
                    if ($mdmCertBlobKind -ne 'Binary' -or -not ($mdmCertBlobData -is [byte[]]) -or @($mdmCertBlobData).Count -lt 16) {
                        $mdmCertUnparsed++
                        continue
                    }
                    $mdmCertParsed = Get-MdmEnrollmentCertificateFromBlob -Blob ([byte[]]$mdmCertBlobData)
                    if ($null -eq $mdmCertParsed) { $mdmCertUnparsed++; continue }
                    $mdmCertIssuer = [string]$mdmCertParsed.Issuer
                    $mdmCertIsTarget = $false
                    foreach ($mdmCertIssuerFamily in $mdmCertIssuers) {
                        if ($mdmCertIssuer -like ('*' + $mdmCertIssuerFamily + '*')) { $mdmCertIsTarget = $true; break }
                    }
                    if (-not $mdmCertIsTarget) { $mdmCertPreserved++; continue }
                    if ($mdmCertTargets.Count -ge 128) {
                        $mdmCertRootStatus = 'LimitReached'
                        $mdmCertScanBlocked += ($mdmCertRoot + ' : matched-issuer target cap reached at 128; completeness unprovable.')
                        continue
                    }
                    $mdmCertMatchedInRoot++
                    $mdmCertTargets.Add([ordered]@{
                        root          = $mdmCertRoot
                        entry         = $mdmCertEntryName
                        issuer        = $mdmCertIssuer
                        subject       = [string]$mdmCertParsed.Subject
                        thumbprint    = [string]$mdmCertParsed.Thumbprint
                        not_after     = $mdmCertParsed.NotAfter.ToString('o')
                        blob_base64   = [Convert]::ToBase64String([byte[]]$mdmCertBlobData)
                    })
                }
                $mdmCertRootSummaries.Add([ordered]@{ root = $mdmCertRoot; status = $mdmCertRootStatus; matched = $mdmCertMatchedInRoot })
            }
            if ($mdmCertScanBlocked.Count -gt 0) {
                $script:MdmEnrollmentCertificatesEvidence = [ordered]@{ result = 'Blocked'; roots = $mdmCertRootSummaries.ToArray(); matched = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($mdmCertScanBlocked -join ' ')) }
                throw ('MDM enrollment certificate pre-delete scan blocked (' + ($mdmCertScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($mdmCertTargets.Count -eq 0) {
                $script:MdmEnrollmentCertificatesEvidence = [ordered]@{ result = 'NotApplicable'; roots = $mdmCertRootSummaries.ToArray(); matched = 0; snapshot = ''; note = ('No issuer-family MDM enrollment certificate entries in any of the ' + @($mdmCertStoreRoots).Count + ' roots (NotApplicable; no write).') }
                Write-StatusLog ('MDM enrollment certificates: no issuer-family MDM enrollment certificate entries in any of the ' + @($mdmCertStoreRoots).Count + ' roots (NotApplicable; no write).')
            }
            else {
                $mdmCertSnapshotPath = Join-Path $mdmCertEvidenceDir ("mdm-enrollment-certificates-prestate-" + $runId + ".json")
                $mdmCertSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                foreach ($mdmCertTarget in $mdmCertTargets) {
                    $mdmCertSnapshotRecords.Add([ordered]@{
                        root        = [string]$mdmCertTarget.root
                        entry       = [string]$mdmCertTarget.entry
                        issuer      = [string]$mdmCertTarget.issuer
                        subject     = [string]$mdmCertTarget.subject
                        thumbprint  = [string]$mdmCertTarget.thumbprint
                        not_after   = [string]$mdmCertTarget.not_after
                        blob_base64 = [string]$mdmCertTarget.blob_base64
                    })
                }
                $utf8NoBomCerts = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($mdmCertSnapshotPath, (ConvertTo-Json -InputObject $mdmCertSnapshotRecords.ToArray() -Depth 6), $utf8NoBomCerts)
                Write-StatusLog "MDM enrollment certificate snapshot: $($mdmCertSnapshotRecords.Count) public certificate record(s) stored at '$mdmCertSnapshotPath' before any delete."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($mdmCertTarget in $mdmCertTargets) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$($mdmCertTarget.root)\$($mdmCertTarget.entry)", '/f') -Description 'reg.exe DELETE issuer-family MDM enrollment certificate entry'
                }
                # Readback: every target subkey gone and no parseable
                # issuer-family certificate left in any root; any survivor (or
                # unreadable root) refuses the commit.
                $mdmCertSurvivors = @()
                foreach ($mdmCertTarget in $mdmCertTargets) {
                    $mdmCertTargetPathAfter = ([string]$mdmCertTarget.root + '\' + [string]$mdmCertTarget.entry)
                    $mdmCertEntryAfter = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $mdmCertTargetPathAfter -MaximumSubKeys 4)
                    foreach ($mdmCertEntryRecord in $mdmCertEntryAfter) {
                        if ($null -eq $mdmCertEntryRecord) { continue }
                        $mdmCertAfterStatus = [string]$mdmCertEntryRecord.Status
                        if ($mdmCertAfterStatus -eq 'Read' -or $mdmCertAfterStatus -eq 'KeyEmpty') {
                            $mdmCertSurvivors += ($mdmCertTargetPathAfter + ' : target subkey survived delete')
                        }
                        elseif ($mdmCertAfterStatus -ne 'MissingOrInaccessible') {
                            $mdmCertSurvivors += ($mdmCertTargetPathAfter + ' : ' + $mdmCertAfterStatus + ' during readback')
                        }
                    }
                }
                foreach ($mdmCertRoot in $mdmCertStoreRoots) {
                    $mdmCertEntriesAfter = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $mdmCertRoot -MaximumSubKeys 128)
                    foreach ($mdmCertEntry in $mdmCertEntriesAfter) {
                        if ($null -eq $mdmCertEntry) { continue }
                        $mdmCertEntryStatus = [string]$mdmCertEntry.Status
                        if ($mdmCertEntryStatus -eq 'LimitReached' -or $mdmCertEntryStatus -eq 'ReadError') {
                            $mdmCertSurvivors += ($mdmCertRoot + ' : ' + $mdmCertEntryStatus + ' during readback')
                            continue
                        }
                        if ($mdmCertEntryStatus -ne 'Read') { continue }
                        $mdmCertEntryName = [string]$mdmCertEntry.SubKeyName
                        if ([string]::IsNullOrWhiteSpace($mdmCertEntryName) -or $mdmCertEntryName -notmatch '^[0-9A-Fa-f]{40}$') { continue }
                        $mdmCertBlobData = $null
                        $mdmCertValueRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath ($mdmCertRoot + '\' + $mdmCertEntryName) -MaximumValues 16)
                        foreach ($mdmCertValueRecord in $mdmCertValueRecords) {
                            if ($null -ne $mdmCertValueRecord -and [string]$mdmCertValueRecord.Status -eq 'Read' -and [string]$mdmCertValueRecord.ValueName -eq 'Blob' -and $mdmCertValueRecord.Data -is [byte[]]) {
                                $mdmCertBlobData = $mdmCertValueRecord.Data
                            }
                        }
                        if ($null -eq $mdmCertBlobData) { continue }
                        $mdmCertParsed = Get-MdmEnrollmentCertificateFromBlob -Blob ([byte[]]$mdmCertBlobData)
                        if ($null -eq $mdmCertParsed) { continue }
                        $mdmCertIssuer = [string]$mdmCertParsed.Issuer
                        foreach ($mdmCertIssuerFamily in $mdmCertIssuers) {
                            if ($mdmCertIssuer -like ('*' + $mdmCertIssuerFamily + '*')) {
                                $mdmCertSurvivors += ($mdmCertRoot + '\' + $mdmCertEntryName + ' : issuer-family certificate survived delete')
                                break
                            }
                        }
                    }
                }
                if ($mdmCertSurvivors.Count -gt 0) {
                    $script:MdmEnrollmentCertificatesEvidence = [ordered]@{ result = 'Blocked'; roots = $mdmCertRootSummaries.ToArray(); matched = $mdmCertTargets.Count; snapshot = $mdmCertSnapshotPath; note = ('Survivor(s) after delete: ' + ($mdmCertSurvivors -join ' ')) }
                    throw ('MDM enrollment certificate readback found survivor(s) (' + ($mdmCertSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:MdmEnrollmentCertificatesEvidence = [ordered]@{ result = 'AppliedOffline'; roots = $mdmCertRootSummaries.ToArray(); matched = $mdmCertTargets.Count; snapshot = $mdmCertSnapshotPath; note = ('Removed ' + $mdmCertTargets.Count + ' issuer-family certificate entrie(s) across ' + @($mdmCertStoreRoots).Count + ' roots; preserved ' + $mdmCertPreserved + ' non-matching and ' + $mdmCertUnparsed + ' unparsable entrie(s); ProgramData\Microsoft\Crypto private-key containers untouched (documented orphaned-key limit).') }
                Write-StatusLog ("MDM enrollment certificates: removed " + $mdmCertTargets.Count + " issuer-family certificate entrie(s); preserved " + $mdmCertPreserved + " non-matching and " + $mdmCertUnparsed + " unparsable entrie(s); readback clean. Snapshot: '$mdmCertSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'MDM enrollment certificate removal skipped: opt-in switch not selected; offline certificate stores unchanged.'
        }

        # --- Opt-in legacy MDM residue removal (25th increment, claims
        # C-0048/C-0049/C-0050): presence-guarded per target.
        if ($RemoveLegacyMdmResidue) {
            $legacyEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($legacyEvidenceDir)) {
                throw 'Legacy MDM residue removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $legacyEvidenceDir -PathType Container)) {
                throw "Legacy MDM residue evidence directory does not exist: '$legacyEvidenceDir'."
            }
            $legacyKeyTargets = New-Object 'System.Collections.Generic.List[object]'
            $legacyValueTargets = New-Object 'System.Collections.Generic.List[object]'
            $legacyScanBlocked = @()
            # (a) Microsoft\OnlineManagement tree - claim C-0048 (Microsoft
            # troubleshooting: delete the key and all its subkeys when present).
            $legacyOnlinePath = 'Microsoft\OnlineManagement'
            $legacyOnlineRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyOnlinePath -MaximumValues 64)
            $legacyOnlinePresent = $false
            foreach ($legacyOnlineRecord in $legacyOnlineRecords) {
                if ($null -eq $legacyOnlineRecord) { continue }
                $legacyOnlineStatus = [string]$legacyOnlineRecord.Status
                if ($legacyOnlineStatus -eq 'Read' -or $legacyOnlineStatus -eq 'KeyEmpty') { $legacyOnlinePresent = $true }
                elseif ($legacyOnlineStatus -eq 'ReadError') { $legacyScanBlocked += ($legacyOnlinePath + ' : ' + [string]$legacyOnlineRecord.Error) }
                elseif ($legacyOnlineStatus -eq 'LimitReached') { $legacyScanBlocked += ($legacyOnlinePath + ' : value limit reached; completeness unprovable') }
            }
            if ($legacyOnlinePresent) { $legacyKeyTargets.Add($legacyOnlinePath) }
            # (b) legacy Intune PC-agent MSI product key - claim C-0049
            # (Microsoft troubleshooting: delete the product key when present).
            $legacyProductPath = 'Classes\Installer\Products\6985F0077D3EEB44AB6849B5D7913E95'
            $legacyProductRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyProductPath -MaximumValues 64)
            $legacyProductPresent = $false
            foreach ($legacyProductRecord in $legacyProductRecords) {
                if ($null -eq $legacyProductRecord) { continue }
                $legacyProductStatus = [string]$legacyProductRecord.Status
                if ($legacyProductStatus -eq 'Read' -or $legacyProductStatus -eq 'KeyEmpty') { $legacyProductPresent = $true }
                elseif ($legacyProductStatus -eq 'ReadError') { $legacyScanBlocked += ($legacyProductPath + ' : ' + [string]$legacyProductRecord.Error) }
                elseif ($legacyProductStatus -eq 'LimitReached') { $legacyScanBlocked += ($legacyProductPath + ' : value limit reached; completeness unprovable') }
            }
            if ($legacyProductPresent) { $legacyKeyTargets.Add($legacyProductPath) }
            # (c) MmpcEnrollmentFlag DWORD under Microsoft\Enrollments - claim
            # C-0050: set to 0 only; the Enrollments key and its GUID children
            # are never written here (those remain -RemoveEnrollmentResidue scope).
            $legacyFlagKeyPath = 'Microsoft\Enrollments'
            $legacyFlagRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyFlagKeyPath -MaximumValues 256)
            foreach ($legacyFlagRecord in $legacyFlagRecords) {
                if ($null -eq $legacyFlagRecord) { continue }
                $legacyFlagStatus = [string]$legacyFlagRecord.Status
                if ($legacyFlagStatus -eq 'LimitReached') { $legacyScanBlocked += ($legacyFlagKeyPath + ' : value limit reached; MmpcEnrollmentFlag presence unprovable'); continue }
                if ($legacyFlagStatus -eq 'ReadError') { $legacyScanBlocked += ($legacyFlagKeyPath + ' : ' + [string]$legacyFlagRecord.Error); continue }
                if ($legacyFlagStatus -ne 'Read') { continue }
                if ([string]$legacyFlagRecord.ValueName -eq 'MmpcEnrollmentFlag') {
                    $legacyValueTargets.Add([ordered]@{ key = $legacyFlagKeyPath; value = 'MmpcEnrollmentFlag'; kind = [string]$legacyFlagRecord.Kind; data = $legacyFlagRecord.Data })
                }
            }
            if ($legacyScanBlocked.Count -gt 0) {
                $script:LegacyMdmResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($legacyScanBlocked -join ' ')) }
                throw ('Legacy MDM residue pre-delete scan blocked (' + ($legacyScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($legacyKeyTargets.Count -eq 0 -and $legacyValueTargets.Count -eq 0) {
                $script:LegacyMdmResidueEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No legacy MDM/Intune agent residue targets (OnlineManagement tree, legacy MSI product key, MmpcEnrollmentFlag) present (NotApplicable; no write).' }
                Write-StatusLog 'Legacy MDM residue: no legacy MDM/Intune agent residue targets present (NotApplicable; no write).'
            }
            else {
                $legacySnapshotPath = Join-Path $legacyEvidenceDir ("legacy-mdm-residue-prestate-" + $runId + ".json")
                $legacySnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $legacySnapshotBlocked = @()
                foreach ($legacyKeyTarget in $legacyKeyTargets) {
                    $legacyWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $legacyWalkQueue.Enqueue($legacyKeyTarget)
                    $legacyVisited = 0
                    while ($legacyWalkQueue.Count -gt 0) {
                        $legacyVisited++
                        if ($legacyVisited -gt 256) { $legacySnapshotBlocked += ($legacyKeyTarget + ' : snapshot walk visited-cap reached with keys remaining'); break }
                        $legacyCurrent = [string]$legacyWalkQueue.Dequeue()
                        $legacyValues = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyCurrent -MaximumValues 64)
                        foreach ($legacyValue in $legacyValues) {
                            if ($null -eq $legacyValue) { continue }
                            if ($legacyValue.Status -eq 'Read') {
                                if ($legacySnapshotRecords.Count -ge 4096) { $legacySnapshotBlocked += ($legacyCurrent + ' : snapshot record cap reached'); break }
                                $legacySnapshotRecords.Add([ordered]@{ key = $legacyCurrent; value = [string]$legacyValue.ValueName; kind = [string]$legacyValue.Kind; data = $legacyValue.Data })
                            }
                            elseif ($legacyValue.Status -eq 'KeyEmpty') {
                                $legacySnapshotRecords.Add([ordered]@{ key = $legacyCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($legacyValue.Status -eq 'ReadError' -or $legacyValue.Status -eq 'LimitReached') {
                                $legacySnapshotBlocked += ($legacyCurrent + ' : ' + [string]$legacyValue.Status + ' during prestate snapshot')
                            }
                        }
                        if ($legacySnapshotBlocked.Count -gt 0) { break }
                        $legacySubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyCurrent -MaximumSubKeys 64)
                        foreach ($legacySub in $legacySubs) {
                            if ($null -eq $legacySub) { continue }
                            if ($legacySub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$legacySub.SubKeyName)) {
                                $legacyWalkQueue.Enqueue($legacyCurrent + '\' + [string]$legacySub.SubKeyName)
                            }
                            elseif ($legacySub.Status -eq 'LimitReached' -or $legacySub.Status -eq 'ReadError') {
                                $legacySnapshotBlocked += ($legacyCurrent + ' : ' + [string]$legacySub.Status + ' during prestate snapshot')
                            }
                        }
                        if ($legacySnapshotBlocked.Count -gt 0) { break }
                    }
                    if ($legacySnapshotBlocked.Count -gt 0) { break }
                }
                foreach ($legacyValueTarget in $legacyValueTargets) {
                    $legacySnapshotRecords.Add([ordered]@{ key = [string]$legacyValueTarget.key; value = [string]$legacyValueTarget.value; kind = [string]$legacyValueTarget.kind; data = $legacyValueTarget.data })
                }
                if ($legacySnapshotBlocked.Count -gt 0) {
                    $script:LegacyMdmResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($legacySnapshotBlocked -join ' ')) }
                    throw ('Legacy MDM residue prestate snapshot incomplete (' + ($legacySnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomLegacy = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($legacySnapshotPath, (ConvertTo-Json -InputObject $legacySnapshotRecords.ToArray() -Depth 6), $utf8NoBomLegacy)
                Write-StatusLog "Legacy MDM residue snapshot: $($legacySnapshotRecords.Count) record(s) for $($legacyKeyTargets.Count) key target(s) and $($legacyValueTargets.Count) value target(s) stored at '$legacySnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($legacyKeyTarget in $legacyKeyTargets) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$legacyKeyTarget", '/f') -Description 'reg.exe DELETE legacy MDM residue key'
                }
                foreach ($legacyValueTarget in $legacyValueTargets) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('ADD', "HKLM\$($script:SoftwareHiveName)\$($legacyValueTarget.key)", '/v', [string]$legacyValueTarget.value, '/t', 'REG_DWORD', '/d', '0', '/f') -Description 'reg.exe ADD MmpcEnrollmentFlag = 0'
                }
                # Readback: key targets gone and every value target reads 0.
                $legacySurvivors = @()
                foreach ($legacyKeyTarget in $legacyKeyTargets) {
                    $legacyKeyAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $legacyKeyTarget -MaximumValues 8)
                    foreach ($legacyKeyRecord in $legacyKeyAfter) {
                        if ($null -eq $legacyKeyRecord) { continue }
                        $legacyKeyAfterStatus = [string]$legacyKeyRecord.Status
                        if ($legacyKeyAfterStatus -eq 'Read' -or $legacyKeyAfterStatus -eq 'KeyEmpty') {
                            $legacySurvivors += ($legacyKeyTarget + ' : key survived delete')
                        }
                        elseif ($legacyKeyAfterStatus -ne 'MissingOrInaccessible') {
                            $legacySurvivors += ($legacyKeyTarget + ' : ' + $legacyKeyAfterStatus + ' during readback')
                        }
                    }
                }
                foreach ($legacyValueTarget in $legacyValueTargets) {
                    $legacyFlagAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath ([string]$legacyValueTarget.key) -MaximumValues 256)
                    $legacyFlagVerified = $false
                    foreach ($legacyFlagAfterRecord in $legacyFlagAfter) {
                        if ($null -eq $legacyFlagAfterRecord) { continue }
                        if ([string]$legacyFlagAfterRecord.Status -eq 'Read' -and [string]$legacyFlagAfterRecord.ValueName -eq 'MmpcEnrollmentFlag') {
                            $legacyFlagData = [string]$legacyFlagAfterRecord.Data
                            if ($legacyFlagData -eq '0') { $legacyFlagVerified = $true }
                            else { $legacySurvivors += ([string]$legacyValueTarget.key + ' : MmpcEnrollmentFlag data is ' + $legacyFlagData + ' after write') }
                        }
                    }
                    if (-not $legacyFlagVerified) { $legacySurvivors += ([string]$legacyValueTarget.key + ' : MmpcEnrollmentFlag missing or not 0 after write') }
                }
                if ($legacySurvivors.Count -gt 0) {
                    $script:LegacyMdmResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $legacySnapshotPath; note = ('Survivor(s) after write: ' + ($legacySurvivors -join ' ')) }
                    throw ('Legacy MDM residue readback found survivor(s) (' + ($legacySurvivors -join ' ') + '); refusing to commit.')
                }
                $script:LegacyMdmResidueEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = ($legacyKeyTargets.Count + $legacyValueTargets.Count); snapshot = $legacySnapshotPath; note = ('Removed ' + $legacyKeyTargets.Count + ' key target(s) and set ' + $legacyValueTargets.Count + ' value target(s) to 0; Enrollments key and GUID children untouched.') }
                Write-StatusLog ("Legacy MDM residue: removed " + $legacyKeyTargets.Count + " key target(s), set " + $legacyValueTargets.Count + " value target(s) to 0; readback clean. Snapshot: '$legacySnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Legacy MDM residue removal skipped: opt-in switch not selected; SOFTWARE hive legacy agent residue unchanged.'
        }

        # --- Opt-in device join identity removal (26th increment, claims
        # C-0054/C-0055/C-0058/C-0059): presence-guarded per target; CDJ and
        # CloudDomainJoin parents and every other join key are preserved.
        if ($RemoveDeviceJoinIdentity) {
            $joinEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($joinEvidenceDir)) {
                throw 'Device join identity removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $joinEvidenceDir -PathType Container)) {
                throw "Device join identity evidence directory does not exist: '$joinEvidenceDir'."
            }
            $joinTargets = New-Object 'System.Collections.Generic.List[object]'
            $joinScanBlocked = @()
            $joinTargetSpecs = @(
                @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft\Windows\CurrentVersion\CDJ\AAD'; Label = 'cdj-aad' },
                @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft\Windows NT\CurrentVersion\WorkplaceJoin'; Label = 'workplacejoin' }
            )
            $joinControlSet = Get-OfflineControlSet -HiveName $script:SystemHiveName
            if ([string]::IsNullOrWhiteSpace($joinControlSet)) {
                $joinScanBlocked += 'active control set could not be resolved from the offline SYSTEM hive; CloudDomainJoin targets unprovable'
            }
            else {
                $joinTargetSpecs += @{ Hive = $script:SystemHiveName; Key = ($joinControlSet + '\Control\CloudDomainJoin\JoinInfo'); Label = 'cloud-domain-joininfo' }
                $joinTargetSpecs += @{ Hive = $script:SystemHiveName; Key = ($joinControlSet + '\Control\CloudDomainJoin\TenantInfo'); Label = 'cloud-domain-tenantinfo' }
            }
            foreach ($joinSpec in $joinTargetSpecs) {
                $joinRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $joinSpec.Hive -KeyPath $joinSpec.Key -MaximumValues 64)
                $joinPresent = $false
                foreach ($joinRecord in $joinRecords) {
                    if ($null -eq $joinRecord) { continue }
                    $joinStatus = [string]$joinRecord.Status
                    if ($joinStatus -eq 'Read' -or $joinStatus -eq 'KeyEmpty') { $joinPresent = $true }
                    elseif ($joinStatus -eq 'ReadError') { $joinScanBlocked += ($joinSpec.Key + ' : ' + [string]$joinRecord.Error) }
                    elseif ($joinStatus -eq 'LimitReached') { $joinScanBlocked += ($joinSpec.Key + ' : value limit reached; completeness unprovable') }
                }
                if ($joinPresent) { $joinTargets.Add($joinSpec) }
            }
            if ($joinScanBlocked.Count -gt 0) {
                $script:DeviceJoinIdentityEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($joinScanBlocked -join ' ')) }
                throw ('Device join identity pre-delete scan blocked (' + ($joinScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($joinTargets.Count -eq 0) {
                $script:DeviceJoinIdentityEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No device join identity subtree targets (CDJ AAD, WorkplaceJoin, CloudDomainJoin JoinInfo/TenantInfo) present (NotApplicable; no write).' }
                Write-StatusLog 'Device join identity: no join identity subtree targets present (NotApplicable; no write).'
            }
            else {
                $joinSnapshotPath = Join-Path $joinEvidenceDir ("device-join-identity-prestate-" + $runId + ".json")
                $joinSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $joinSnapshotBlocked = @()
                foreach ($joinTarget in $joinTargets) {
                    $joinWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $joinWalkQueue.Enqueue([string]$joinTarget.Key)
                    $joinVisited = 0
                    while ($joinWalkQueue.Count -gt 0) {
                        $joinVisited++
                        if ($joinVisited -gt 256) { $joinSnapshotBlocked += ([string]$joinTarget.Key + ' : snapshot walk visited-cap reached with keys remaining'); break }
                        $joinCurrent = [string]$joinWalkQueue.Dequeue()
                        $joinValues = @(Get-OfflineRegistryKeySnapshot -HiveName $joinTarget.Hive -KeyPath $joinCurrent -MaximumValues 64)
                        foreach ($joinValue in $joinValues) {
                            if ($null -eq $joinValue) { continue }
                            if ($joinValue.Status -eq 'Read') {
                                if ($joinSnapshotRecords.Count -ge 4096) { $joinSnapshotBlocked += ($joinCurrent + ' : snapshot record cap reached'); break }
                                $joinSnapshotRecords.Add([ordered]@{ hive = [string]$joinTarget.Hive; key = $joinCurrent; value = [string]$joinValue.ValueName; kind = [string]$joinValue.Kind; data = $joinValue.Data })
                            }
                            elseif ($joinValue.Status -eq 'KeyEmpty') {
                                $joinSnapshotRecords.Add([ordered]@{ hive = [string]$joinTarget.Hive; key = $joinCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($joinValue.Status -eq 'ReadError' -or $joinValue.Status -eq 'LimitReached') {
                                $joinSnapshotBlocked += ($joinCurrent + ' : ' + [string]$joinValue.Status + ' during prestate snapshot')
                            }
                        }
                        if ($joinSnapshotBlocked.Count -gt 0) { break }
                        $joinSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $joinTarget.Hive -KeyPath $joinCurrent -MaximumSubKeys 64)
                        foreach ($joinSub in $joinSubs) {
                            if ($null -eq $joinSub) { continue }
                            if ($joinSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$joinSub.SubKeyName)) {
                                $joinWalkQueue.Enqueue($joinCurrent + '\' + [string]$joinSub.SubKeyName)
                            }
                            elseif ($joinSub.Status -eq 'LimitReached' -or $joinSub.Status -eq 'ReadError') {
                                $joinSnapshotBlocked += ($joinCurrent + ' : ' + [string]$joinSub.Status + ' during prestate snapshot')
                            }
                        }
                        if ($joinSnapshotBlocked.Count -gt 0) { break }
                    }
                    if ($joinSnapshotBlocked.Count -gt 0) { break }
                }
                if ($joinSnapshotBlocked.Count -gt 0) {
                    $script:DeviceJoinIdentityEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($joinSnapshotBlocked -join ' ')) }
                    throw ('Device join identity prestate snapshot incomplete (' + ($joinSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomJoin = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($joinSnapshotPath, (ConvertTo-Json -InputObject $joinSnapshotRecords.ToArray() -Depth 6), $utf8NoBomJoin)
                Write-StatusLog "Device join identity snapshot: $($joinSnapshotRecords.Count) record(s) for $($joinTargets.Count) subtree target(s) stored at '$joinSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($joinTarget in $joinTargets) {
                    $joinHiveToken = 'SOFTWARE'
                    if ([string]$joinTarget.Hive -eq $script:SystemHiveName) { $joinHiveToken = 'SYSTEM' }
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "`"HKLM\$([string]$joinTarget.Hive)\$([string]$joinTarget.Key)`"", '/f') -Description ("reg.exe DELETE device join identity subtree (" + $joinHiveToken + ')')
                }
                $joinSurvivors = @()
                foreach ($joinTarget in $joinTargets) {
                    $joinKeyAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $joinTarget.Hive -KeyPath ([string]$joinTarget.Key) -MaximumValues 8)
                    foreach ($joinKeyRecord in $joinKeyAfter) {
                        if ($null -eq $joinKeyRecord) { continue }
                        $joinKeyAfterStatus = [string]$joinKeyRecord.Status
                        if ($joinKeyAfterStatus -eq 'Read' -or $joinKeyAfterStatus -eq 'KeyEmpty') {
                            $joinSurvivors += ([string]$joinTarget.Key + ' : subtree survived delete')
                        }
                        elseif ($joinKeyAfterStatus -ne 'MissingOrInaccessible') {
                            $joinSurvivors += ([string]$joinTarget.Key + ' : ' + $joinKeyAfterStatus + ' during readback')
                        }
                    }
                }
                if ($joinSurvivors.Count -gt 0) {
                    $script:DeviceJoinIdentityEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $joinSnapshotPath; note = ('Survivor(s) after delete: ' + ($joinSurvivors -join ' ')) }
                    throw ('Device join identity readback found survivor(s) (' + ($joinSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:DeviceJoinIdentityEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = $joinTargets.Count; snapshot = $joinSnapshotPath; note = ('Removed ' + $joinTargets.Count + ' join identity subtree target(s); CDJ and CloudDomainJoin parents untouched; per-user HKCU WorkplaceJoin not addressed (documented).') }
                Write-StatusLog ("Device join identity: removed " + $joinTargets.Count + " subtree target(s); readback clean. Snapshot: '$joinSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Device join identity removal skipped: opt-in switch not selected; SOFTWARE/SYSTEM join identity subtrees unchanged.'
        }

        # --- Opt-in Autopilot profile residue removal (26th increment, claims
        # C-0056/C-0060): documented Diagnostics AutoPilot values only (the key
        # and IsAutopilotDisabled are retained) plus the exact-name staged file.
        if ($RemoveAutopilotProfileResidue) {
            $apEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($apEvidenceDir)) {
                throw 'Autopilot profile residue removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $apEvidenceDir -PathType Container)) {
                throw "Autopilot profile residue evidence directory does not exist: '$apEvidenceDir'."
            }
            $apKeyPath = 'Microsoft\Provisioning\Diagnostics\AutoPilot'
            $apValueNames = @('AadTenantId', 'CloudAssignedTenantDomain', 'CloudAssignedTenantId', 'TenantMatched', 'CloudAssignedOobeConfig')
            $apValueTargets = New-Object 'System.Collections.Generic.List[object]'
            $apScanBlocked = @()
            $apKeyRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $apKeyPath -MaximumValues 64)
            foreach ($apKeyRecord in $apKeyRecords) {
                if ($null -eq $apKeyRecord) { continue }
                $apKeyStatus = [string]$apKeyRecord.Status
                if ($apKeyStatus -eq 'ReadError') { $apScanBlocked += ($apKeyPath + ' : ' + [string]$apKeyRecord.Error) }
                elseif ($apKeyStatus -eq 'LimitReached') { $apScanBlocked += ($apKeyPath + ' : value limit reached; completeness unprovable') }
                elseif ($apKeyStatus -eq 'Read') {
                    $apRecordName = [string]$apKeyRecord.ValueName
                    if ($apValueNames -contains $apRecordName) {
                        $apValueTargets.Add([ordered]@{ key = $apKeyPath; value = $apRecordName; kind = [string]$apKeyRecord.Kind; data = $apKeyRecord.Data })
                    }
                }
            }
            $apFileDir = $script:MountDirPath
            $apFileWalk = 'ok'
            foreach ($apPart in @('Windows', 'Provisioning', 'Autopilot')) {
                $apFileDir = Join-Path $apFileDir $apPart
                try {
                    $apDirItem = Get-Item -LiteralPath $apFileDir -Force -ErrorAction Stop
                    if ($null -eq $apDirItem -or -not $apDirItem.PSIsContainer) { $apFileWalk = 'unexpected-type'; break }
                    if (Test-LinkReparsePoint -Item $apDirItem) { $apFileWalk = 'reparse-point'; break }
                }
                catch { $apFileWalk = 'missing'; break }
            }
            $apFilePath = ''
            $apFilePresent = $false
            if ($apFileWalk -eq 'ok') {
                $apFilePath = Join-Path $apFileDir 'AutopilotConfigurationFile.json'
                if (Test-Path -LiteralPath $apFilePath -PathType Leaf) {
                    try {
                        $apFileItem = Get-Item -LiteralPath $apFilePath -Force -ErrorAction Stop
                        if (Test-LinkReparsePoint -Item $apFileItem) { $apScanBlocked += ($apFilePath + ' : is a link; refusing to delete through it') }
                        else { $apFilePresent = $true }
                    }
                    catch { $apScanBlocked += ($apFilePath + ' : ' + $_.Exception.Message) }
                }
            }
            elseif ($apFileWalk -eq 'reparse-point') {
                $apScanBlocked += ('Windows\Provisioning\Autopilot : path component is a reparse point; staged profile file unprovable')
            }
            elseif ($apFileWalk -eq 'unexpected-type') {
                $apScanBlocked += ('Windows\Provisioning\Autopilot : path component is not a directory; staged profile file unprovable')
            }
            if ($apScanBlocked.Count -gt 0) {
                $script:AutopilotProfileResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($apScanBlocked -join ' ')) }
                throw ('Autopilot profile residue pre-delete scan blocked (' + ($apScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($apValueTargets.Count -eq 0 -and -not $apFilePresent) {
                $script:AutopilotProfileResidueEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No Autopilot profile residue targets (documented Diagnostics AutoPilot values or staged AutopilotConfigurationFile.json) present (NotApplicable; no write).' }
                Write-StatusLog 'Autopilot profile residue: no documented values or staged profile file present (NotApplicable; no write).'
            }
            else {
                $apSnapshotPath = Join-Path $apEvidenceDir ("autopilot-profile-residue-prestate-" + $runId + ".json")
                $apSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                foreach ($apValueTarget in $apValueTargets) {
                    $apSnapshotRecords.Add([ordered]@{ kind = 'registry-value'; key = [string]$apValueTarget.key; value = [string]$apValueTarget.value; type = [string]$apValueTarget.kind; data = $apValueTarget.data })
                }
                $apFileSha = ''
                $apFileLength = $null
                if ($apFilePresent) {
                    try {
                        $apFileLength = (Get-Item -LiteralPath $apFilePath -Force -ErrorAction Stop).Length
                        $apFileSha = [string](Get-ServicerFileHash -Path $apFilePath)
                    }
                    catch { $apFileSha = ''; $apFileLength = $null }
                    $apSnapshotRecords.Add([ordered]@{ kind = 'file'; path = 'Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json'; length = $apFileLength; sha256 = $apFileSha })
                }
                $utf8NoBomAp = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($apSnapshotPath, (ConvertTo-Json -InputObject $apSnapshotRecords.ToArray() -Depth 6), $utf8NoBomAp)
                Write-StatusLog "Autopilot profile residue snapshot: $($apSnapshotRecords.Count) record(s) for $($apValueTargets.Count) value target(s) and staged-file present=$apFilePresent stored at '$apSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($apValueTarget in $apValueTargets) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$([string]$apValueTarget.key)", '/v', [string]$apValueTarget.value, '/f') -Description 'reg.exe DELETE Autopilot profile residue value'
                }
                if ($apFilePresent) {
                    Remove-Item -LiteralPath $apFilePath -Force -ErrorAction Stop
                }
                $apSurvivors = @()
                $apAfterRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $apKeyPath -MaximumValues 64)
                foreach ($apAfterRecord in $apAfterRecords) {
                    if ($null -eq $apAfterRecord) { continue }
                    if ([string]$apAfterRecord.Status -ne 'Read') { continue }
                    $apAfterName = [string]$apAfterRecord.ValueName
                    if ($apValueNames -contains $apAfterName) {
                        $apSurvivors += ($apKeyPath + ' : value ' + $apAfterName + ' survived delete')
                    }
                }
                if ($apFilePresent -and (Test-Path -LiteralPath $apFilePath -PathType Leaf)) {
                    $apSurvivors += ('Windows\Provisioning\Autopilot\AutopilotConfigurationFile.json : file survived delete')
                }
                if ($apSurvivors.Count -gt 0) {
                    $script:AutopilotProfileResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $apSnapshotPath; note = ('Survivor(s) after delete: ' + ($apSurvivors -join ' ')) }
                    throw ('Autopilot profile residue readback found survivor(s) (' + ($apSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:AutopilotProfileResidueEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = ($apValueTargets.Count + $(if ($apFilePresent) { 1 } else { 0 })); snapshot = $apSnapshotPath; note = ('Removed ' + $apValueTargets.Count + ' documented value target(s) and staged profile file present=' + $apFilePresent + '; key and IsAutopilotDisabled retained; Autopilot registration/assignment unchanged (Tier C).') }
                Write-StatusLog ("Autopilot profile residue: removed " + $apValueTargets.Count + " documented value target(s), staged file present was " + $apFilePresent + "; readback clean. Snapshot: '$apSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Autopilot profile residue removal skipped: opt-in switch not selected; Diagnostics AutoPilot values and staged profile file unchanged.'
        }

        # --- Opt-in Intune Management Extension removal (26th increment, claims
        # C-0057 SOURCED paths + WS2-IME-006 UNVERIFIED registry basis): agent
        # directories and registry subtree only; service and IMECache untouched.
        if ($RemoveIntuneManagementExtension) {
            $imeEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($imeEvidenceDir)) {
                throw 'Intune Management Extension removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $imeEvidenceDir -PathType Container)) {
                throw "Intune Management Extension evidence directory does not exist: '$imeEvidenceDir'."
            }
            $imeRegPath = 'Microsoft\IntuneManagementExtension'
            $imeRegPresent = $false
            $imeScanBlocked = @()
            $imeRegRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $imeRegPath -MaximumValues 64)
            foreach ($imeRegRecord in $imeRegRecords) {
                if ($null -eq $imeRegRecord) { continue }
                $imeRegStatus = [string]$imeRegRecord.Status
                if ($imeRegStatus -eq 'Read' -or $imeRegStatus -eq 'KeyEmpty') { $imeRegPresent = $true }
                elseif ($imeRegStatus -eq 'ReadError') { $imeScanBlocked += ($imeRegPath + ' : ' + [string]$imeRegRecord.Error) }
                elseif ($imeRegStatus -eq 'LimitReached') { $imeScanBlocked += ($imeRegPath + ' : value limit reached; completeness unprovable') }
            }
            $imeDirSpecs = New-Object 'System.Collections.Generic.List[object]'
            foreach ($imeDirRel in @('Program Files (x86)\Microsoft Intune Management Extension', 'Program Files\Microsoft Intune Management Extension', 'ProgramData\Microsoft\IntuneManagementExtension')) {
                $imeDirAbs = $script:MountDirPath
                $imeWalk = 'ok'
                foreach ($imePart in ($imeDirRel -split '\\')) {
                    $imeDirAbs = Join-Path $imeDirAbs $imePart
                    try {
                        $imeDirItem = Get-Item -LiteralPath $imeDirAbs -Force -ErrorAction Stop
                        if ($null -eq $imeDirItem -or -not $imeDirItem.PSIsContainer) { $imeWalk = 'unexpected-type'; break }
                        if (Test-LinkReparsePoint -Item $imeDirItem) { $imeWalk = 'reparse-point'; break }
                    }
                    catch { $imeWalk = 'missing'; break }
                }
                if ($imeWalk -eq 'ok') {
                    $imeBlocker = Get-ImageTreeDeleteBlocker -Path $imeDirAbs
                    if ($imeBlocker) { $imeScanBlocked += ($imeDirRel + ' : ' + $imeBlocker) }
                    else { $imeDirSpecs.Add([ordered]@{ rel = $imeDirRel; abs = $imeDirAbs }) }
                }
                elseif ($imeWalk -eq 'reparse-point') { $imeScanBlocked += ($imeDirRel + ' : path component is a reparse point; refusing to delete through a link') }
                elseif ($imeWalk -eq 'unexpected-type') { $imeScanBlocked += ($imeDirRel + ' : path component is not a directory') }
            }
            if ($imeScanBlocked.Count -gt 0) {
                $script:IntuneManagementExtensionEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($imeScanBlocked -join ' ')) }
                throw ('Intune Management Extension pre-delete scan blocked (' + ($imeScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if (-not $imeRegPresent -and $imeDirSpecs.Count -eq 0) {
                $script:IntuneManagementExtensionEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No Intune Management Extension targets (SOFTWARE subtree or agent directories) present (NotApplicable; no write).' }
                Write-StatusLog 'Intune Management Extension: no agent registry subtree or directories present (NotApplicable; no write).'
            }
            else {
                $imeSnapshotPath = Join-Path $imeEvidenceDir ("intune-management-extension-prestate-" + $runId + ".json")
                $imeSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $imeSnapshotBlocked = @()
                if ($imeRegPresent) {
                    $imeWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $imeWalkQueue.Enqueue($imeRegPath)
                    $imeVisited = 0
                    while ($imeWalkQueue.Count -gt 0) {
                        $imeVisited++
                        if ($imeVisited -gt 4096) { $imeSnapshotBlocked += ($imeRegPath + ' : snapshot walk visited-cap reached with keys remaining'); break }
                        $imeCurrent = [string]$imeWalkQueue.Dequeue()
                        $imeValues = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $imeCurrent -MaximumValues 64)
                        foreach ($imeValue in $imeValues) {
                            if ($null -eq $imeValue) { continue }
                            if ($imeValue.Status -eq 'Read') {
                                if ($imeSnapshotRecords.Count -ge 4096) { $imeSnapshotBlocked += ($imeCurrent + ' : snapshot record cap reached'); break }
                                $imeSnapshotRecords.Add([ordered]@{ kind = 'registry-value'; key = $imeCurrent; value = [string]$imeValue.ValueName; type = [string]$imeValue.Kind; data = $imeValue.Data })
                            }
                            elseif ($imeValue.Status -eq 'KeyEmpty') {
                                $imeSnapshotRecords.Add([ordered]@{ kind = 'registry-value'; key = $imeCurrent; value = ''; type = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($imeValue.Status -eq 'ReadError' -or $imeValue.Status -eq 'LimitReached') {
                                $imeSnapshotBlocked += ($imeCurrent + ' : ' + [string]$imeValue.Status + ' during prestate snapshot')
                            }
                        }
                        if ($imeSnapshotBlocked.Count -gt 0) { break }
                        $imeSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $imeCurrent -MaximumSubKeys 1024)
                        foreach ($imeSub in $imeSubs) {
                            if ($null -eq $imeSub) { continue }
                            if ($imeSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$imeSub.SubKeyName)) {
                                $imeWalkQueue.Enqueue($imeCurrent + '\' + [string]$imeSub.SubKeyName)
                            }
                            elseif ($imeSub.Status -eq 'LimitReached' -or $imeSub.Status -eq 'ReadError') {
                                $imeSnapshotBlocked += ($imeCurrent + ' : ' + [string]$imeSub.Status + ' during prestate snapshot')
                            }
                        }
                        if ($imeSnapshotBlocked.Count -gt 0) { break }
                    }
                }
                foreach ($imeDirSpec in $imeDirSpecs) {
                    $imeFileCount = 0
                    $imeFileBytes = [long]0
                    $imeFileSample = New-Object 'System.Collections.Generic.List[object]'
                    $imeDirQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $imeDirQueue.Enqueue([string]$imeDirSpec.abs)
                    $imeDirVisited = 0
                    $imeFilesTruncated = $false
                    while ($imeDirQueue.Count -gt 0) {
                        $imeDirVisited++
                        if ($imeDirVisited -gt 256) { $imeFilesTruncated = $true; break }
                        $imeCurrentDir = [string]$imeDirQueue.Dequeue()
                        try { $imeChildren = @(Get-ChildItem -LiteralPath $imeCurrentDir -Force -ErrorAction Stop) }
                        catch { $imeSnapshotBlocked += ([string]$imeDirSpec.rel + ' : ' + $_.Exception.Message + ' during prestate snapshot'); break }
                        foreach ($imeChild in $imeChildren) {
                            if ($null -eq $imeChild) { continue }
                            if ($imeChild.PSIsContainer) {
                                if (Test-LinkReparsePoint -Item $imeChild) {
                                    $imeSnapshotBlocked += ([string]$imeDirSpec.rel + ' : subdirectory reparse point encountered during prestate snapshot')
                                    break
                                }
                                $imeDirQueue.Enqueue([string]$imeChild.FullName)
                            }
                            else {
                                $imeFileCount++
                                $imeFileBytes += [long]$imeChild.Length
                                if ($imeFileSample.Count -lt 64) {
                                    $imeFileSample.Add([ordered]@{ path = [string]$imeChild.FullName; length = [long]$imeChild.Length })
                                }
                                elseif (-not $imeFilesTruncated) { $imeFilesTruncated = $true }
                            }
                        }
                        if ($imeSnapshotBlocked.Count -gt 0) { break }
                    }
                    if ($imeSnapshotBlocked.Count -gt 0) { break }
                    $imeSnapshotRecords.Add([ordered]@{ kind = 'directory'; path = [string]$imeDirSpec.rel; file_count = $imeFileCount; total_bytes = $imeFileBytes; sample_truncated = $imeFilesTruncated; sample = $imeFileSample.ToArray() })
                }
                if ($imeSnapshotBlocked.Count -gt 0) {
                    $script:IntuneManagementExtensionEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($imeSnapshotBlocked -join ' ')) }
                    throw ('Intune Management Extension prestate snapshot incomplete (' + ($imeSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomIme = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($imeSnapshotPath, (ConvertTo-Json -InputObject $imeSnapshotRecords.ToArray() -Depth 6), $utf8NoBomIme)
                Write-StatusLog "Intune Management Extension snapshot: $($imeSnapshotRecords.Count) record(s) (registry present=$imeRegPresent, directories=$($imeDirSpecs.Count)) stored at '$imeSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                if ($imeRegPresent) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$($script:SoftwareHiveName)\$imeRegPath", '/f') -Description 'reg.exe DELETE Intune Management Extension subtree'
                }
                foreach ($imeDirSpec in $imeDirSpecs) {
                    Remove-Item -LiteralPath ([string]$imeDirSpec.abs) -Recurse -Force -ErrorAction Stop
                }
                $imeSurvivors = @()
                if ($imeRegPresent) {
                    $imeRegAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $imeRegPath -MaximumValues 8)
                    foreach ($imeRegAfterRecord in $imeRegAfter) {
                        if ($null -eq $imeRegAfterRecord) { continue }
                        $imeRegAfterStatus = [string]$imeRegAfterRecord.Status
                        if ($imeRegAfterStatus -eq 'Read' -or $imeRegAfterStatus -eq 'KeyEmpty') { $imeSurvivors += ($imeRegPath + ' : subtree survived delete') }
                        elseif ($imeRegAfterStatus -ne 'MissingOrInaccessible') { $imeSurvivors += ($imeRegPath + ' : ' + $imeRegAfterStatus + ' during readback') }
                    }
                }
                foreach ($imeDirSpec in $imeDirSpecs) {
                    if (Test-Path -LiteralPath ([string]$imeDirSpec.abs)) { $imeSurvivors += ([string]$imeDirSpec.rel + ' : directory survived delete') }
                }
                if ($imeSurvivors.Count -gt 0) {
                    $script:IntuneManagementExtensionEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $imeSnapshotPath; note = ('Survivor(s) after delete: ' + ($imeSurvivors -join ' ')) }
                    throw ('Intune Management Extension readback found survivor(s) (' + ($imeSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:IntuneManagementExtensionEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = ($imeDirSpecs.Count + $(if ($imeRegPresent) { 1 } else { 0 })); snapshot = $imeSnapshotPath; note = ('Removed registry subtree present=' + $imeRegPresent + ' and ' + $imeDirSpecs.Count + ' agent director(y/ies); service and IMECache untouched; registry basis WS2-IME-006 UNVERIFIED community-consistent.') }
                Write-StatusLog ("Intune Management Extension: removed registry subtree present=" + $imeRegPresent + ", " + $imeDirSpecs.Count + " director(y/ies); readback clean. Snapshot: '$imeSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Intune Management Extension removal skipped: opt-in switch not selected; agent registry subtree and directories unchanged.'
        }


        # --- Opt-in network profile residue removal (27th increment, claims
        # C-0061/C-0062/C-0063 with C-0066 no-write limit): target-guarded
        # deletion of WLAN profile XML files, WLansvc Interfaces Profiles
        # subtrees, NetworkList profile subkeys and rasphone.pbk phonebooks;
        # machine proxy values are never written here.
        if ($RemoveNetworkResidue) {
            $nrEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($nrEvidenceDir)) {
                throw 'Network residue removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $nrEvidenceDir -PathType Container)) {
                throw "Network residue evidence directory does not exist: '$nrEvidenceDir'."
            }
            $nrScanBlocked = @()
            $nrFileTargets = New-Object 'System.Collections.Generic.List[string]'
            $nrWlanRel = 'ProgramData\Microsoft\Wlansvc\Profiles\Interfaces'
            $nrWlanAbs = $script:MountDirPath
            $nrWlanWalk = 'ok'
            foreach ($nrPart in ($nrWlanRel -split '\\')) {
                $nrWlanAbs = Join-Path $nrWlanAbs $nrPart
                try {
                    $nrPartItem = Get-Item -LiteralPath $nrWlanAbs -Force -ErrorAction Stop
                    if ($null -eq $nrPartItem -or -not $nrPartItem.PSIsContainer) { $nrWlanWalk = 'unexpected-type'; break }
                    if (Test-LinkReparsePoint -Item $nrPartItem) { $nrWlanWalk = 'reparse-point'; break }
                }
                catch { $nrWlanWalk = 'missing'; break }
            }
            if ($nrWlanWalk -eq 'reparse-point') { $nrScanBlocked += ($nrWlanRel + ' : path component is a reparse point; refusing to delete through a link') }
            elseif ($nrWlanWalk -eq 'unexpected-type') { $nrScanBlocked += ($nrWlanRel + ' : path component is not a directory') }
            elseif ($nrWlanWalk -eq 'ok') {
                try { $nrWlanXml = @(Get-ChildItem -LiteralPath $nrWlanAbs -Filter '*.xml' -Recurse -Force -ErrorAction Stop) }
                catch { $nrScanBlocked += ($nrWlanRel + ' : enumeration failed: ' + $_.Exception.Message); $nrWlanXml = @() }
                foreach ($nrXml in $nrWlanXml) {
                    if ($null -eq $nrXml -or $nrXml.PSIsContainer) { continue }
                    if (Test-LinkReparsePoint -Item $nrXml) { continue }
                    # -Recurse may descend into a linked folder, so check the whole path.
                    try { Assert-NoImageLinkPath -ImageRoot $script:MountDirPath -RelativePath ([string]$nrXml.FullName).Substring($script:MountDirPath.Length) }
                    catch { $nrScanBlocked += ($nrWlanRel + ' : ' + $_.Exception.Message); continue }
                    if ($nrFileTargets.Count -ge 4096) { $nrScanBlocked += ($nrWlanRel + ' : file target cap reached; completeness unprovable'); break }
                    $nrFileTargets.Add([string]$nrXml.FullName)
                }
            }
            $nrPbkRelPaths = New-Object 'System.Collections.Generic.List[string]'
            $nrPbkRelPaths.Add('ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk')
            $nrUsersRel = 'Users'
            $nrUsersAbs = Join-Path $script:MountDirPath $nrUsersRel
            if (Test-Path -LiteralPath $nrUsersAbs) {
                try { $nrUserDirs = @(Get-ChildItem -LiteralPath $nrUsersAbs -Directory -Force -ErrorAction Stop) }
                catch { $nrScanBlocked += ($nrUsersRel + ' : enumeration failed: ' + $_.Exception.Message); $nrUserDirs = @() }
                foreach ($nrUserDir in $nrUserDirs) {
                    if ($null -eq $nrUserDir) { continue }
                    if ([string]$nrUserDir.Name -like '.*') { continue }
                    if (Test-LinkReparsePoint -Item $nrUserDir) { continue }
                    $nrPbkRelPaths.Add(('Users\' + [string]$nrUserDir.Name + '\AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk'))
                }
            }
            foreach ($nrPbkRel in $nrPbkRelPaths) {
                $nrPbkAbs = $script:MountDirPath
                $nrPbkWalk = 'ok'
                $nrParts = @($nrPbkRel -split '\\')
                $nrRemaining = $nrParts.Count
                foreach ($nrPart in $nrParts) {
                    $nrRemaining--
                    $nrPbkAbs = Join-Path $nrPbkAbs $nrPart
                    try {
                        $nrPartItem = Get-Item -LiteralPath $nrPbkAbs -Force -ErrorAction Stop
                        # Folders up to the last part, which is the phonebook file.
                        if ($null -eq $nrPartItem -or $nrPartItem.PSIsContainer -ne ($nrRemaining -gt 0)) { $nrPbkWalk = 'missing'; break }
                        if (Test-LinkReparsePoint -Item $nrPartItem) { $nrPbkWalk = 'reparse-point'; break }
                    }
                    catch { $nrPbkWalk = 'missing'; break }
                }
                if ($nrPbkWalk -eq 'reparse-point') { $nrScanBlocked += ($nrPbkRel + ' : path component is a reparse point; refusing to delete through a link') }
                elseif ($nrPbkWalk -eq 'ok') {
                    if ($nrFileTargets.Count -ge 4096) { $nrScanBlocked += ($nrPbkRel + ' : file target cap reached; completeness unprovable'); break }
                    $nrFileTargets.Add([string]$nrPbkAbs)
                }
            }
            $nrRegRoots = @(
                @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft\WLansvc\Interfaces'; Label = 'wlansvc-interfaces' },
                @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles'; Label = 'networklist-profiles' }
            )
            $nrRegTargets = New-Object 'System.Collections.Generic.List[object]'
            foreach ($nrRoot in $nrRegRoots) {
                $nrRootSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $nrRoot.Hive -KeyPath $nrRoot.Key -MaximumSubKeys 1024)
                foreach ($nrRootSub in $nrRootSubs) {
                    if ($null -eq $nrRootSub) { continue }
                    if ($nrRootSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$nrRootSub.SubKeyName)) {
                        $nrRegTargets.Add(@{ Hive = [string]$nrRoot.Hive; Key = ([string]$nrRoot.Key + '\' + [string]$nrRootSub.SubKeyName) })
                    }
                    elseif ($nrRootSub.Status -eq 'LimitReached' -or $nrRootSub.Status -eq 'ReadError') {
                        $nrScanBlocked += ([string]$nrRoot.Key + ' : ' + [string]$nrRootSub.Status + ' during child enumeration')
                    }
                }
            }
            if ($nrScanBlocked.Count -gt 0) {
                $script:NetworkResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($nrScanBlocked -join ' ')) }
                throw ('Network residue pre-delete scan blocked (' + ($nrScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if (($nrFileTargets.Count + $nrRegTargets.Count) -eq 0) {
                $script:NetworkResidueEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No network profile residue targets (WLAN profile XML files, WLansvc Interfaces Profiles subtrees, NetworkList profile subkeys, rasphone.pbk phonebooks) present (NotApplicable; no write).' }
                Write-StatusLog 'Network residue: no profile store targets present (NotApplicable; no write).'
            }
            else {
                $nrSnapshotPath = Join-Path $nrEvidenceDir ("network-residue-prestate-" + $runId + ".json")
                $nrSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $nrSnapshotBlocked = @()
                foreach ($nrFile in $nrFileTargets) {
                    try {
                        $nrItem = Get-Item -LiteralPath $nrFile -Force -ErrorAction Stop
                        $nrHash = (Get-FileHash -LiteralPath $nrFile -Algorithm SHA256 -ErrorAction Stop).Hash
                        $nrSnapshotRecords.Add([ordered]@{ kind = 'file'; path = [string]$nrFile; length = [long]$nrItem.Length; sha256 = [string]$nrHash })
                    }
                    catch { $nrSnapshotBlocked += ([string]$nrFile + ' : ' + $_.Exception.Message + ' during prestate snapshot') }
                    if ($nrSnapshotBlocked.Count -gt 0) { break }
                }
                foreach ($nrTarget in $nrRegTargets) {
                    if ($nrSnapshotBlocked.Count -gt 0) { break }
                    $nrWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $nrWalkQueue.Enqueue([string]$nrTarget.Key)
                    $nrVisited = 0
                    while ($nrWalkQueue.Count -gt 0) {
                        $nrVisited++
                        if ($nrVisited -gt 256) { $nrSnapshotBlocked += ([string]$nrTarget.Key + ' : snapshot walk visited-cap reached with keys remaining'); break }
                        $nrCurrent = [string]$nrWalkQueue.Dequeue()
                        $nrValues = @(Get-OfflineRegistryKeySnapshot -HiveName $nrTarget.Hive -KeyPath $nrCurrent -MaximumValues 64)
                        foreach ($nrValue in $nrValues) {
                            if ($null -eq $nrValue) { continue }
                            if ($nrValue.Status -eq 'Read') {
                                if ($nrSnapshotRecords.Count -ge 4096) { $nrSnapshotBlocked += ($nrCurrent + ' : snapshot record cap reached'); break }
                                $nrSnapshotRecords.Add([ordered]@{ hive = [string]$nrTarget.Hive; key = $nrCurrent; value = [string]$nrValue.ValueName; kind = [string]$nrValue.Kind; data = $nrValue.Data })
                            }
                            elseif ($nrValue.Status -eq 'KeyEmpty') {
                                $nrSnapshotRecords.Add([ordered]@{ hive = [string]$nrTarget.Hive; key = $nrCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($nrValue.Status -eq 'ReadError' -or $nrValue.Status -eq 'LimitReached') {
                                $nrSnapshotBlocked += ($nrCurrent + ' : ' + [string]$nrValue.Status + ' during prestate snapshot')
                            }
                        }
                        if ($nrSnapshotBlocked.Count -gt 0) { break }
                        $nrSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $nrTarget.Hive -KeyPath $nrCurrent -MaximumSubKeys 64)
                        foreach ($nrSub in $nrSubs) {
                            if ($null -eq $nrSub) { continue }
                            if ($nrSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$nrSub.SubKeyName)) {
                                $nrWalkQueue.Enqueue($nrCurrent + '\' + [string]$nrSub.SubKeyName)
                            }
                            elseif ($nrSub.Status -eq 'LimitReached' -or $nrSub.Status -eq 'ReadError') {
                                $nrSnapshotBlocked += ($nrCurrent + ' : ' + [string]$nrSub.Status + ' during prestate snapshot')
                            }
                        }
                        if ($nrSnapshotBlocked.Count -gt 0) { break }
                    }
                }
                if ($nrSnapshotBlocked.Count -gt 0) {
                    $script:NetworkResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($nrSnapshotBlocked -join ' ')) }
                    throw ('Network residue prestate snapshot incomplete (' + ($nrSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomNr = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($nrSnapshotPath, (ConvertTo-Json -InputObject $nrSnapshotRecords.ToArray() -Depth 6), $utf8NoBomNr)
                Write-StatusLog "Network residue snapshot: $($nrSnapshotRecords.Count) record(s) for $($nrFileTargets.Count) file and $($nrRegTargets.Count) registry target(s) stored at '$nrSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($nrFile in $nrFileTargets) {
                    Remove-Item -LiteralPath $nrFile -Force -ErrorAction Stop
                }
                foreach ($nrTarget in $nrRegTargets) {
                    Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "`"HKLM\$([string]$nrTarget.Hive)\$([string]$nrTarget.Key)`"", '/f') -Description 'reg.exe DELETE network residue registry subtree'
                }
                $nrSurvivors = @()
                foreach ($nrFile in $nrFileTargets) {
                    if (Test-Path -LiteralPath $nrFile) { $nrSurvivors += ($nrFile + ' : file survived delete') }
                }
                foreach ($nrTarget in $nrRegTargets) {
                    $nrKeyAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $nrTarget.Hive -KeyPath ([string]$nrTarget.Key) -MaximumValues 8)
                    foreach ($nrKeyRecord in $nrKeyAfter) {
                        if ($null -eq $nrKeyRecord) { continue }
                        $nrKeyAfterStatus = [string]$nrKeyRecord.Status
                        if ($nrKeyAfterStatus -eq 'Read' -or $nrKeyAfterStatus -eq 'KeyEmpty') {
                            $nrSurvivors += ([string]$nrTarget.Key + ' : subtree survived delete')
                        }
                        elseif ($nrKeyAfterStatus -ne 'MissingOrInaccessible') {
                            $nrSurvivors += ([string]$nrTarget.Key + ' : ' + $nrKeyAfterStatus + ' during readback')
                        }
                    }
                }
                if ($nrSurvivors.Count -gt 0) {
                    $script:NetworkResidueEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $nrSnapshotPath; note = ('Survivor(s) after delete: ' + ($nrSurvivors -join ' ')) }
                    throw ('Network residue readback found survivor(s) (' + ($nrSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:NetworkResidueEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = ($nrFileTargets.Count + $nrRegTargets.Count); snapshot = $nrSnapshotPath; note = ('Removed ' + $nrFileTargets.Count + ' profile store file(s) and ' + $nrRegTargets.Count + ' registry subtree(s); machine proxy values untouched; saved profiles/phonebooks must be re-entered after apply.') }
                Write-StatusLog ("Network residue: removed " + $nrFileTargets.Count + " file(s) and " + $nrRegTargets.Count + " registry subtree(s); readback clean. Snapshot: '$nrSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Network residue removal skipped: opt-in switch not selected; WLAN profile stores, NetworkList profile subkeys and rasphone.pbk phonebooks unchanged.'
        }


        # --- Opt-in baked-in provisioning package removal (27th increment,
        # claim C-0052): *.ppkg-only deletion under Recovery\Customizations and
        # ProgramData\Microsoft\Provisioning; every other file untouched and
        # package contents never opened.
        if ($RemoveProvisioningPackages) {
            $ppEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($ppEvidenceDir)) {
                throw 'Provisioning package removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $ppEvidenceDir -PathType Container)) {
                throw "Provisioning package evidence directory does not exist: '$ppEvidenceDir'."
            }
            $ppScanBlocked = @()
            $ppFileTargets = New-Object 'System.Collections.Generic.List[string]'
            foreach ($ppRootRel in @('Recovery\Customizations', 'ProgramData\Microsoft\Provisioning')) {
                $ppRootAbs = $script:MountDirPath
                $ppRootWalk = 'ok'
                foreach ($ppPart in ($ppRootRel -split '\\')) {
                    $ppRootAbs = Join-Path $ppRootAbs $ppPart
                    try {
                        $ppPartItem = Get-Item -LiteralPath $ppRootAbs -Force -ErrorAction Stop
                        if ($null -eq $ppPartItem -or -not $ppPartItem.PSIsContainer) { $ppRootWalk = 'unexpected-type'; break }
                        if (Test-LinkReparsePoint -Item $ppPartItem) { $ppRootWalk = 'reparse-point'; break }
                    }
                    catch { $ppRootWalk = 'missing'; break }
                }
                if ($ppRootWalk -eq 'reparse-point') { $ppScanBlocked += ($ppRootRel + ' : path component is a reparse point; refusing to delete through a link') }
                elseif ($ppRootWalk -eq 'unexpected-type') { $ppScanBlocked += ($ppRootRel + ' : path component is not a directory') }
                elseif ($ppRootWalk -eq 'ok') {
                    $ppQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $ppQueue.Enqueue($ppRootAbs)
                    $ppVisited = 0
                    while ($ppQueue.Count -gt 0) {
                        $ppVisited++
                        if ($ppVisited -gt 256) { $ppScanBlocked += ($ppRootRel + ' : directory walk visited-cap reached with directories remaining; completeness unprovable'); break }
                        $ppCurrentDir = [string]$ppQueue.Dequeue()
                        try { $ppChildren = @(Get-ChildItem -LiteralPath $ppCurrentDir -Force -ErrorAction Stop) }
                        catch { $ppScanBlocked += ($ppCurrentDir + ' : enumeration failed: ' + $_.Exception.Message); break }
                        foreach ($ppChild in $ppChildren) {
                            if ($null -eq $ppChild) { continue }
                            if ($ppChild.PSIsContainer) {
                                if (Test-LinkReparsePoint -Item $ppChild) {
                                    $ppScanBlocked += ([string]$ppChild.FullName + ' : subdirectory reparse point encountered; refusing to walk through a link')
                                    break
                                }
                                $ppQueue.Enqueue([string]$ppChild.FullName)
                            }
                            elseif ([string]$ppChild.Extension -ieq '.ppkg') {
                                if ($ppFileTargets.Count -ge 4096) { $ppScanBlocked += ($ppRootRel + ' : file target cap reached; completeness unprovable'); break }
                                $ppFileTargets.Add([string]$ppChild.FullName)
                            }
                        }
                        if ($ppScanBlocked.Count -gt 0) { break }
                    }
                }
                if ($ppScanBlocked.Count -gt 0) { break }
            }
            if ($ppScanBlocked.Count -gt 0) {
                $script:ProvisioningPackagesEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($ppScanBlocked -join ' ')) }
                throw ('Provisioning package pre-delete scan blocked (' + ($ppScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($ppFileTargets.Count -eq 0) {
                $script:ProvisioningPackagesEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No *.ppkg files under Recovery\Customizations or ProgramData\Microsoft\Provisioning (NotApplicable; no write).' }
                Write-StatusLog 'Provisioning packages: no *.ppkg files present under either root (NotApplicable; no write).'
            }
            else {
                $ppSnapshotPath = Join-Path $ppEvidenceDir ("provisioning-packages-prestate-" + $runId + ".json")
                $ppSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $ppSnapshotBlocked = @()
                foreach ($ppFile in $ppFileTargets) {
                    try {
                        $ppItem = Get-Item -LiteralPath $ppFile -Force -ErrorAction Stop
                        $ppHash = (Get-FileHash -LiteralPath $ppFile -Algorithm SHA256 -ErrorAction Stop).Hash
                        $ppSnapshotRecords.Add([ordered]@{ kind = 'file'; path = [string]$ppFile; length = [long]$ppItem.Length; sha256 = [string]$ppHash })
                    }
                    catch { $ppSnapshotBlocked += ([string]$ppFile + ' : ' + $_.Exception.Message + ' during prestate snapshot') }
                    if ($ppSnapshotBlocked.Count -gt 0) { break }
                }
                if ($ppSnapshotBlocked.Count -gt 0) {
                    $script:ProvisioningPackagesEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($ppSnapshotBlocked -join ' ')) }
                    throw ('Provisioning package prestate snapshot incomplete (' + ($ppSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomPp = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($ppSnapshotPath, (ConvertTo-Json -InputObject $ppSnapshotRecords.ToArray() -Depth 6), $utf8NoBomPp)
                Write-StatusLog "Provisioning package snapshot: $($ppSnapshotRecords.Count) *.ppkg file record(s) stored at '$ppSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($ppFile in $ppFileTargets) {
                    Remove-Item -LiteralPath $ppFile -Force -ErrorAction Stop
                }
                $ppSurvivors = @()
                foreach ($ppFile in $ppFileTargets) {
                    if (Test-Path -LiteralPath $ppFile) { $ppSurvivors += ($ppFile + ' : file survived delete') }
                }
                if ($ppSurvivors.Count -gt 0) {
                    $script:ProvisioningPackagesEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $ppSnapshotPath; note = ('Survivor(s) after delete: ' + ($ppSurvivors -join ' ')) }
                    throw ('Provisioning package readback found survivor(s) (' + ($ppSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:ProvisioningPackagesEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = $ppFileTargets.Count; snapshot = $ppSnapshotPath; note = ('Removed ' + $ppFileTargets.Count + ' *.ppkg file(s) under the two provisioning roots; non-ppkg files untouched; package contents never opened; factory-reset/OEM customizations carried as ppkgs are lost (restore = snapshot or working copy).') }
                Write-StatusLog ("Provisioning packages: removed " + $ppFileTargets.Count + " *.ppkg file(s); readback clean. Snapshot: '$ppSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Provisioning package removal skipped: opt-in switch not selected; Recovery\Customizations and ProgramData\Microsoft\Provisioning unchanged.'
        }


        # --- Opt-in applied-policy tattoo removal (27th increment, claims
        # C-0064/C-0065): scope-guarded deletion of the PolicyManager
        # current\device subtree only; providers, AdmxInstalled, AdmxDefault
        # and SOFTWARE\Policies are never targets here.
        if ($RemovePolicyTattoo) {
            $ptEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($ptEvidenceDir)) {
                throw 'Policy tattoo removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $ptEvidenceDir -PathType Container)) {
                throw "Policy tattoo evidence directory does not exist: '$ptEvidenceDir'."
            }
            $ptScanBlocked = @()
            $ptTargetSpec = @{ Hive = $script:SoftwareHiveName; Key = 'Microsoft\PolicyManager\current\device' }
            $ptPresent = $false
            $ptRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $ptTargetSpec.Hive -KeyPath $ptTargetSpec.Key -MaximumValues 64)
            foreach ($ptRecord in $ptRecords) {
                if ($null -eq $ptRecord) { continue }
                $ptStatus = [string]$ptRecord.Status
                if ($ptStatus -eq 'Read' -or $ptStatus -eq 'KeyEmpty') { $ptPresent = $true }
                elseif ($ptStatus -eq 'ReadError') { $ptScanBlocked += ($ptTargetSpec.Key + ' : ' + [string]$ptRecord.Error) }
                elseif ($ptStatus -eq 'LimitReached') { $ptScanBlocked += ($ptTargetSpec.Key + ' : value limit reached; completeness unprovable') }
            }
            if ($ptScanBlocked.Count -gt 0) {
                $script:PolicyTattooEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($ptScanBlocked -join ' ')) }
                throw ('Policy tattoo pre-delete scan blocked (' + ($ptScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if (-not $ptPresent) {
                $script:PolicyTattooEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No PolicyManager current\device subtree present (NotApplicable; no write).' }
                Write-StatusLog 'Policy tattoo: current\device subtree not present (NotApplicable; no write).'
            }
            else {
                $ptSnapshotPath = Join-Path $ptEvidenceDir ("policy-tattoo-prestate-" + $runId + ".json")
                $ptSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $ptSnapshotBlocked = @()
                $ptWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                $ptWalkQueue.Enqueue([string]$ptTargetSpec.Key)
                $ptVisited = 0
                while ($ptWalkQueue.Count -gt 0) {
                    $ptVisited++
                    if ($ptVisited -gt 256) { $ptSnapshotBlocked += ([string]$ptTargetSpec.Key + ' : snapshot walk visited-cap reached with keys remaining'); break }
                    $ptCurrent = [string]$ptWalkQueue.Dequeue()
                    $ptValues = @(Get-OfflineRegistryKeySnapshot -HiveName $ptTargetSpec.Hive -KeyPath $ptCurrent -MaximumValues 64)
                    foreach ($ptValue in $ptValues) {
                        if ($null -eq $ptValue) { continue }
                        if ($ptValue.Status -eq 'Read') {
                            if ($ptSnapshotRecords.Count -ge 4096) { $ptSnapshotBlocked += ($ptCurrent + ' : snapshot record cap reached'); break }
                            $ptSnapshotRecords.Add([ordered]@{ hive = [string]$ptTargetSpec.Hive; key = $ptCurrent; value = [string]$ptValue.ValueName; kind = [string]$ptValue.Kind; data = $ptValue.Data })
                        }
                        elseif ($ptValue.Status -eq 'KeyEmpty') {
                            $ptSnapshotRecords.Add([ordered]@{ hive = [string]$ptTargetSpec.Hive; key = $ptCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                        }
                        elseif ($ptValue.Status -eq 'ReadError' -or $ptValue.Status -eq 'LimitReached') {
                            $ptSnapshotBlocked += ($ptCurrent + ' : ' + [string]$ptValue.Status + ' during prestate snapshot')
                        }
                    }
                    if ($ptSnapshotBlocked.Count -gt 0) { break }
                    $ptSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $ptTargetSpec.Hive -KeyPath $ptCurrent -MaximumSubKeys 1024)
                    foreach ($ptSub in $ptSubs) {
                        if ($null -eq $ptSub) { continue }
                        if ($ptSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$ptSub.SubKeyName)) {
                            $ptWalkQueue.Enqueue($ptCurrent + '\' + [string]$ptSub.SubKeyName)
                        }
                        elseif ($ptSub.Status -eq 'LimitReached' -or $ptSub.Status -eq 'ReadError') {
                            $ptSnapshotBlocked += ($ptCurrent + ' : ' + [string]$ptSub.Status + ' during prestate snapshot')
                        }
                    }
                    if ($ptSnapshotBlocked.Count -gt 0) { break }
                }
                if ($ptSnapshotBlocked.Count -gt 0) {
                    $script:PolicyTattooEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($ptSnapshotBlocked -join ' ')) }
                    throw ('Policy tattoo prestate snapshot incomplete (' + ($ptSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomPt = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($ptSnapshotPath, (ConvertTo-Json -InputObject $ptSnapshotRecords.ToArray() -Depth 6), $utf8NoBomPt)
                Write-StatusLog "Policy tattoo snapshot: $($ptSnapshotRecords.Count) record(s) for the current\device subtree stored at '$ptSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                Invoke-NativeCommand -FilePath $script:RegExe -ArgumentList @('DELETE', "HKLM\$([string]$ptTargetSpec.Hive)\$([string]$ptTargetSpec.Key)", '/f') -Description 'reg.exe DELETE PolicyManager current\device subtree'
                $ptSurvivors = @()
                $ptKeyAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $ptTargetSpec.Hive -KeyPath ([string]$ptTargetSpec.Key) -MaximumValues 8)
                foreach ($ptKeyRecord in $ptKeyAfter) {
                    if ($null -eq $ptKeyRecord) { continue }
                    $ptKeyAfterStatus = [string]$ptKeyRecord.Status
                    if ($ptKeyAfterStatus -eq 'Read' -or $ptKeyAfterStatus -eq 'KeyEmpty') {
                        $ptSurvivors += ([string]$ptTargetSpec.Key + ' : subtree survived delete')
                    }
                    elseif ($ptKeyAfterStatus -ne 'MissingOrInaccessible') {
                        $ptSurvivors += ([string]$ptTargetSpec.Key + ' : ' + $ptKeyAfterStatus + ' during readback')
                    }
                }
                if ($ptSurvivors.Count -gt 0) {
                    $script:PolicyTattooEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $ptSnapshotPath; note = ('Survivor(s) after delete: ' + ($ptSurvivors -join ' ')) }
                    throw ('Policy tattoo readback found survivor(s) (' + ($ptSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:PolicyTattooEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = 1; snapshot = $ptSnapshotPath; note = 'Removed the PolicyManager current\device subtree (tattoo record bytes only); current parent, providers, AdmxInstalled, AdmxDefault and SOFTWARE\Policies untouched; runtime re-derivation is an R7 observation.' }
                Write-StatusLog ("Policy tattoo: removed current\device subtree; readback clean. Snapshot: '$ptSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Policy tattoo removal skipped: opt-in switch not selected; PolicyManager current\device subtree unchanged.'
        }


        # --- Opt-in enrollment scheduled-task cache removal (27th increment,
        # claim TASKCACHE-STRUCT-001): Tree EnterpriseMgmt/EnterpriseMgmtNonCritical
        # subtrees plus Id-linked canonical Tasks GUID entries; task XML files
        # stay -DisableEnrollmentTasks scope.
        if ($RemoveEnrollmentTaskCache) {
            $tcEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($tcEvidenceDir)) {
                throw 'Enrollment task cache removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $tcEvidenceDir -PathType Container)) {
                throw "Enrollment task cache evidence directory does not exist: '$tcEvidenceDir'."
            }
            $tcScanBlocked = @()
            $tcTreeRoot = 'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows'
            $tcTargets = New-Object 'System.Collections.Generic.List[object]'
            $tcTreeSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $tcTreeRoot -MaximumSubKeys 1024)
            foreach ($tcTreeSub in $tcTreeSubs) {
                if ($null -eq $tcTreeSub) { continue }
                $tcSubName = [string]$tcTreeSub.SubKeyName
                if ($tcTreeSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace($tcSubName)) {
                    if ($tcSubName -eq 'EnterpriseMgmt' -or $tcSubName -eq 'EnterpriseMgmtNonCritical') {
                        $tcTargets.Add(@{ Hive = $script:SoftwareHiveName; Key = ($tcTreeRoot + '\' + $tcSubName); Label = $tcSubName })
                    }
                }
                elseif ($tcTreeSub.Status -eq 'LimitReached' -or $tcTreeSub.Status -eq 'ReadError') {
                    $tcScanBlocked += ($tcTreeRoot + ' : ' + [string]$tcTreeSub.Status + ' during child enumeration')
                }
            }
            # Task Scheduler stores Ids as {GUID}; the Tasks key carries the same name.
            $tcGuidPattern = '^(\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$'
            $tcIds = New-Object 'System.Collections.Generic.List[string]'
            foreach ($tcTarget in $tcTargets.ToArray()) {
                if ($tcScanBlocked.Count -gt 0) { break }
                $tcIdQueue = New-Object 'System.Collections.Generic.Queue[string]'
                $tcIdQueue.Enqueue([string]$tcTarget.Key)
                $tcIdVisited = 0
                while ($tcIdQueue.Count -gt 0) {
                    $tcIdVisited++
                    if ($tcIdVisited -gt 512) { $tcScanBlocked += ([string]$tcTarget.Key + ' : Id walk visited-cap reached with keys remaining; completeness unprovable'); break }
                    $tcCurrent = [string]$tcIdQueue.Dequeue()
                    $tcValues = @(Get-OfflineRegistryKeySnapshot -HiveName $tcTarget.Hive -KeyPath $tcCurrent -MaximumValues 64)
                    foreach ($tcValue in $tcValues) {
                        if ($null -eq $tcValue) { continue }
                        if ($tcValue.Status -eq 'Read' -and [string]$tcValue.ValueName -eq 'Id') {
                            # Some real Ids carry an extra terminating NUL.
                            $tcIdData = ([string]$tcValue.Data).TrimEnd([char]0)
                            if ($tcIdData -match $tcGuidPattern) { if (-not $tcIds.Contains($tcIdData)) { $tcIds.Add($tcIdData) } }
                            elseif ($tcIdData) { $tcScanBlocked += ($tcCurrent + ' : unrecognized Id value; its Tasks entry cannot be linked') }
                        }
                        elseif ($tcValue.Status -eq 'ReadError' -or $tcValue.Status -eq 'LimitReached') {
                            $tcScanBlocked += ($tcCurrent + ' : ' + [string]$tcValue.Status + ' during Id enumeration')
                        }
                    }
                    if ($tcScanBlocked.Count -gt 0) { break }
                    $tcSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $tcTarget.Hive -KeyPath $tcCurrent -MaximumSubKeys 64)
                    foreach ($tcSub in $tcSubs) {
                        if ($null -eq $tcSub) { continue }
                        if ($tcSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$tcSub.SubKeyName)) {
                            $tcIdQueue.Enqueue($tcCurrent + '\' + [string]$tcSub.SubKeyName)
                        }
                        elseif ($tcSub.Status -eq 'LimitReached' -or $tcSub.Status -eq 'ReadError') {
                            $tcScanBlocked += ($tcCurrent + ' : ' + [string]$tcSub.Status + ' during Id enumeration')
                        }
                    }
                    if ($tcScanBlocked.Count -gt 0) { break }
                }
            }
            foreach ($tcId in $tcIds) {
                if ($tcScanBlocked.Count -gt 0) { break }
                $tcTaskKey = ('Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\' + $tcId)
                $tcTaskRecords = @(Get-OfflineRegistryKeySnapshot -HiveName $script:SoftwareHiveName -KeyPath $tcTaskKey -MaximumValues 64)
                $tcTaskPresent = $false
                foreach ($tcTaskRecord in $tcTaskRecords) {
                    if ($null -eq $tcTaskRecord) { continue }
                    $tcTaskStatus = [string]$tcTaskRecord.Status
                    if ($tcTaskStatus -eq 'Read' -or $tcTaskStatus -eq 'KeyEmpty') { $tcTaskPresent = $true }
                    elseif ($tcTaskStatus -eq 'ReadError') { $tcScanBlocked += ($tcTaskKey + ' : ' + [string]$tcTaskRecord.Error) }
                    elseif ($tcTaskStatus -eq 'LimitReached') { $tcScanBlocked += ($tcTaskKey + ' : value limit reached; completeness unprovable') }
                }
                if ($tcTaskPresent) { $tcTargets.Add(@{ Hive = $script:SoftwareHiveName; Key = $tcTaskKey; Label = ('tasks-' + $tcId) }) }
            }
            if ($tcScanBlocked.Count -gt 0) {
                $script:EnrollmentTaskCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($tcScanBlocked -join ' ')) }
                throw ('Enrollment task cache pre-delete scan blocked (' + ($tcScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($tcTargets.Count -eq 0) {
                $script:EnrollmentTaskCacheEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No enrollment TaskCache targets (EnterpriseMgmt/EnterpriseMgmtNonCritical Tree subtrees or Id-linked Tasks entries) present (NotApplicable; no write).' }
                Write-StatusLog 'Enrollment task cache: no EnterpriseMgmt Tree or Tasks targets present (NotApplicable; no write).'
            }
            else {
                $tcSnapshotPath = Join-Path $tcEvidenceDir ("enrollment-task-cache-prestate-" + $runId + ".json")
                $tcSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                $tcSnapshotBlocked = @()
                foreach ($tcTarget in $tcTargets) {
                    if ($tcSnapshotBlocked.Count -gt 0) { break }
                    $tcWalkQueue = New-Object 'System.Collections.Generic.Queue[string]'
                    $tcWalkQueue.Enqueue([string]$tcTarget.Key)
                    $tcVisited = 0
                    while ($tcWalkQueue.Count -gt 0) {
                        $tcVisited++
                        if ($tcVisited -gt 512) { $tcSnapshotBlocked += ([string]$tcTarget.Key + ' : snapshot walk visited-cap reached with keys remaining'); break }
                        $tcCurrent = [string]$tcWalkQueue.Dequeue()
                        $tcValues = @(Get-OfflineRegistryKeySnapshot -HiveName $tcTarget.Hive -KeyPath $tcCurrent -MaximumValues 64)
                        foreach ($tcValue in $tcValues) {
                            if ($null -eq $tcValue) { continue }
                            if ($tcValue.Status -eq 'Read') {
                                if ($tcSnapshotRecords.Count -ge 4096) { $tcSnapshotBlocked += ($tcCurrent + ' : snapshot record cap reached'); break }
                                $tcSnapshotRecords.Add([ordered]@{ hive = [string]$tcTarget.Hive; key = $tcCurrent; value = [string]$tcValue.ValueName; kind = [string]$tcValue.Kind; data = $tcValue.Data })
                            }
                            elseif ($tcValue.Status -eq 'KeyEmpty') {
                                $tcSnapshotRecords.Add([ordered]@{ hive = [string]$tcTarget.Hive; key = $tcCurrent; value = ''; kind = 'REG-KEY-EMPTY'; data = $null })
                            }
                            elseif ($tcValue.Status -eq 'ReadError' -or $tcValue.Status -eq 'LimitReached') {
                                $tcSnapshotBlocked += ($tcCurrent + ' : ' + [string]$tcValue.Status + ' during prestate snapshot')
                            }
                        }
                        if ($tcSnapshotBlocked.Count -gt 0) { break }
                        $tcSubs = @(Get-OfflineRegistrySubKeySnapshot -HiveName $tcTarget.Hive -KeyPath $tcCurrent -MaximumSubKeys 64)
                        foreach ($tcSub in $tcSubs) {
                            if ($null -eq $tcSub) { continue }
                            if ($tcSub.Status -eq 'Read' -and -not [string]::IsNullOrWhiteSpace([string]$tcSub.SubKeyName)) {
                                $tcWalkQueue.Enqueue($tcCurrent + '\' + [string]$tcSub.SubKeyName)
                            }
                            elseif ($tcSub.Status -eq 'LimitReached' -or $tcSub.Status -eq 'ReadError') {
                                $tcSnapshotBlocked += ($tcCurrent + ' : ' + [string]$tcSub.Status + ' during prestate snapshot')
                            }
                        }
                        if ($tcSnapshotBlocked.Count -gt 0) { break }
                    }
                }
                if ($tcSnapshotBlocked.Count -gt 0) {
                    $script:EnrollmentTaskCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Prestate snapshot incomplete: ' + ($tcSnapshotBlocked -join ' ')) }
                    throw ('Enrollment task cache prestate snapshot incomplete (' + ($tcSnapshotBlocked -join ' ') + '); refusing to delete without a complete backup.')
                }
                $utf8NoBomTc = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($tcSnapshotPath, (ConvertTo-Json -InputObject $tcSnapshotRecords.ToArray() -Depth 6), $utf8NoBomTc)
                Write-StatusLog "Enrollment task cache snapshot: $($tcSnapshotRecords.Count) record(s) for $($tcTargets.Count) target(s) stored at '$tcSnapshotPath' before any write."
                [System.GC]::Collect()
                [System.GC]::WaitForPendingFinalizers()
                foreach ($tcTarget in $tcTargets) {
                    Remove-OfflineRegistrySubtree -HiveName ([string]$tcTarget.Hive) -KeyPath ([string]$tcTarget.Key) -Description 'Delete enrollment TaskCache target' -Confirm:$false
                }
                $tcSurvivors = @()
                foreach ($tcTarget in $tcTargets) {
                    $tcKeyAfter = @(Get-OfflineRegistryKeySnapshot -HiveName $tcTarget.Hive -KeyPath ([string]$tcTarget.Key) -MaximumValues 8)
                    foreach ($tcKeyRecord in $tcKeyAfter) {
                        if ($null -eq $tcKeyRecord) { continue }
                        $tcKeyAfterStatus = [string]$tcKeyRecord.Status
                        if ($tcKeyAfterStatus -eq 'Read' -or $tcKeyAfterStatus -eq 'KeyEmpty') {
                            $tcSurvivors += ([string]$tcTarget.Key + ' : subtree survived delete')
                        }
                        elseif ($tcKeyAfterStatus -ne 'MissingOrInaccessible') {
                            $tcSurvivors += ([string]$tcTarget.Key + ' : ' + $tcKeyAfterStatus + ' during readback')
                        }
                    }
                }
                if ($tcSurvivors.Count -gt 0) {
                    $script:EnrollmentTaskCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $tcSnapshotPath; note = ('Survivor(s) after delete: ' + ($tcSurvivors -join ' ')) }
                    throw ('Enrollment task cache readback found survivor(s) (' + ($tcSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:EnrollmentTaskCacheEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = $tcTargets.Count; snapshot = $tcSnapshotPath; note = ('Removed ' + $tcTargets.Count + ' TaskCache target(s) (' + ($tcIds.Count) + ' canonical Id(s) linked); task XML files untouched; execution state still derives from -DisableEnrollmentTasks XML settings.') }
                Write-StatusLog ("Enrollment task cache: removed " + $tcTargets.Count + " target(s); readback clean. Snapshot: '$tcSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Enrollment task cache removal skipped: opt-in switch not selected; TaskCache Tree and Tasks enrollment entries unchanged.'
        }

        # --- Opt-in WAM/token-broker cache removal (28th increment, claims
        # C-0067/C-0068/C-0069/C-0070): delete per-profile TokenBroker\Cache
        # *.tbres files, the OneAuth and IdentityCache folders, and the bounded
        # Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker subtrees. Token file
        # contents are never opened, read, hashed or copied (the prestate
        # carries redacted surface metadata only); the machine CloudAPCache,
        # CloudExperienceHost, Credential Manager and the BrokerPlugin package
        # root are never targeted.
        if ($RemoveTokenCache) {
            $tkEvidenceDir = Get-Ws1EvidenceDirectory
            if ([string]::IsNullOrWhiteSpace($tkEvidenceDir)) {
                throw 'Token cache removal requested but no evidence directory exists: set -EvidenceManifestPath or -LogPath so the prestate snapshot can be stored.'
            }
            if (-not (Test-Path -LiteralPath $tkEvidenceDir -PathType Container)) {
                throw "Token cache evidence directory does not exist: '$tkEvidenceDir'."
            }
            $tkScanBlocked = @()
            $tkTargets = New-Object 'System.Collections.Generic.List[object]'
            $tkUsersRoot = Join-Path $script:MountDirPath 'Users'
            $tkProfiles = @()
            try {
                if (Test-Path -LiteralPath $tkUsersRoot -PathType Container) {
                    $tkUsersItem = Get-Item -LiteralPath $tkUsersRoot -Force -ErrorAction Stop
                    if (Test-LinkReparsePoint -Item $tkUsersItem) {
                        $tkScanBlocked += ('Users : path component is a reparse point; refusing to traverse through a link')
                    }
                    else {
                        $tkProfileAll = @(Get-ChildItem -LiteralPath $tkUsersRoot -Force -Directory -ErrorAction Stop)
                        if ($tkProfileAll.Count -gt 64) {
                            $tkScanBlocked += ('Users : more than 64 profile directories; completeness unprovable')
                        }
                        $tkProfiles = @($tkProfileAll | Where-Object { (-not (Test-LinkReparsePoint -Item $_)) })
                    }
                }
            }
            catch {
                $tkScanBlocked += ('Users : enumeration failed: ' + $_.Exception.Message)
            }
            $tkFileCap = 4096
            foreach ($tkProfile in $tkProfiles) {
                if ($tkScanBlocked.Count -gt 0) { break }
                $tkProfileRedacted = Get-RedactedIdentifierValue -Value $tkProfile.Name -Kind 'Id'
                $tkSurfaces = @(
                    @{ Relative = 'AppData\Local\Microsoft\TokenBroker\Cache'; Kind = 'TbresFiles' },
                    @{ Relative = 'AppData\Local\Microsoft\OneAuth'; Kind = 'Directory' },
                    @{ Relative = 'AppData\Local\Microsoft\IdentityCache'; Kind = 'Directory' }
                )
                foreach ($tkSurface in $tkSurfaces) {
                    if ($tkScanBlocked.Count -gt 0) { break }
                    $tkRel = [string]$tkSurface.Relative
                    $tkAbs = Join-Path $tkUsersRoot (Join-Path $tkProfile.Name $tkRel)
                    $tkWalk = 'ok'
                    $tkCurrent = Join-Path $tkUsersRoot $tkProfile.Name
                    foreach ($tkPart in ($tkRel -split '\\')) {
                        $tkCurrent = Join-Path $tkCurrent $tkPart
                        try {
                            $tkPartItem = Get-Item -LiteralPath $tkCurrent -Force -ErrorAction Stop
                            if ($null -eq $tkPartItem -or -not $tkPartItem.PSIsContainer) { $tkWalk = 'unexpected-type'; break }
                            if (Test-LinkReparsePoint -Item $tkPartItem) { $tkWalk = 'reparse-point'; break }
                        }
                        catch { $tkWalk = 'missing'; break }
                    }
                    if ($tkWalk -eq 'reparse-point') { $tkScanBlocked += ($tkRel + ' : path component is a reparse point; refusing to delete through a link'); continue }
                    if ($tkWalk -eq 'unexpected-type') { $tkScanBlocked += ($tkRel + ' : path component is not a directory'); continue }
                    if ($tkWalk -eq 'missing') { continue }
                    if ([string]$tkSurface.Kind -eq 'TbresFiles') {
                        try { $tkFiles = @(Get-ChildItem -LiteralPath $tkAbs -Force -File -Filter '*.tbres' -ErrorAction Stop | Select-Object -First ($tkFileCap + 1)) }
                        catch { $tkScanBlocked += ($tkRel + ' : enumeration failed: ' + $_.Exception.Message); continue }
                        if ($tkFiles.Count -gt $tkFileCap) { $tkScanBlocked += ($tkRel + ' : file cap reached; completeness unprovable'); continue }
                        foreach ($tkFile in $tkFiles) {
                            $tkTargets.Add(@{ Path = $tkFile.FullName; Profile = $tkProfileRedacted; Surface = $tkRel; Kind = 'File'; Length = $tkFile.Length; LastWriteUtc = $tkFile.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') })
                        }
                    }
                    else {
                        # Directory target: deleted recursively only if it holds no link.
                        $tkBlocker = Get-ImageTreeDeleteBlocker -Path $tkAbs
                        if ($tkBlocker) { $tkScanBlocked += ($tkRel + ' : ' + $tkBlocker); continue }
                        try { $tkDirItem = Get-Item -LiteralPath $tkAbs -Force -ErrorAction Stop }
                        catch { $tkScanBlocked += ($tkRel + ' : target disappeared during scan: ' + $_.Exception.Message); continue }
                        $tkTargets.Add(@{ Path = $tkAbs; Profile = $tkProfileRedacted; Surface = $tkRel; Kind = 'Directory'; Length = $null; LastWriteUtc = $tkDirItem.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') })
                    }
                }
                # Bounded BrokerPlugin package-prefix surface: only the
                # AC\TokenBroker subtree is a target; the package root,
                # registration and every other package folder stay untouched.
                $tkPkgRoot = Join-Path $tkUsersRoot (Join-Path $tkProfile.Name 'AppData\Local\Packages')
                if (Test-Path -LiteralPath $tkPkgRoot -PathType Container) {
                    try {
                        $tkPkgItem = Get-Item -LiteralPath $tkPkgRoot -Force -ErrorAction Stop
                        if (Test-LinkReparsePoint -Item $tkPkgItem) {
                            $tkScanBlocked += ('AppData\Local\Packages : path component is a reparse point; refusing to traverse through a link')
                        }
                        else {
                            $tkPkgDirs = @(Get-ChildItem -LiteralPath $tkPkgRoot -Force -Directory -ErrorAction Stop | Where-Object { $_.Name -like 'Microsoft.AAD.BrokerPlugin_*' -and (-not (Test-LinkReparsePoint -Item $_)) } | Select-Object -First 17)
                            foreach ($tkPkgDir in $tkPkgDirs) {
                                if ($tkScanBlocked.Count -gt 0) { break }
                                $tkWalk2 = 'missing'
                                $tkCur2 = $tkPkgDir.FullName
                                foreach ($tkPart2 in @('AC', 'TokenBroker')) {
                                    $tkCur2 = Join-Path $tkCur2 $tkPart2
                                    try {
                                        $tkPartItem2 = Get-Item -LiteralPath $tkCur2 -Force -ErrorAction Stop
                                        if ($null -eq $tkPartItem2 -or -not $tkPartItem2.PSIsContainer) { $tkWalk2 = 'unexpected-type'; break }
                                        if (Test-LinkReparsePoint -Item $tkPartItem2) { $tkWalk2 = 'reparse-point'; break }
                                        $tkWalk2 = 'ok'
                                    }
                                    catch { $tkWalk2 = 'missing'; break }
                                }
                                if ($tkWalk2 -eq 'reparse-point') { $tkScanBlocked += ('Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker : path component is a reparse point; refusing to delete through a link'); continue }
                                if ($tkWalk2 -eq 'unexpected-type') { $tkScanBlocked += ('Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker : path component is not a directory'); continue }
                                if ($tkWalk2 -ne 'ok') { continue }
                                $tkAcToken = $tkCur2
                                $tkBlocker = Get-ImageTreeDeleteBlocker -Path $tkAcToken
                                if ($tkBlocker) { $tkScanBlocked += ('Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker : ' + $tkBlocker); continue }
                                try { $tkAcItem = Get-Item -LiteralPath $tkAcToken -Force -ErrorAction Stop }
                                catch { $tkScanBlocked += ('Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker : target disappeared during scan: ' + $_.Exception.Message); continue }
                                $tkTargets.Add(@{ Path = $tkAcToken; Profile = $tkProfileRedacted; Surface = 'AppData\Local\Packages\Microsoft.AAD.BrokerPlugin_*\AC\TokenBroker'; Kind = 'Directory'; Length = $null; LastWriteUtc = $tkAcItem.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') })
                            }
                        }
                    }
                    catch { $tkScanBlocked += ('AppData\Local\Packages : enumeration failed: ' + $_.Exception.Message) }
                }
            }
            if ($tkScanBlocked.Count -gt 0) {
                $script:TokenCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = ''; note = ('Pre-delete scan blocked: ' + ($tkScanBlocked -join ' ')) }
                throw ('Token cache pre-delete scan blocked (' + ($tkScanBlocked -join ' ') + '); refusing to delete what cannot be fully enumerated.')
            }
            if ($tkTargets.Count -eq 0) {
                $script:TokenCacheEvidence = [ordered]@{ result = 'NotApplicable'; targets_applied = 0; snapshot = ''; note = 'No per-user WAM/token-broker cache targets (TokenBroker\Cache *.tbres files, OneAuth/IdentityCache folders or BrokerPlugin AC\TokenBroker subtrees) present (NotApplicable; no write).' }
                Write-StatusLog 'Token cache: no per-user WAM/token-broker cache targets present (NotApplicable; no write).'
            }
            else {
                $tkSnapshotPath = Join-Path $tkEvidenceDir ("token-cache-prestate-" + $runId + ".json")
                $tkSnapshotRecords = New-Object 'System.Collections.Generic.List[object]'
                foreach ($tkTarget in $tkTargets) {
                    $tkSnapshotRecords.Add([ordered]@{ profile = [string]$tkTarget.Profile; surface = [string]$tkTarget.Surface; kind = [string]$tkTarget.Kind; length = $tkTarget.Length; last_write_utc = [string]$tkTarget.LastWriteUtc })
                }
                $utf8NoBomTk = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($tkSnapshotPath, (ConvertTo-Json -InputObject $tkSnapshotRecords.ToArray() -Depth 5), $utf8NoBomTk)
                Write-StatusLog "Token cache snapshot: $($tkSnapshotRecords.Count) record(s) for $($tkTargets.Count) target(s) stored at '$tkSnapshotPath' before any write; token file contents were never opened, read, hashed or copied."
                foreach ($tkTarget in $tkTargets) {
                    try {
                        if ([string]$tkTarget.Kind -eq 'Directory') { Remove-Item -LiteralPath ([string]$tkTarget.Path) -Recurse -Force -ErrorAction Stop }
                        else { Remove-Item -LiteralPath ([string]$tkTarget.Path) -Force -ErrorAction Stop }
                    }
                    catch {
                        $script:TokenCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $tkSnapshotPath; note = ('Delete failed for ' + [string]$tkTarget.Profile + '\' + [string]$tkTarget.Surface + ': ' + $_.Exception.Message) }
                        throw ('Token cache delete failed (' + [string]$tkTarget.Profile + '\' + [string]$tkTarget.Surface + '); refusing to commit.')
                    }
                }
                $tkSurvivors = @()
                foreach ($tkTarget in $tkTargets) {
                    if ([string]$tkTarget.Kind -eq 'Directory') {
                        if (Test-Path -LiteralPath ([string]$tkTarget.Path) -PathType Container) {
                            $tkSurvivors += ([string]$tkTarget.Profile + '\' + [string]$tkTarget.Surface + ' : target survived delete')
                        }
                    }
                    else {
                        if (Test-Path -LiteralPath ([string]$tkTarget.Path) -PathType Leaf) {
                            $tkSurvivors += ([string]$tkTarget.Profile + '\' + [string]$tkTarget.Surface + ' : target survived delete')
                        }
                    }
                }
                if ($tkSurvivors.Count -gt 0) {
                    $script:TokenCacheEvidence = [ordered]@{ result = 'Blocked'; targets_applied = 0; snapshot = $tkSnapshotPath; note = ('Survivor(s) after delete: ' + ($tkSurvivors -join ' ')) }
                    throw ('Token cache readback found survivor(s) (' + ($tkSurvivors -join ' ') + '); refusing to commit.')
                }
                $script:TokenCacheEvidence = [ordered]@{ result = 'AppliedOffline'; targets_applied = $tkTargets.Count; snapshot = $tkSnapshotPath; note = ('Removed ' + $tkTargets.Count + ' per-user WAM/token-broker cache target(s) across ' + @($tkProfiles).Count + ' profile(s); token file contents never opened, read, hashed or copied; machine CloudAPCache, the BrokerPlugin package root and CloudExperienceHost untouched; cached sign-in state is not restorable (caches regenerate and users re-authenticate).') }
                Write-StatusLog ("Token cache: removed " + $tkTargets.Count + " target(s); readback clean. Snapshot: '$tkSnapshotPath'.") -Level Success
            }
        }
        else {
            Write-StatusLog 'Token cache removal skipped: opt-in switch not selected; per-user WAM/token-broker cache surfaces unchanged.'
        }

        # WS1 is the outer stream: each WS2 phase is invoked or truthfully recorded
        # here (Inventoried/Planned/AppliedOffline/StagedFirstBoot/NotApplicable/
        # DeferredBlocked/Blocked); nothing is silently skipped.
        $nestedTaskCount = 0
        $nestedTaskVar = Get-Variable -Name taskInventory -ValueOnly -ErrorAction SilentlyContinue
        if ($null -ne $nestedTaskVar) { $nestedTaskCount = @($nestedTaskVar).Count }
        $nestedProvCount = 0
        $nestedProvVar = Get-Variable -Name provisioningInventory -ValueOnly -ErrorAction SilentlyContinue
        if ($null -ne $nestedProvVar) { $nestedProvCount = @($nestedProvVar).Count }
        $nestedVerifyState = 'ran'
        if ($WhatIfPreference) { $nestedVerifyState = 'whatif' }
        elseif ($SkipVerification) { $nestedVerifyState = 'skipped' }
        $nestedRecoveryOk = $false
        if (-not [string]::IsNullOrEmpty($script:SourceImageFile) -and -not [string]::IsNullOrEmpty($script:SourceSha256)) {
            try { $nestedRecoveryOk = ((Get-ServicerFileHash -Path $script:SourceImageFile) -ceq $script:SourceSha256) } catch { $nestedRecoveryOk = $false }
        }
        $script:SourceRecoveryVerified = $nestedRecoveryOk
        $ws1TaskInv = Get-Variable -Name taskInventory -ValueOnly -ErrorAction SilentlyContinue
        $ws1ProvInv = Get-Variable -Name provisioningInventory -ValueOnly -ErrorAction SilentlyContinue
        $ws1PdProvInv = Get-Variable -Name programDataProvisioningInventory -ValueOnly -ErrorAction SilentlyContinue
        $ws1TokenInv = Get-Variable -Name tokenBrokerInventory -ValueOnly -ErrorAction SilentlyContinue
        $ws1EventInv = Get-Variable -Name eventLogInventory -ValueOnly -ErrorAction SilentlyContinue
        $ws1SubKeyReader = {
            param($HiveName, $KeyPath, $MaximumSubKeys)
            Get-OfflineRegistrySubKeySnapshot -HiveName $HiveName -KeyPath $KeyPath -MaximumSubKeys $MaximumSubKeys
        }
        $script:ImageShapeClassification = Get-OfflineImageShapeClassification `
            -EnrollmentInventory @($enrollmentInventory) `
            -ScheduledTaskInventory $(if ($null -ne $ws1TaskInv) { @($ws1TaskInv) } else { @() }) `
            -ProvisioningPackageInventory $(if ($null -ne $ws1ProvInv) { @($ws1ProvInv) } else { @() }) `
            -ProgramDataProvisioningInventory $(if ($null -ne $ws1PdProvInv) { @($ws1PdProvInv) } else { @() }) `
            -TokenBrokerInventory $(if ($null -ne $ws1TokenInv) { @($ws1TokenInv) } else { @() }) `
            -EventLogInventory $(if ($null -ne $ws1EventInv) { @($ws1EventInv) } else { @() }) `
            -SoftwareHiveName $script:SoftwareHiveName `
            -SystemHiveName $script:SystemHiveName `
            -ControlSet $controlSet `
            -SubKeyReader $ws1SubKeyReader
        Write-StatusLog ("Image shape classification: " + ($script:ImageShapeClassification | ConvertTo-Json -Compress -Depth 5))
        $nestedContext = [ordered]@{
            MountDir                       = [string]$script:MountDirPath
            WhatIf                         = [bool]$WhatIfPreference
            Discard                        = [bool]$Discard
            OfflineRecoverySourceAvailable = $nestedRecoveryOk
            StageRequested                 = [bool]$StageFirstBootPayload
            NvramMode                   = [string]$NvramMode
            VerifyState                 = $nestedVerifyState
            VerifyPassed                = [int]$script:VerifyPassed
            VerifyFailed                = [int]$script:VerifyFailed
            EvidenceRows                = $script:EvidenceRows
            AdditionalVerifyValues      = @(
                # SYSTEM and page-visibility writes are recorded outside EvidenceRows.
                @($script:RemoteManagementServicesEvidence) + @($script:MdmPlatformServicesEvidence) |
                    Where-Object { $_ -and $_.result -in @('AppliedOffline', 'NoChange', 'WriteAttempted') } |
                    ForEach-Object { @{ Hive = 'SYSTEM'; Path = [string]$_.path; Name = 'Start'; Type = 'REG_DWORD'; Data = 4 } }
                if ($null -ne $script:WpbtEvidence -and $null -ne $script:WpbtEvidence.Desired) {
                    @{ Hive = 'SYSTEM'; Path = [string]$script:WpbtEvidence.Path; Name = [string]$script:WpbtEvidence.Name; Type = 'REG_DWORD'; Data = $script:WpbtEvidence.Desired }
                }
                if ($null -ne $script:WorkplacePageHideEvidence -and $script:WorkplacePageHideEvidence.ContainsKey('path')) {
                    @{ Hive = 'SOFTWARE'; Path = [string]$script:WorkplacePageHideEvidence.path; Name = 'SettingsPageVisibility'; Type = 'REG_SZ'; Data = [string]$script:WorkplacePageHideEvidence.value }
                }
            )
            EnrollmentInventoryCount    = @($enrollmentInventory).Count
            AutopilotInventoryCount     = @($autopilotInventory).Count
            CertificateInventoryCount   = @($certificateInventory).Count
            ScheduledTaskInventoryCount = $nestedTaskCount
            ProvisioningPackageCount    = $nestedProvCount
            RunId                       = $runId
            DeviceJoinTaskResult        = $script:DeviceJoinTaskResult
            EgressResults               = @($script:EgressResults)
            EgressPrestatePath          = $script:EgressPrestatePath
            WorkplacePageHideEvidence   = $script:WorkplacePageHideEvidence
        }
        Invoke-Ws1NestedWs2Phases -Context $nestedContext -PhaseSink $script:NestedWs2Phases

        Dismount-OfflineHive -HiveName $script:SoftwareHiveName -Confirm:$false
        $script:SoftwareHiveLoaded = $false
        Dismount-OfflineHive -HiveName $script:SystemHiveName -Confirm:$false
        $script:SystemHiveLoaded = $false
    }

    # --- Unmount: Commit or Discard ---
    if ($script:Mounted) {
        $doCommit = (-not $Discard) -and (-not $WhatIfPreference)
        if ($doCommit) {
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'IntentRecorded' -Intended 'Committed' -Resources @($ImageFile) -Required
            $script:CommitAttempted = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'ExecutionStarted' -Resources @($ImageFile)
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Commit', '/CheckIntegrity') -Description 'DISM /Unmount-Image /Commit'
            $script:Committed = $true
            $script:CommitAttempted = $false
            $script:Mounted = $false
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'CommitImage' -RecordType 'OutcomeObserved' -Observed 'Committed' -Resources @($ImageFile)
            Write-StatusLog 'Changes committed to WIM.' -Level Success
        }
        else {
            $reason = if ($WhatIfPreference) { 'WhatIf' } else { '-Discard' }
            Write-StatusLog "Unmount reason: $reason (no commit in this path)." -Level Verbose
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'IntentRecorded' -Intended 'Discarded' -Resources @($script:MountDirPath)
            $script:DiscardAttempted = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'ExecutionStarted' -Resources @($script:MountDirPath)
            Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard'
            $script:Mounted = $false
            $script:DiscardAttempted = $false
            $script:DiscardCompleted = $true
            Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage' -RecordType 'OutcomeObserved' -Observed 'Discarded'
            Write-StatusLog 'DISM reported successful discard; verify the WIM before use.' -Level Success
        }
    }

    # --- Nested WS2 Rollback phase: recorded once commit/discard is known ---
    if ($script:Committed) {
        Add-Ws1NestedPhaseRecord -Sink $script:NestedWs2Phases -Phase 'Rollback' -Result 'NotApplicable' -Reason 'commit path taken; image recovery = restore the verified .bak/working copy, no in-image rollback pending' -Evidence ([ordered]@{ committed = $true })
    }
    elseif ($script:DiscardCompleted) {
        Add-Ws1NestedPhaseRecord -Sink $script:NestedWs2Phases -Phase 'Rollback' -Result 'AppliedOffline' -Reason 'operator-chosen discard removed every in-image change from this run' -Evidence ([ordered]@{ discarded = $true })
    }
    else {
        Add-Ws1NestedPhaseRecord -Sink $script:NestedWs2Phases -Phase 'Rollback' -Result 'Blocked' -Reason 'run ended before commit or discard completed; mount state recorded by cleanup diagnostics' -Evidence ([ordered]@{ committed = [bool]$script:Committed; discard_completed = [bool]$script:DiscardCompleted })
    }

    # Verify DISM no longer lists this mount before removing its directory.
    # If the query fails or the path remains listed, preserve the directory for
    # manual recovery instead of treating an unmount exit code as sufficient.
    if (-not $script:Mounted -and ($script:Committed -or $Discard)) {
        try {
            $mountedInfo = Get-DismMountedImageInfoText
        }
        catch {
            $script:MountResidueDetected = $true
            throw "Could not verify DISM mount state after unmount: $($_.Exception.Message) Mount state is uncertain; preserving '$($script:MountDirPath)' for manual inspection."
        }
        if ($mountedInfo.IndexOf($script:MountDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $script:MountResidueDetected = $true
            throw "DISM still lists mount path '$($script:MountDirPath)' after unmount. Preserving it for manual recovery."
        }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'UnmountImage' -RecordType 'PostconditionVerified' -Observed 'MountReleased' -Resources @($script:MountDirPath)
        Write-StatusLog 'DISM /Get-MountedImageInfo confirms the servicing mount is no longer listed.' -Level Success
    }

    # Remove only an empty directory created by this script, after DISM confirms
    # it is no longer mounted.
    if ($script:MountDirCreatedByScript -and -not $script:MountResidueDetected -and (Test-Path -LiteralPath $script:MountDirPath)) {
        [System.IO.Directory]::Delete($script:MountDirPath, $false)
        Write-StatusLog "Removed temporary mount directory '$($script:MountDirPath)'."
    }

    # --- Final image hash (Part 11 step 9): report for every completed transaction ---
    if (-not $WhatIfPreference) {
        try {
            $script:FinalImageSha256 = (Get-ServicerFileHash -Path $ImageFile)
            Write-StatusLog "Final image SHA-256: $($script:FinalImageSha256)"
        }
        catch {
            Write-StatusLog "Could not compute final image SHA-256: $($_.Exception.Message)" -Level Warning
        }
    }

    if ($script:Committed -or $script:DiscardCompleted) {
        $disposition = if ($script:Committed) { 'Committed' } else { 'Discarded' }
        Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'Transaction' -RecordType 'OutcomeCommitted' -Observed $disposition -Resources @([string]$script:FinalImageSha256)
    }

    # --- Opt-in compressed export (spec section 3 step 12): after a successful
    # commit, export the serviced image to a sibling *-compressed.wim with
    # /Compress:Max /CheckIntegrity and report its SHA-256 and size. Additive
    # only: the committed image is never modified; an existing destination is
    # refused (never overwritten); a failed export leaves the committed copy
    # intact. Default off (disk-cost opt-in); -WhatIf discloses the plan above.
    if ($ExportCompressedCopy -and -not $WhatIfPreference) {
        if (-not $script:Committed) {
            Write-StatusLog 'Compressed export skipped: no committed image in this run (commit path required).' -Level Warning
        }
        else {
            $exportBase = [System.IO.Path]::GetFileNameWithoutExtension($ImageFile)
            $exportDir = Split-Path -Parent $ImageFile
            $exportPath = Join-Path $exportDir ($exportBase + '-compressed.wim')
            if (Test-Path -LiteralPath $exportPath -PathType Leaf) {
                Write-StatusLog "Compressed export refused: destination '$exportPath' already exists; never overwriting an existing file." -Level Warning
            }
            else {
                try {
                    Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Export-Image', "/SourceImageFile:`"$ImageFile`"", "/SourceIndex:$resolvedIndex", "/DestinationImageFile:`"$exportPath`"", '/Compress:Max', '/CheckIntegrity') -Description 'DISM /Export-Image /Compress:Max /CheckIntegrity (opt-in compressed copy)'
                    $exportSha = Get-ServicerFileHash -Path $exportPath
                    $exportSize = (Get-Item -LiteralPath $exportPath).Length
                    Write-StatusLog "Compressed copy exported: '$exportPath' ($exportSize bytes); SHA-256: $exportSha" -Level Success
                }
                catch {
                    Write-StatusLog "Compressed export failed (the committed image is unaffected): $($_.Exception.Message)" -Level Warning
                }
            }
        }
    }

    $elapsed = (Get-Date) - $script:StartTime
    Write-StatusLog "Done in $($elapsed.ToString()) — writes: $($script:WriteSuccess) ok / $($script:WriteFailed) failed; verification: $($script:VerifyPassed) passed / $($script:VerifyFailed) failed; committed: $($script:Committed)." -Level Success
    $script:OperationCompleted = $true
    $script:ExitCode = 0
}
catch {
    $script:ExitCode = 1
    Write-StatusLog "FAILED: $($_.Exception.Message)" -Level Error
    Write-StatusLog "Failure at: $($_.InvocationInfo.ScriptLineNumber) in $($_.InvocationInfo.ScriptName)" -Level Error
    # Full stack for troubleshooting (verbose log).
    if (-not [string]::IsNullOrEmpty($_.ScriptStackTrace)) { Write-StatusLog $_.ScriptStackTrace -Level Verbose }
}
finally {
    # Best-effort cleanup. Never throw from finally (would mask the original error).
    try {
        if ($script:SystemHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading SYSTEM hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing -Confirm:$false; $script:SystemHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SYSTEM hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:SoftwareHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading SOFTWARE hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing -Confirm:$false; $script:SoftwareHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (SOFTWARE hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:DefaultUserHiveLoaded) {
            Write-StatusLog 'Cleanup: unloading Default-User hive ...' -Level Warning
            try { Dismount-OfflineHive -HiveName $script:DefaultUserHiveName -AllowMissing -Confirm:$false; $script:DefaultUserHiveLoaded = $false } catch { $script:ExitCode = 1; Write-StatusLog "Cleanup warning (Default-User hive): $($_.Exception.Message)" -Level Warning }
        }
        if ($script:Mounted -and -not $script:MountResidueDetected -and -not $script:CommitAttempted -and -not $script:DiscardAttempted -and -not ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded) -and -not $script:DefaultUserHiveLoaded) {
            Write-StatusLog 'Cleanup: image still mounted after failure — attempting DISCARD unmount (never commit partial work) ...' -Level Warning
            try {
                Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'IntentRecorded' -Intended 'Discarded' -Resources @($script:MountDirPath)
                $script:DiscardAttempted = $true
                Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'ExecutionStarted' -Resources @($script:MountDirPath)
                Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList @('/Unmount-Image', "/MountDir:`"$($script:MountDirPath)`"", '/Discard') -Description 'DISM /Unmount-Image /Discard (cleanup)'
                $script:Mounted = $false
                $script:DiscardAttempted = $false
                $script:DiscardCompleted = $true
                Add-ServicingJournalRecord -Journal $script:ServicingJournal -Operation 'DiscardImage (cleanup)' -RecordType 'OutcomeObserved' -Observed 'Discarded'
                Write-StatusLog 'Cleanup discard succeeded.' -Level Success
            }
            catch {
                $script:ExitCode = 1
                Write-StatusLog "Cleanup warning: discard unmount failed: $($_.Exception.Message)" -Level Warning
                Write-StatusLog 'Manual recovery: close handles, inspect DISM /Get-MountedImageInfo and follow DISM guidance for this specific mount. Do not delete it or run global cleanup blindly.' -Level Warning
            }
        }
        if ($script:Mounted -and ($script:SystemHiveLoaded -or $script:SoftwareHiveLoaded -or $script:DefaultUserHiveLoaded)) {
            $script:ExitCode = 1
            Write-StatusLog 'Cleanup: hive remains loaded; leaving image mounted for manual recovery.' -Level Warning
        }
        if ($script:CommitAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "DISM commit failed or was interrupted; image state is uncertain. Leaving the mount for manual inspection: '$($script:MountDirPath)'. Restore the WIM backup if needed." -Level Warning
        }
        if ($script:DiscardAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "DISM discard failed or was interrupted; mount state is uncertain. Do not retry blindly; inspect '$($script:MountDirPath)' and restore a known-good WIM if needed." -Level Warning
        }
        if ($script:MountAttempted) {
            $script:ExitCode = 1
            Write-StatusLog "Mount failed or was interrupted; DISM state is uncertain. Inspect DISM /Get-MountedImageInfo before removing '$($script:MountDirPath)'." -Level Warning
        }
        if (-not [string]::IsNullOrEmpty($script:MountDirPath) -and $script:MountDirCreatedByScript -and -not $script:MountResidueDetected -and -not $script:Mounted -and -not $script:MountAttempted) {
            if (Test-Path -LiteralPath $script:MountDirPath) {
                try {
                    [System.IO.Directory]::Delete($script:MountDirPath, $false)
                    Write-StatusLog 'Cleanup: removed temporary mount directory.'
                }
                catch {
                    Write-StatusLog "Cleanup warning: could not remove mount dir '$($script:MountDirPath)': $($_.Exception.Message)" -Level Warning
                }
            }
        }

        if (-not $WhatIfPreference -and $script:NestedWs2PhaseResults.Count -eq 0) {
            $discardCompleted = [bool]$script:DiscardCompleted
            $expectedVerificationCount = $script:CatalogueSelectedCount
            if ($EnableUnverifiedWpbtValue) { $expectedVerificationCount++ }
            $sourceRecoveryVerified = $false
            if ($null -ne $script:SourceRecoveryVerified) {
                $sourceRecoveryVerified = [bool]$script:SourceRecoveryVerified
            }
            elseif (-not [string]::IsNullOrEmpty($script:SourceImageFile) -and -not [string]::IsNullOrEmpty($script:SourceSha256)) {
                try { $sourceRecoveryVerified = ((Get-ServicerFileHash -Path $script:SourceImageFile) -ceq $script:SourceSha256) } catch { $sourceRecoveryVerified = $false }
            }
            $phaseResults = Get-OfflineNestedWs2PhaseResults -RunCompleted ([bool]$script:OperationCompleted) `
                -Committed ([bool]$script:Committed) -Discarded $discardCompleted `
                -VerificationEnabled ([bool](-not $SkipVerification)) `
                -VerificationPassed ([bool]($script:OperationCompleted -and $script:VerifyFailed -eq 0 -and $script:VerifyPassed -ge $expectedVerificationCount)) `
                -SourceHashRecorded ([bool](-not [string]::IsNullOrEmpty($script:SourceSha256))) `
                -WorkingCopyHashVerified ([bool]$script:WorkingCopyHashVerified) `
                -HivesUnloaded ([bool](-not $script:SystemHiveLoaded -and -not $script:SoftwareHiveLoaded -and -not $script:DefaultUserHiveLoaded)) `
                -MountClean ([bool](-not $script:Mounted -and -not $script:MountResidueDetected)) `
                -RecoverySourceAvailable ([bool]$sourceRecoveryVerified) `
                -ReductionAttempted ([bool](@($script:EvidenceRows | Where-Object { $_.CatalogueId -in @('W1-0080', 'W1-0081', 'W1-0146', 'W1-0157') }).Count -gt 0)) `
                -ValuesSelected ([bool]($script:CatalogueSelectedCount -gt 0 -or $EnableUnverifiedWpbtValue))
            foreach ($phaseResult in $phaseResults) {
                $null = $script:NestedWs2PhaseResults.Add($phaseResult)
                Write-StatusLog ("Nested WS2 offline phase: " + ($phaseResult | ConvertTo-Json -Compress -Depth 4))
            }
        }

        # --- Evidence manifest emission (Part 11 step 9) ---
        # Best-effort, non-throwing. Runs on every exit path (success or failure)
        # so the operator always gets a manifest when -EvidenceManifestPath was set.
        # Gated away from WhatIf (no writes) and from any path where the file was
        # not reserved. Only one write is ever attempted.
        if ($null -ne $script:ManifestPathResolved -and -not $script:EvidenceManifestWritten) {
            try {
                $catPath = $null; $catHash = $null; $catSchema = $null
                if ($null -ne $script:CatalogueSnapshot) {
                    $catPath = $script:CatalogueSnapshot.Path
                    $catHash = $script:CatalogueSnapshot.Sha256
                    $catSchema = $script:CatalogueSnapshot.SchemaVersion
                }
                $dismVer = '<unknown>'
                try { $dismVer = (Get-Item $script:DismExe).VersionInfo.FileVersion } catch { }
                $scriptHash = '<unknown>'
                try { $scriptHash = (Get-ServicerFileHash -Path $PSCommandPath) } catch { }
                $refSha = if ([string]::IsNullOrEmpty($ReferenceSha256)) { $null } else { $ReferenceSha256.ToUpperInvariant() }
                $operation = if ($script:ExitCode -ne 0) { 'interrupted' }
                             elseif ($WhatIfPreference) { 'whatif' }
                             elseif ($script:Committed) { 'commit' }
                             elseif ($Discard) { 'discard' }
                             else { 'unknown' }

                # Computed before the envelope so the array literal stays a plain list of
                # strings: an inline subexpression between array elements is easy to get
                # wrong and harder to review than a named variable.
                $unverifiedIds = @($script:CatalogueUnverifiedRows | ForEach-Object { $_.Id })
                $classRegPath = $null
                $classRegHash = $null
                $classRegSchema = $null
                $classRegRows = $null
                # Spec section 7 step 11 / G7: the manifest also carries the coverage
                # record's location and hash (null-safe like class_registry_*; a
                # missing state/COVERAGE.json records null, never a stale digest).
                $coveragePathWs1 = $null
                $coverageHashWs1 = $null
                $coverageFileWs1 = Join-Path $PSScriptRoot 'state\COVERAGE.json'
                if (Test-Path -LiteralPath $coverageFileWs1 -PathType Leaf) {
                    $coveragePathWs1 = $coverageFileWs1
                    $coverageHashWs1 = Get-Sha256FileHex -Path $coverageFileWs1
                }
                $firmwareCatPathWs1 = $null
                $firmwareCatHashWs1 = $null
                $firmwareCatFileWs1 = Join-Path $PSScriptRoot 'catalog\firmware.json'
                if (Test-Path -LiteralPath $firmwareCatFileWs1 -PathType Leaf) {
                    $firmwareCatPathWs1 = $firmwareCatFileWs1
                    $firmwareCatHashWs1 = Get-Sha256FileHex -Path $firmwareCatFileWs1
                }
                if ($null -ne $script:ClassRegistrySnapshot) {
                    $classRegPath = $script:ClassRegistrySnapshot.Path
                    $classRegHash = $script:ClassRegistrySnapshot.Sha256
                    $classRegSchema = $script:ClassRegistrySnapshot.SchemaVersion
                    $classRegRows = $script:ClassRegistrySnapshot.RowCount
                }
                $unverifiedLimitation = if ($unverifiedIds.Count -gt 0) {
                    'Catalogue rows applied with an UNVERIFIED evidence label: ' + ($unverifiedIds -join ', ')
                }
                else {
                    'No catalogue row with an UNVERIFIED evidence label was applied.'
                }
                $run = [ordered]@{
                    schema                    = 'ws1-evidence-manifest/1'
                    run_id                    = $runId
                    script_version            = $Script:Version
                    script_path               = $PSCommandPath
                    script_sha256             = $scriptHash
                    started_utc               = $script:StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    finished_utc              = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    source_image_file         = $script:SourceImageFile
                    image_file                = $ImageFile
                    image_index               = $resolvedIndex
                    source_sha256             = $script:SourceSha256
                    transaction_journal       = if ($script:ServicingJournal) { $script:ServicingJournal['Path'] } else { $null }
                    reference_sha256          = $refSha
                    reference_hash_status     = if ($null -eq $refSha) { 'no reference hash' } else { 'operator-supplied-reference' }
                    source_authenticity_claim = if ($null -eq $refSha) { 'none (no reference hash supplied)' } elseif ($script:SourceSha256 -and ($script:SourceSha256.ToUpperInvariant() -eq $refSha)) { 'matches operator-supplied reference only (not vendor-authenticated unless sourced from vendor)' } else { 'mismatch or unverified against reference' }
                    powershell_version        = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
                    os_version                = [System.Environment]::OSVersion.VersionString
                    dism_path                 = $script:DismExe
                    dism_version              = $dismVer
                    catalogue_path            = $catPath
                    catalogue_sha256          = $catHash
                    catalogue_schema_version  = $catSchema
                    class_registry_path        = $classRegPath
                    class_registry_sha256      = $classRegHash
                    class_registry_schema      = $classRegSchema
                    class_registry_rows        = $classRegRows
                    coverage_path              = $coveragePathWs1
                    coverage_sha256            = $coverageHashWs1
                    firmware_catalogue_path    = $firmwareCatPathWs1
                    firmware_catalogue_sha256  = $firmwareCatHashWs1
                    settings_total            = $script:EvidenceRows.Count
                    catalogue_unverified_rows = $unverifiedIds
                    catalogue_unverified_detail = @($script:CatalogueUnverifiedRows)
                    catalogue_rows_requiring_runtime_validation = $script:CatalogueRowsWithRuntimeGate
                    catalogue_rows_requiring_before_first_boot = $script:CatalogueRowsRequiringBeforeFirstBoot
                    nested_ws2_phases               = @($script:NestedWs2Phases)
                    device_join_task                = $script:DeviceJoinTaskResult
                    egress_block_rules              = @($script:EgressResults)
                    egress_block_prestate           = $script:EgressPrestatePath
                    workplace_page_hide             = $script:WorkplacePageHideEvidence
                    image_shape                     = $script:ImageShapeClassification
                    target_metadata                 = $script:TargetMetadata
                    default_user_profile             = $script:DefaultUserProfileSummary
                    writes_ok                 = $script:WriteSuccess
                    writes_failed             = $script:WriteFailed
                    verify_pass               = $script:VerifyPassed
                    verify_fail               = $script:VerifyFailed
                    verification_enabled      = (-not $SkipVerification)
                    operation                 = $operation
                    final_image_sha256       = $script:FinalImageSha256
                    exit_code                 = $script:ExitCode
                    limitations               = @(
                        'WPBT DisableWpbtExecution value present only; WPBT suppression UNVERIFIED/readback!=behavior',
                        'MDM/Entra controls are local policy and do not guarantee enrollment prevention',
                        'Manifest records bytes written, not runtime/boot/firmware behavior (R7 human gate)'
                        $unverifiedLimitation
                    )
                }
                Write-EvidenceManifest -ManifestPath $script:ManifestPathResolved -Run $run -Confirm:$false
                $script:EvidenceManifestWritten = $true
                Write-StatusLog "Evidence manifest written: $($script:ManifestPathResolved)." -Level Success
            }
            catch {
                $imageState = if ($script:Committed) { 'the image WAS committed' } else { 'the image was not committed' }
                Write-StatusLog "Cleanup warning: evidence manifest could not be written ($imageState): $($_.Exception.Message)" -Level Error
                if ($script:ExitCode -eq 0) { $script:ExitCode = 1 }
            }
        }
    }
    catch {
        $script:ExitCode = 1
        Write-StatusLog "Cleanup warning: $($_.Exception.Message)" -Level Warning
    }
}
}

if ($MyInvocation.InvocationName -ne '.') { exit $script:ExitCode }
