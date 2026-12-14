<#
PSScriptInfo
.VERSION 0.1.0
.AUTHOR Arena defensive-engineering agent (research-backed PoC)
.TAGS ws2, enrollment, remediation, entra, mdm, incident-response
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.PRIVATEDATA
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    Compatibility entry point for the canonical WS2 implementation in WIM-Servicer-0.1.0.ps1.

.DESCRIPTION
    This shim forwards live parameters to the single production script. It contains no
    inventory, policy, removal, rollback or native logic. Dot-sourcing loads definitions only.

    Phases (separate switches; later phases refuse to run without the earlier artifact):
      Inventory (default, read-only) - enumerate enrollment artifacts with hashes.
      Plan     (read-only)           - build an action plan from inventory + selection.
      Apply                           - remove selected, linked artifacts (gated + backed up).
      Verify                         - re-run inventory; report removed/retained/skipped.
      Rollback                       - re-import backups produced by Apply.

    Safety:
      * -WhatIf performs no log, manifest, or system writes; only a plan goes to stdout.
      * -Force is rejected (backups are never overwritten; removal is gated by plan + hash).
      * Every removal is backed up first; a failed backup aborts that action (never
        'removed' without a verified backup).
      * ConfirmImpact is High; Apply requires explicit confirmation / -Confirm.
      * Inventory redacts UPN/tenant/device identifiers by default. Pass
        -IncludeIncidentIdentifiers only when writing to operator-controlled evidence storage.

    NOT a complete APT response. Real IR must run under an authorized plan with forensic
    preservation BEFORE cleanup. See README and the console banner.

.EXAMPLE
    .\Invoke-EnrollmentRemediation.ps1 -Phase Inventory -OutputDirectory C:\evidence
.EXAMPLE
    .\Invoke-EnrollmentRemediation.ps1 -Phase Inventory -WhatIf
.EXAMPLE
    .\Invoke-EnrollmentRemediation.ps1 -Phase Apply -PlanPath C:\evidence\plan.json -PlanHash <sha256> -Confirm
.NOTES
    Windows PowerShell 5.1 Desktop x64 on Windows, elevated. Registry/cert/task reads are
    read-only during Inventory. Apply writes only to live local state for selected artifacts
    and to the operator-supplied evidence directory. Local sandbox facts (this script cannot
    be exercised here) are recorded in state/ and the README; runtime behavior is UNVERIFIED
    pending a Windows host / lab tenant the operator controls.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false, HelpMessage = 'Phase to run.')]
    [ValidateSet('Inventory', 'Plan', 'Apply', 'ReEnrollmentReduction', 'Verify', 'Rollback')]
    [string] $Phase = 'Inventory',

    [Parameter(Mandatory = $false, HelpMessage = 'Directory for evidence, reports, and backups.')]
    [ValidateNotNullOrEmpty()]
    [string] $OutputDirectory,

    [Parameter(Mandatory = $false, HelpMessage = 'Path to a Plan JSON produced by -Phase Plan (required for Apply/Verify/Rollback).')]
    [ValidateNotNullOrEmpty()]
    [string] $PlanPath,

    [Parameter(Mandatory = $false, HelpMessage = 'SHA-256 of the plan file; required to authorize Apply.')]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string] $PlanHash,

    [Parameter(Mandatory = $false, HelpMessage = 'Acknowledge that a break-glass local administrator is available before Apply; does not collect account credentials.')]
    [switch] $BreakGlassLocalAdminAvailable,

    [Parameter(Mandatory = $false, HelpMessage = 'Acknowledge that the BitLocker recovery key is available before Apply; never supply the key itself.')]
    [switch] $BitLockerRecoveryKeyAvailable,

    [Parameter(Mandatory = $false, HelpMessage = 'Explicitly override missing risk-gate prerequisites; requires a categorized reason and is recorded in local evidence.')]
    [switch] $RiskGateOverride,

    [Parameter(Mandatory = $false, HelpMessage = 'Non-sensitive reason category recorded for an explicit risk-gate override.')]
    [ValidateSet('AuthorizedIRPlan', 'DisposableLab', 'OtherDocumentedReason')]
    [string] $RiskGateOverrideReason,

    [Parameter(Mandatory = $false, HelpMessage = 'Operator-selected enrollment identifiers (GUIDs / UPNs). Optional narrowing hint; never widens scope.')]
    [ValidateNotNullOrEmpty()]
    [string[]] $Selection,

    [Parameter(Mandatory = $false, HelpMessage = 'Path to an Inventory JSON produced by -Phase Inventory (for Plan/Verify when not re-inventorying).')]
    [ValidateNotNullOrEmpty()]
    [string] $InventoryPath,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip certificate-store inventory (name/issuer metadata only).')]
    [switch] $SkipCertificateInventory,

    [Parameter(Mandatory = $false, HelpMessage = 'Skip event-log export (channel inventory only).')]
    [switch] $SkipEventLogExport,

    [Parameter()] [switch] $ExportEventLogs,
    [Parameter()] [switch] $AuthorizeLiveApply,
    [Parameter()] [switch] $AuthorizeLivePolicyWrite,
    [Parameter()] [switch] $AuthorizeLiveRollback,

    [Parameter(Mandatory = $false, HelpMessage = 'Retain raw UPN / tenant / device identifiers in inventory output. Only for operator-controlled evidence storage; shareable artifacts must use the default redaction.')]
    [switch] $IncludeIncidentIdentifiers,

    [Parameter(Mandatory = $false, HelpMessage = 'Optional log file path (auto-derived from OutputDirectory when omitted).')]
    [ValidateNotNullOrEmpty()]
    [string] $LogPath,

    # Explicit WS1-parameter rejection surface: passing any of these produces a clear refusal
    # instead of a raw parameter-binding error. WS2 is a live-endpoint tool, not a WIM servicer.
    [Parameter()] [string] $ImageFile,
    [Parameter()] [int] $Index,
    [Parameter()] [string] $MountDir,
    [Parameter()] [string] $ScratchDir,
    [Parameter()] [switch] $Backup,
    [Parameter()] [switch] $Discard,
    [Parameter()] [switch] $SkipEdge,
    [Parameter()] [switch] $SkipWindowsAI,
    [Parameter()] [switch] $SkipPrivacy,
    [Parameter()] [switch] $SkipAntiMDM,
    [Parameter()] [switch] $SkipHardening,
    [Parameter()] [switch] $SkipWindowsUpdate,
    [Parameter()] [switch] $SkipStoreAutoUpdate,
    [Parameter()] [int] $AllowTelemetryValue,
    [Parameter()] [int] $DODownloadMode,
    [Parameter()] [int] $DeferFeatureDays,
    [Parameter()] [int] $DeferQualityDays,
    [Parameter()] [string] $TargetReleaseVersionInfo,
    [Parameter()] [switch] $SkipVerification,
    [Parameter()] [switch] $EnableUnverifiedWpbtValue,
    [Parameter()] [switch] $EnableUnverifiedWorkplaceJoinValue,
    [Parameter()] [switch] $EnableUnsourcedCatalogueRows,
    [Parameter()] [switch] $EnableStoreAutoUpdateRestriction,
    [Parameter()] [string] $WorkingCopyPath,
    [Parameter()] [string] $ReferenceSha256,
    [Parameter()] [string] $EvidenceManifestPath,

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten; Apply is gated by plan + hash.')]
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Compatibility forwarding only; all production logic is in WIM-Servicer-0.1.0.ps1.
$product = Join-Path $PSScriptRoot 'WIM-Servicer-0.1.0.ps1'
if (-not (Test-Path -LiteralPath $product -PathType Leaf)) { throw "Canonical WIM/WS2 script not found: $product" }
if ($MyInvocation.InvocationName -eq '.') {
    . $product
    return
}
$ws1 = @('ImageFile','Index','MountDir','ScratchDir','Backup','Discard','SkipEdge','SkipWindowsAI','SkipPrivacy','SkipAntiMDM','SkipHardening','SkipWindowsUpdate','SkipStoreAutoUpdate','AllowTelemetryValue','DODownloadMode','DeferFeatureDays','DeferQualityDays','TargetReleaseVersionInfo','SkipVerification','EnableUnverifiedWpbtValue','EnableUnverifiedWorkplaceJoinValue','EnableUnsourcedCatalogueRows','EnableStoreAutoUpdateRestriction','WorkingCopyPath','ReferenceSha256','EvidenceManifestPath')
foreach ($key in $ws1) {
    if ($PSBoundParameters.ContainsKey($key)) { throw "WS2 refuses WS1 parameter '-$key'. Use WIM-Servicer-0.1.0.ps1 for offline image servicing." }
}
if ($Force) { throw '-Force is no longer supported: backups are never overwritten. Apply is authorized by -PlanPath plus -PlanHash.' }
$forward = @{}
foreach ($key in $PSBoundParameters.Keys) { if ($key -notin @('Force') -and $key -notin $ws1) { $forward[$key] = $PSBoundParameters[$key] } }
if (-not $forward.ContainsKey('Phase')) { $forward['Phase'] = $Phase }
$global:LASTEXITCODE = 0
& $product @forward
if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }
