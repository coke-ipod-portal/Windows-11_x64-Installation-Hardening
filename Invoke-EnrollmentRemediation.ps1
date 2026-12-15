<#
PSScriptInfo
.VERSION 0.1.0
.AUTHOR Arena defensive-engineering agent
.TAGS ws2, offline-image, enrollment, hardening
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.PRIVATEDATA
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    Compatibility entry point for WS2 against an already-mounted Windows image.
.DESCRIPTION
    This shim forwards only to WIM-Servicer-0.1.0.ps1 and requires -ImageRoot.
    Live-endpoint inventory and remediation are intentionally not exposed here.
    Offline WS2 inventories mounted-image files and hives, plans only image-applicable
    configuration, writes only the sourced re-enrollment-reduction policy rows after
    explicit authorization, and refuses artifact deletion.

    Dot-sourcing the shim exposes canonical definitions only and starts no operation.
.EXAMPLE
    .\Invoke-EnrollmentRemediation.ps1 -ImageRoot C:\mount\whim -Phase Inventory -WhatIf
.EXAMPLE
    .\Invoke-EnrollmentRemediation.ps1 -ImageRoot C:\mount\whim -Phase Apply -AuthorizeOfflineApply -AuthorizeOfflinePolicyWrite -Confirm
.NOTES
    Windows PowerShell 5.1 Desktop x64 is required for the target runtime. This shim
    does not establish runtime effectiveness. Live join state, tenant state, tokens,
    running services, and current-user state cannot be inferred from an offline image.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, HelpMessage = 'Root of an already-mounted Windows image; live OS roots are refused.')]
    [ValidateNotNullOrEmpty()]
    [string] $ImageRoot,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Inventory', 'Plan', 'Apply', 'Verify', 'Rollback')]
    [string] $Phase = 'Inventory',

    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [string] $OutputDirectory,
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [string] $PlanPath,
    [Parameter(Mandatory = $false)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string] $PlanHash,
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [string] $LogPath,
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [string] $SystemHiveName,
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [string] $SoftwareHiveName,
    [Parameter(Mandatory = $false)] [switch] $SkipCertificateInventory,
    [Parameter(Mandatory = $false)] [switch] $OfflineRecoverySourceAvailable,
    [Parameter(Mandatory = $false)] [switch] $RiskGateOverride,
    [Parameter(Mandatory = $false)]
    [ValidateSet('AuthorizedIRPlan', 'DisposableLab', 'OtherDocumentedReason')]
    [string] $RiskGateOverrideReason,
    [Parameter(Mandatory = $false)] [switch] $AuthorizeOfflineApply,
    [Parameter(Mandatory = $false)] [switch] $AuthorizeOfflinePolicyWrite
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$product = Join-Path $PSScriptRoot 'WIM-Servicer-0.1.0.ps1'
if (-not (Test-Path -LiteralPath $product -PathType Leaf)) {
    throw "Canonical WIM/WS2 script not found: $product"
}
if ($MyInvocation.InvocationName -eq '.') {
    . $product
    return
}
$forward = @{}
foreach ($key in $PSBoundParameters.Keys) {
    $forward[$key] = $PSBoundParameters[$key]
}
& $product @forward
if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }
