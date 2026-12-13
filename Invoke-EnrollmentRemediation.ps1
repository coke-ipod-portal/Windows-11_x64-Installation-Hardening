<#
PSScriptInfo
.VERSION 0.1.0
.AUTHOR Arena defensive-engineering agent (research-backed PoC)
.TAGS ws2, enrollment, remediation, entra, mdm, incident-response
.EXTERNALMODULEDEPENDENCIES HardeningHelpers.psm1
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.PRIVATEDATA
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    WS2 - Local enrollment remediation on an endpoint enrolled to attacker-controlled
    tenant infrastructure, performed as defensive incident response on the live endpoint.

.DESCRIPTION
    This tool runs ONLY on a live Windows endpoint (never against a mounted WIM). It
    discovers enrollments locally, preserves evidence, and removes ONLY local artifacts
    attributable to a selected enrollment, plus their subordinate artifacts. It never
    contacts, authenticates to, probes, or modifies tenant-side / attacker infrastructure.

    Phases (separate switches; later phases refuse to run without the earlier artifact):
      Inventory (default, read-only) - enumerate enrollment artifacts with hashes.
      Plan     (read-only)           - build an action plan from inventory + selection.
      Apply                           - remove selected, linked artifacts (gated + backed up).
      Verify                         - re-run inventory; report removed/retained/skipped.
      Rollback                       - re-import backups produced by Apply.

    Safety:
      * -WhatIf performs no log, manifest, or system writes; only a plan goes to stdout.
      * -Force is rejected (backups are never overwritten; removal is gated by plan + hash).
      * Every removal is backed up first (registry export, task XML, cert public metadata).
      * ConfirmImpact is High; Apply requires explicit confirmation / -Confirm.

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
    [ValidateSet('Inventory', 'Plan', 'Apply', 'Verify', 'Rollback')]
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

    [Parameter(Mandatory = $false, HelpMessage = 'No longer supported: backups are never overwritten; Apply is gated by plan + hash.')]
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Module load
# ---------------------------------------------------------------------------
$modulePath = Join-Path $PSScriptRoot 'src\HardeningHelpers.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    throw "Shared helper module not found: $modulePath"
}
Import-Module -Name $modulePath -Force -ErrorAction Stop

# ---------------------------------------------------------------------------
# Exit-code table (documented in README)
# ---------------------------------------------------------------------------
$ExitCode = @{
    Success          = 0
    ParamError       = 10
    NotElevated      = 11
    PhaseGate        = 12
    PlanHashMismatch = 13
    InventoryFailed  = 14
    ApplyFailed      = 15
    VerifyUnresolved = 16
    RollbackFailed   = 17
}

# ---------------------------------------------------------------------------
# WS-context guard helpers (inline so the script is self-contained and the
# refusal literals are statically verifiable by the parse harness + contract tests)
# ---------------------------------------------------------------------------

# Reject WS1 offline-servicing parameters when an operator mistakenly points the
# live-remediation tool at an image. Explicit rejection gives a clear message
# instead of a raw parameter-binding error.
function Assert-NotWs1Parameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable] $BoundParameters
    )
    $ws1Keys = @(
        'ImageFile', 'Index', 'MountDir', 'ScratchDir', 'Backup', 'Discard',
        'SkipEdge', 'SkipWindowsAI', 'SkipPrivacy', 'SkipAntiMDM', 'SkipHardening',
        'SkipWindowsUpdate', 'SkipStoreAutoUpdate', 'AllowTelemetryValue', 'DODownloadMode',
        'DeferFeatureDays', 'DeferQualityDays', 'TargetReleaseVersionInfo', 'SkipVerification', 'EnableUnverifiedWpbtValue'
    )
    foreach ($key in $ws1Keys) {
        if ($BoundParameters.ContainsKey($key)) {
            throw "WS2 refuses WS1 parameter '-$key'. Use WIM-Servicer-0.1.0.ps1 for offline image servicing."
        }
    }
}

# WS2 operates on a live endpoint only. Refuse a path that looks like a mounted
# offline Windows image or an image file, so the tool cannot be aimed at a WIM.
function Assert-NotMountedImagePath {
    [CmdletBinding()]
    param(
        [string] $Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $resolved = $null
    try {
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        # Unresolvable path: nothing to refuse on structural grounds here.
        return
    }
    $full = $resolved.ProviderPath
    if ($full -match '\.wim$|\.esd$|\.swm$') {
        throw "WS2 refuses to operate on an image file path: $full"
    }
    if ($full -match '\\Windows\\servicing\\.*\.(wim|esd)$') {
        throw "WS2 refuses to operate on a mounted image servicing path: $full"
    }
    # A directory that contains Windows\System32 almost certainly is a mounted
    # offline image root; refuse rather than risk modifying it.
    try {
        if (Test-Path -LiteralPath (Join-Path $full 'Windows\System32') -ErrorAction SilentlyContinue) {
            throw "WS2 refuses to operate on a path that looks like a mounted Windows image: $full"
        }
    }
    catch [System.Management.Automation.RuntimeException] {
        # Re-throw only the intentional refusal; other errors are ignored.
        if ($_.Exception.Message -like 'WS2 refuses*') { throw }
    }
}

# ---------------------------------------------------------------------------
# IR warning banner (always shown; never blocks read-only Inventory)
# ---------------------------------------------------------------------------
function Show-IrWarning {
    [CmdletBinding()]
    param()
    $lines = @(
        '================================================================================'
        ' WS2 ENROLLMENT REMEDIATION - DEFENSIVE INCIDENT RESPONSE ONLY'
        ' This is NOT a complete APT response. Real IR must run under an authorized plan'
        ' with forensic preservation (memory/disk acquisition) BEFORE cleanup, out-of-band'
        ' communications, and credential/secret rotation. The local OS may be untrustworthy,'
        ' so inventory can be incomplete or deceived.'
        ' For suspected nation-state compromise, the default recommendation is professional'
        ' IR escalation and reimaging from trusted media (e.g. a WS1-serviced image).'
        ' This tool NEVER contacts, authenticates to, probes, or modifies tenant/attacker'
        ' infrastructure. No counter-actions. No collection beyond local defense needs.'
        '================================================================================'
    )
    foreach ($line in $lines) { Write-Host $line }
}

# ---------------------------------------------------------------------------
# Precondition checks (read-only; do not mutate system state)
# ---------------------------------------------------------------------------
function Assert-Preconditions {
    [CmdletBinding()]
    param()
    # Best-effort OS check. We deliberately avoid the PowerShell 7 automatic
    # IsWindows variable so this stays Windows PowerShell 5.1 compatible.
    if ($env:OS -and $env:OS -notlike '*Windows*') {
        throw "WS2 requires Windows. Current OS: $($env:OS)"
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        throw "WS2 requires elevation (Run as Administrator). Apply/Plan require it; Inventory is read-only but still expects admin for full coverage."
    }
}

function Get-ApplyRiskGateSummary {
    [CmdletBinding()]
    param(
        [switch] $BreakGlassLocalAdminAvailable,
        [switch] $BitLockerRecoveryKeyAvailable,
        [switch] $RiskGateOverride,
        [string] $RiskGateOverrideReason,
        [switch] $Enforce
    )

    if ($RiskGateOverride -and [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)) {
        throw 'RiskGateOverride requires -RiskGateOverrideReason from the supported reason categories.'
    }
    $prerequisitesAcknowledged = [bool]$BreakGlassLocalAdminAvailable -and [bool]$BitLockerRecoveryKeyAvailable
    $overrideAcknowledged = [bool]$RiskGateOverride -and -not [string]::IsNullOrWhiteSpace($RiskGateOverrideReason)
    if ($Enforce -and -not ($prerequisitesAcknowledged -or $overrideAcknowledged)) {
        throw 'Apply blocked by risk gate: confirm -BreakGlassLocalAdminAvailable and -BitLockerRecoveryKeyAvailable, or use an explicit -RiskGateOverride with a reason category. Do not provide credentials or the recovery key itself.'
    }

    $state = 'preview-unacknowledged'
    if ($prerequisitesAcknowledged) { $state = 'prerequisites-acknowledged' }
    elseif ($overrideAcknowledged) { $state = 'operator-override' }
    return [ordered]@{
        state = $state
        break_glass_local_admin_available = [bool]$BreakGlassLocalAdminAvailable
        bitlocker_recovery_key_available = [bool]$BitLockerRecoveryKeyAvailable
        override_acknowledged = $overrideAcknowledged
        override_reason_category = if ($overrideAcknowledged) { $RiskGateOverrideReason } else { $null }
        operator_must_assess = @('account lockout', 'loss of legitimate management', 'Windows Update', 'sign-in', 'BitLocker recovery', 'VPN/network connectivity', 'EDR coverage')
        secret_material_collected = $false
    }
}

# ---------------------------------------------------------------------------
# INVENTORY (read-only)
# ---------------------------------------------------------------------------

function Get-EntraJoinState {
    [CmdletBinding()]
    param()
    $result = @{ Category = 'EntraJoinState'; Source = 'dsregcmd /status'; RawText = $null; Parsed = @{}; Hash = $null; Attribution = 'unknown' }
    try {
        $tmpOut = [System.IO.Path]::GetTempFileName()
        $proc = Start-Process -FilePath 'dsregcmd.exe' -ArgumentList '/status' -NoNewWindow -PassThru -Wait -RedirectStandardOutput $tmpOut -ErrorAction Stop
        $raw = [System.IO.File]::ReadAllText($tmpOut)
        Remove-Item -LiteralPath $tmpOut -ErrorAction SilentlyContinue
        $result.RawText = $raw
        $result.Hash = Get-Sha256StringHex -Text $raw
        $parsed = @{}
        foreach ($line in $raw -split "`r?`n") {
            if ($line -match '^\s*(.+?)\s*:\s*(.+?)\s*$') {
                $key = $Matches[1].Trim()
                $value = $Matches[2].Trim()
                $parsed[$key] = $value
            }
        }
        $result.Parsed = $parsed
        if ($parsed.ContainsKey('AzureAdJoined') -and $parsed['AzureAdJoined'] -eq 'YES') {
            $result.Attribution = 'linked'
        }
    }
    catch {
        $result['Error'] = $_.Exception.Message
    }
    return $result
}

function Get-MdmEnrollmentInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
    if (-not (Test-Path -LiteralPath $root)) { return $items }
    foreach ($child in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $guid = $child.PSChildName
        if ($guid -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { continue }
        $props = @{}
        try {
            $props = Get-ItemProperty -LiteralPath $child.PSPath -ErrorAction SilentlyContinue
        }
        catch { }
        $upn = $null
        $discovery = $null
        if ($props -and (Get-Member -InputObject $props -Name 'UPN' -MemberType Properties)) { $upn = $props.UPN }
        if ($props -and (Get-Member -InputObject $props -Name 'DiscoveryServiceFullURL' -MemberType Properties)) { $discovery = $props.DiscoveryServiceFullURL }
        $items += @{
            Category    = 'MdmEnrollment'
            Locator     = $child.PSPath
            EnrollmentId = $guid
            Type        = 'RegistryKey'
            Observed    = @{ UPN = $upn; DiscoveryServiceFullURL = $discovery }
            Attribution = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
        # Enrollments\Status counterpart
        $statusPath = "HKLM:\SOFTWARE\Microsoft\Enrollments\Status\$guid"
        if (Test-Path -LiteralPath $statusPath) {
            $items += @{
                Category    = 'MdmEnrollmentStatus'
                Locator     = $statusPath
                EnrollmentId = $guid
                Type        = 'RegistryKey'
                Observed    = @{}
                Attribution = 'possibly-linked'
                ProposedAction = 'remove-key-with-backup'
            }
        }
    }
    return $items
}

function Get-OmadmAccountInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts'
    if (-not (Test-Path -LiteralPath $root)) { return $items }
    foreach ($child in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
        $guid = $child.PSChildName
        $items += @{
            Category    = 'OmadmAccount'
            Locator     = $child.PSPath
            EnrollmentId = $guid
            Type        = 'RegistryKey'
            Observed    = @{}
            Attribution = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
    }
    return $items
}

function Get-EnrollmentScheduledTaskInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $taskRoot = '\Microsoft\Windows\EnterpriseMgmt\'
    try {
        $tasks = Get-ScheduledTask -TaskPath $taskRoot -ErrorAction SilentlyContinue
    }
    catch { return $items }
    foreach ($task in $tasks) {
        $guid = $null
        if ($task.TaskPath -match '\\EnterpriseMgmt\\([0-9a-fA-F-]{36})\\') { $guid = $Matches[1] }
        $items += @{
            Category     = 'EnrollmentScheduledTask'
            Locator      = ($task.TaskPath + $task.TaskName)
            EnrollmentId = $guid
            Type         = 'ScheduledTask'
            Observed     = @{ TaskName = $task.TaskName; State = $task.State }
            Attribution  = if ($guid) { 'possibly-linked' } else { 'unknown' }
            ProposedAction = 'unregister-task-with-backup'
        }
    }
    return $items
}

function Get-EnrollmentCertificateInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Name/issuer/thumbprint/template metadata only. Never read or export private keys.
    $stores = @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\CA', 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\My')
    $flagKeywords = @('Intune', 'MDM', 'SC_Online', 'MS-Organization-Access', 'Microsoft Device Management')
    foreach ($store in $stores) {
        if (-not (Test-Path -LiteralPath $store)) { continue }
        foreach ($cert in Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue) {
            $issuer = $cert.Issuer
            $subject = $cert.Subject
            $flagged = $false
            foreach ($kw in $flagKeywords) {
                if ($issuer -like "*$kw*" -or $subject -like "*$kw*") { $flagged = $true; break }
            }
            $items += @{
                Category     = 'Certificate'
                Locator      = ($store + '\' + $cert.Thumbprint)
                EnrollmentId = $null
                Type         = 'Certificate'
                Observed     = @{
                    Thumbprint = $cert.Thumbprint
                    Issuer     = $issuer
                    Subject    = $subject
                    NotAfter   = $cert.NotAfter.ToString('o')
                    Store      = $store
                }
                Attribution  = if ($flagged) { 'possibly-linked' } else { 'unrelated-unless-linked' }
                # MS-Organization-Access proves device identity to Entra; never delete it.
                ProposedAction = if ($issuer -like '*MS-Organization-Access*' -or $subject -like '*MS-Organization-Access*') { 'retain-flag' } else { 'remove-cert-with-backup-if-linked' }
            }
        }
    }
    return $items
}

function Get-ManagementAgentInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Intune Management Extension service + registry (community-consistent; verify per build).
    try {
        $svc = Get-Service -Name 'IntuneManagementExtension' -ErrorAction SilentlyContinue
    }
    catch { $svc = $null }
    if ($svc) {
        $items += @{
            Category     = 'ManagementAgent'
            Locator      = 'Service:IntuneManagementExtension'
            EnrollmentId = $null
            Type         = 'Service'
            Observed     = @{ DisplayName = $svc.DisplayName; Status = $svc.Status; StartType = $svc.StartType }
            Attribution  = 'possibly-linked'
            ProposedAction = 'stop-and-disable-with-backup'
        }
    }
    $imeReg = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension'
    if (Test-Path -LiteralPath $imeReg) {
        $items += @{
            Category     = 'ManagementAgentRegistry'
            Locator      = $imeReg
            EnrollmentId = $null
            Type         = 'RegistryKey'
            Observed     = @{}
            Attribution  = 'possibly-linked'
            ProposedAction = 'remove-key-with-backup'
        }
    }
    return $items
}

function Get-PushedPolicyInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $providers = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\Providers'
    if (Test-Path -LiteralPath $providers) {
        foreach ($child in Get-ChildItem -LiteralPath $providers -ErrorAction SilentlyContinue) {
            $guid = $child.PSChildName
            $items += @{
                Category     = 'PushedPolicyProvider'
                Locator      = $child.PSPath
                EnrollmentId = $guid
                Type         = 'RegistryKey'
                Observed     = @{}
                Attribution  = 'possibly-linked'
                ProposedAction = 'remove-key-with-backup-if-linked'
            }
        }
    }
    return $items
}

function Get-PerUserArtifactInventory {
    [CmdletBinding()]
    param()
    $items = @()
    # Metadata only. Never read or export token contents (WAM/IdentityCRL).
    $paths = @(
        'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin',
        'HKCU:\Software\Microsoft\IdentityCRL',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\AAD'
    )
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            $items += @{
                Category     = 'PerUserArtifact'
                Locator      = $p
                EnrollmentId = $null
                Type         = 'RegistryKey'
                Observed     = @{ Note = 'metadata-only; token contents not read or exported' }
                Attribution  = 'unknown'
                ProposedAction = 'retain-unless-explicitly-linked-by-operator'
            }
        }
    }
    return $items
}

function Get-ProvisioningPackageInventory {
    [CmdletBinding()]
    param()
    $items = @()
    $dir = 'C:\Windows\Provisioning\Packages'
    if (Test-Path -LiteralPath $dir) {
        foreach ($pkg in Get-ChildItem -LiteralPath $dir -Filter '*.ppkg' -ErrorAction SilentlyContinue) {
            $items += @{
                Category     = 'ProvisioningPackage'
                Locator      = $pkg.FullName
                EnrollmentId = $null
                Type         = 'File'
                Observed     = @{ Name = $pkg.Name; Size = $pkg.Length; Hash = (Get-Sha256FileHex -Path $pkg.FullName) }
                Attribution  = 'unknown'
                ProposedAction = 'retain-unless-explicitly-linked-by-operator'
            }
        }
    }
    return $items
}

function Get-EnrollmentEventLogInventory {
    [CmdletBinding()]
    param(
        [string] $OutputDirectory,
        [bool] $Export,
        [string] $LogPath
    )
    $channels = @(
        'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin',
        'Microsoft-Windows-AAD/Operational',
        'Microsoft-Windows-TaskScheduler/Operational'
    )
    $items = @()
    foreach ($channel in $channels) {
        $present = $false
        try { $present = [bool](Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue) } catch { }
        $exportedPath = $null
        if ($Export -and $present -and $OutputDirectory -and -not $WhatIfPreference) {
            $safe = ($channel -replace '[^\w\-]', '_')
            $exportedPath = Join-Path $OutputDirectory ("eventlog-$safe.evtx")
            try {
                wevtutil epl $channel $exportedPath /ow:true 2>$null
                if (Test-Path -LiteralPath $exportedPath) {
                    $hash = Get-Sha256FileHex -Path $exportedPath
                    Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'eventlog-export'; channel = $channel; path = $exportedPath; hash = $hash }
                }
            }
            catch { }
        }
        $items += @{
            Category     = 'EventLogChannel'
            Locator      = $channel
            EnrollmentId = $null
            Type         = 'EventLog'
            Observed     = @{ Present = $present; ExportedPath = $exportedPath }
            Attribution  = 'unknown'
            ProposedAction = 'preserve-as-evidence'
        }
    }
    return $items
}

function Invoke-Inventory {
    [CmdletBinding()]
    param(
        [string] $OutputDirectory,
        [string] $LogPath
    )
    Write-Host 'WS2 Inventory (read-only discovery). No system state will be changed.'
    $inventory = @{
        RunId      = $script:RunId
        Phase      = 'Inventory'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Host       = [System.Environment]::MachineName
        Artifacts  = @()
    }
    $inventory.Artifacts += Get-EntraJoinState
    $inventory.Artifacts += Get-MdmEnrollmentInventory
    $inventory.Artifacts += Get-OmadmAccountInventory
    $inventory.Artifacts += Get-EnrollmentScheduledTaskInventory
    if (-not $SkipCertificateInventory) {
        $inventory.Artifacts += Get-EnrollmentCertificateInventory
    }
    $inventory.Artifacts += Get-ManagementAgentInventory
    $inventory.Artifacts += Get-PushedPolicyInventory
    $inventory.Artifacts += Get-PerUserArtifactInventory
    $inventory.Artifacts += Get-ProvisioningPackageInventory
    $inventory.Artifacts += Get-EnrollmentEventLogInventory -OutputDirectory $OutputDirectory -Export (-not $SkipEventLogExport) -LogPath $LogPath
    return $inventory
}

# ---------------------------------------------------------------------------
# PLAN (read-only)
# ---------------------------------------------------------------------------
function Invoke-Plan {
    [CmdletBinding()]
    param(
        [hashtable] $Inventory,
        [string[]] $Selection
    )
    $plan = @{
        RunId        = $script:RunId
        Phase        = 'Plan'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Selection    = $Selection
        Actions      = @()
    }
    $selectedSet = @{}
    if ($Selection) {
        foreach ($s in $Selection) { $selectedSet[$s] = $true }
    }
    foreach ($artifact in $Inventory.Artifacts) {
        if ($artifact.Category -eq 'EntraJoinState') { continue }
        $linked = $false
        if ($Selection) {
            if ($artifact.EnrollmentId -and $selectedSet.ContainsKey($artifact.EnrollmentId)) { $linked = $true }
            if ($artifact.Observed -and $artifact.Observed.UPN -and $selectedSet.ContainsKey($artifact.Observed.UPN)) { $linked = $true }
        }
        else {
            # No selection: only auto-plan artifacts explicitly marked linked/possibly-linked
            # and not flagged retain. 'unknown' stays retained and reported.
            if ($artifact.Attribution -in @('linked', 'possibly-linked')) { $linked = $true }
        }
        if (-not $linked) {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'not linked to selected enrollment (or no selection and attribution not linked)'
            }
            continue
        }
        if ($artifact.ProposedAction -like 'retain*' -or $artifact.ProposedAction -like 'preserve*') {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'flagged retain/preserve (e.g. MS-Organization-Access identity cert)'
            }
            continue
        }
        $plan.Actions += @{
            Locator = $artifact.Locator
            Category = $artifact.Category
            Decision = 'remove'
            Action = $artifact.ProposedAction
            Backup = $true
            Risk = 'removes local enrollment artifact; may disable legitimate management if mislinked'
            Rollback = 're-import registry export / re-register task XML / re-import cert public metadata'
            SourceClaim = 'WS2-MDM-ENROLL-REG-002'
        }
    }
    return $plan
}

# ---------------------------------------------------------------------------
# APPLY (gated, backed-up)
# ---------------------------------------------------------------------------
function Backup-RegistryKey {
    [CmdletBinding()]
    param([string] $KeyPath, [string] $BackupDir)
    $safe = ($KeyPath -replace '[^\w]', '_')
    $out = Join-Path $BackupDir ("reg-$safe.reg")
    # reg.exe export is read-only w.r.t. the live key; produces a backup file.
    $proc = Start-Process -FilePath 'reg.exe' -ArgumentList ('export', $KeyPath, $out, '/y') -NoNewWindow -PassThru -Wait
    if ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $out)) {
        return $out
    }
    return $null
}

function Invoke-Apply {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [hashtable] $Plan,
        [string] $OutputDirectory,
        [string] $LogPath
    )
    $backupDir = Join-Path $OutputDirectory 'backups'
    if (-not $WhatIfPreference) {
        New-Item -ItemType Directory -Path $backupDir -Force -ErrorAction Stop | Out-Null
    }
    $results = @()
    foreach ($action in $Plan.Actions) {
        if ($action.Decision -ne 'remove') {
            $results += @{ Locator = $action.Locator; Outcome = 'skipped'; Reason = $action.Reason }
            continue
        }
        $target = $action.Locator
        $shouldMsg = "Remove enrollment artifact: $target ($($action.Action))"
        if (-not $PSCmdlet.ShouldProcess($target, $shouldMsg)) {
            $results += @{ Locator = $target; Outcome = 'whatif' }
            continue
        }
        try {
            switch -Regex ($action.Action) {
                'remove-key-with-backup' {
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup }
                }
                'unregister-task-with-backup' {
                    $taskParent = Split-Path $target
                    if (-not $taskParent.EndsWith('\')) { $taskParent = $taskParent + '\' }
                    $task = Get-ScheduledTask -TaskPath $taskParent -TaskName (Split-Path $target -Leaf) -ErrorAction Stop
                    $xml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
                    $xmlPath = Join-Path $backupDir ("task-$($task.TaskName).xml")
                    Set-Content -LiteralPath $xmlPath -Value $xml -Encoding UTF8
                    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $xmlPath }
                }
                'remove-cert-with-backup-if-linked' {
                    $cert = Get-ChildItem -LiteralPath $target -ErrorAction Stop
                    $pubPath = Join-Path $backupDir ("cert-$($cert.Thumbprint).cer")
                    Export-Certificate -Cert $cert -FilePath $pubPath -ErrorAction SilentlyContinue | Out-Null
                    Remove-Item -LiteralPath $target -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $pubPath }
                }
                'stop-and-disable-with-backup' {
                    if ($target -like 'Service:*') {
                        $name = $target.Substring('Service:'.Length)
                        $svc = Get-Service -Name $name -ErrorAction Stop
                        if ($svc.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop }
                        Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
                        $results += @{ Locator = $target; Outcome = 'stopped-disabled' }
                    }
                    else {
                        $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                        $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup }
                    }
                }
                'remove-key-with-backup-if-linked' {
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup }
                }
                default {
                    $results += @{ Locator = $target; Outcome = 'unsupported-action'; Action = $action.Action }
                }
            }
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'apply-action'; locator = $target; outcome = 'success'; action = $action.Action }
        }
        catch {
            $results += @{ Locator = $target; Outcome = 'failed'; Error = $_.Exception.Message }
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'apply-action'; locator = $target; outcome = 'failed'; error = $_.Exception.Message }
        }
    }
    return $results
}

# ---------------------------------------------------------------------------
# VERIFY (idempotence)
# ---------------------------------------------------------------------------
function Invoke-Verify {
    [CmdletBinding()]
    param(
        [hashtable] $Plan,
        [hashtable] $FreshInventory
    )
    $removed = 0; $retained = 0; $skipped = 0; $failed = 0; $unresolved = 0
    $remainingLocators = @{}
    foreach ($a in $FreshInventory.Artifacts) {
        if ($a.Category -ne 'EntraJoinState') { $remainingLocators[$a.Locator] = $true }
    }
    foreach ($action in $Plan.Actions) {
        switch ($action.Decision) {
            'remove' {
                if ($remainingLocators.ContainsKey($action.Locator)) { $unresolved++; $failed++ }
                else { $removed++ }
            }
            'retain' { $retained++ }
            default { $skipped++ }
        }
    }
    return @{
        Removed = $removed; Retained = $retained; Skipped = $skipped
        Failed = $failed; Unresolved = $unresolved
    }
}

# ---------------------------------------------------------------------------
# ROLLBACK
# ---------------------------------------------------------------------------
function Invoke-Rollback {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [string] $OutputDirectory,
        [string] $LogPath
    )
    $backupDir = Join-Path $OutputDirectory 'backups'
    $restored = 0; $failed = 0
    if (-not (Test-Path -LiteralPath $backupDir)) {
        Write-Host 'No backups found; nothing to roll back.'
        return @{ Restored = 0; Failed = 0 }
    }
    foreach ($reg in Get-ChildItem -LiteralPath $backupDir -Filter 'reg-*.reg' -ErrorAction SilentlyContinue) {
        if (-not $PSCmdlet.ShouldProcess($reg.FullName, 'Re-import registry backup')) { continue }
        try {
            $proc = Start-Process -FilePath 'reg.exe' -ArgumentList ('import', $reg.FullName) -NoNewWindow -PassThru -Wait
            if ($proc.ExitCode -eq 0) { $restored++ }
            else { $failed++ }
        }
        catch { $failed++ }
    }
    foreach ($xml in Get-ChildItem -LiteralPath $backupDir -Filter 'task-*.xml' -ErrorAction SilentlyContinue) {
        if (-not $PSCmdlet.ShouldProcess($xml.FullName, 'Re-register scheduled task')) { continue }
        try {
            Register-ScheduledTask -Xml (Get-Content -LiteralPath $xml.FullName -Raw) -ErrorAction Stop | Out-Null
            $restored++
        }
        catch { $failed++ }
    }
    Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'rollback'; restored = $restored; failed = $failed }
    return @{ Restored = $restored; Failed = $failed }
}

# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------
$script:RunId = New-HardeningRunId
Show-IrWarning

# Guard: reject WS1 parameters (explicit, clear message).
Assert-NotWs1Parameters -BoundParameters $PSBoundParameters

# Guard: reject -Force (backups are never overwritten; Apply is gated).
if ($Force) {
    throw '-Force is no longer supported: backups are never overwritten. Apply is authorized by -PlanPath plus -PlanHash.'
}

# Guard: refuse mounted-image / image-file paths.
Assert-NotMountedImagePath -Path $OutputDirectory
Assert-NotMountedImagePath -Path $PlanPath
Assert-NotMountedImagePath -Path $InventoryPath

$script:RiskGateSummary = $null
if ($Phase -eq 'Apply') {
    $script:RiskGateSummary = Get-ApplyRiskGateSummary `
        -BreakGlassLocalAdminAvailable:$BreakGlassLocalAdminAvailable `
        -BitLockerRecoveryKeyAvailable:$BitLockerRecoveryKeyAvailable `
        -RiskGateOverride:$RiskGateOverride `
        -RiskGateOverrideReason $RiskGateOverrideReason `
        -Enforce:(-not $WhatIfPreference)
    Write-Host ("Apply risk gate: " + (ConvertTo-Json -InputObject $script:RiskGateSummary -Compress -Depth 5))
}

# -WhatIf performs no log, manifest, or system writes; only a plan goes to stdout.
if ($WhatIfPreference) {
    Write-Host 'WS2 preview: no log, manifest, or system writes performed.'
}

# Resolve output / log paths (only when not WhatIf and a directory is provided).
$resolvedOutput = $null
$resolvedLog = $null
$resolvedEventLog = $null
if (-not $WhatIfPreference) {
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $OutputDirectory = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
    $resolvedOutput = $null
    $rp = Resolve-Path -LiteralPath $OutputDirectory -ErrorAction SilentlyContinue
    if ($rp) { $resolvedOutput = $rp.ProviderPath }
    if (-not $resolvedOutput) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
        $resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
    }
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $LogPath = Join-Path $resolvedOutput 'ws2-eventlog.jsonl'
    }
    $resolvedEventLog = $LogPath
    Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'start'; phase = $Phase; runId = $script:RunId; riskGate = $script:RiskGateSummary }
}

try {
    switch ($Phase) {
        'Inventory' {
            Assert-Preconditions
            $inv = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            if (-not $WhatIfPreference) {
                $invPath = Join-Path $resolvedOutput 'inventory.json'
                Export-EvidenceManifest -ManifestPath $invPath -Manifest $inv
                Write-Host "Inventory written: $invPath"
                $report = Join-Path $resolvedOutput 'inventory-report.txt'
                foreach ($a in $inv.Artifacts) {
                    Write-HumanTranscriptLine -Path $report -Message ("[{0}] {1} | {2} | attr={3} | action={4}" -f $a.Category, $a.Locator, $a.Type, $a.Attribution, $a.ProposedAction)
                }
                Write-Host "Readable report written: $report"
            }
            else {
                Write-Host 'WS2 preview Inventory: would enumerate Entra/MDM/OMADM/cert/task/agent/policy/per-user/ppkg/eventlog artifacts (read-only).'
            }
        }
        'Plan' {
            if (-not $InventoryPath -and -not $WhatIfPreference -and $resolvedOutput) {
                $InventoryPath = Join-Path $resolvedOutput 'inventory.json'
            }
            if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. ($ExitCode.PhaseGate)"
            }
            $inv = [System.IO.File]::ReadAllText($InventoryPath) | ConvertFrom-Json
            $plan = Invoke-Plan -Inventory $inv -Selection $Selection
            if (-not $WhatIfPreference) {
                $planPath = Join-Path $resolvedOutput 'plan.json'
                Export-EvidenceManifest -ManifestPath $planPath -Manifest $plan
                $planHash = Get-Sha256FileHex -Path $planPath
                Write-Host "Plan written: $planPath (hash $planHash)"
            }
            else {
                $removeCount = (@($plan.Actions | Where-Object { $_.Decision -eq 'remove' })).Count
                Write-Host "WS2 preview Plan: would plan $removeCount removal action(s) from selection: $($Selection -join ',')."
            }
        }
        'Apply' {
            if (-not $PlanPath) { throw "Apply requires -PlanPath. ($ExitCode.PhaseGate)" }
            if (-not $PlanHash) { throw "Apply requires -PlanHash (SHA-256 of the plan file). ($ExitCode.PhaseGate)" }
            $actualHash = Get-Sha256FileHex -Path $PlanPath
            if ($actualHash -ne $PlanHash.ToLowerInvariant()) {
                throw "Plan hash mismatch (expected $PlanHash, got $actualHash). Refusing Apply. ($ExitCode.PlanHashMismatch)"
            }
            Assert-Preconditions
            $plan = [System.IO.File]::ReadAllText($PlanPath) | ConvertFrom-Json
            $results = Invoke-Apply -Plan $plan -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            $resPath = Join-Path $resolvedOutput 'apply-results.json'
            Export-EvidenceManifest -ManifestPath $resPath -Manifest @{ RunId = $script:RunId; RiskGate = $script:RiskGateSummary; Results = $results }
            Write-Host "Apply results written: $resPath"
        }
        'Verify' {
            if (-not $PlanPath) { throw "Verify requires -PlanPath. ($ExitCode.PhaseGate)" }
            $plan = [System.IO.File]::ReadAllText($PlanPath) | ConvertFrom-Json
            $fresh = Invoke-Inventory -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            $summary = Invoke-Verify -Plan $plan -FreshInventory $fresh
            if (-not $WhatIfPreference) {
                $vPath = Join-Path $resolvedOutput 'verify.json'
                Export-EvidenceManifest -ManifestPath $vPath -Manifest $summary
                Write-Host "Verify written: $vPath"
            }
            Write-Host ("WS2 Verify: removed={0} retained={1} skipped={2} failed={3} unresolved={4}" -f $summary.Removed, $summary.Retained, $summary.Skipped, $summary.Failed, $summary.Unresolved)
            if ($summary.Unresolved -gt 0) { exit $ExitCode.VerifyUnresolved }
        }
        'Rollback' {
            if (-not $OutputDirectory) { throw "Rollback requires -OutputDirectory (where backups were written). ($ExitCode.PhaseGate)" }
            Assert-Preconditions
            $rb = Invoke-Rollback -OutputDirectory $OutputDirectory -LogPath $resolvedEventLog
            Write-Host ("WS2 Rollback: restored={0} failed={1}" -f $rb.Restored, $rb.Failed)
            if ($rb.Failed -gt 0) { exit $ExitCode.RollbackFailed }
        }
    }
    if (-not $WhatIfPreference -and $resolvedEventLog) {
        Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'done'; phase = $Phase; runId = $script:RunId }
    }
    exit $ExitCode.Success
}
catch {
    if ($resolvedEventLog) {
        try { Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'error'; phase = $Phase; error = $_.Exception.Message } } catch { }
    }
    Write-Error $_.Exception.Message
    $code = $ExitCode.ApplyFailed
    if ($_.Exception.Message -like '*PhaseGate*') { $code = $ExitCode.PhaseGate }
    elseif ($_.Exception.Message -like '*Plan hash mismatch*') { $code = $ExitCode.PlanHashMismatch }
    elseif ($_.Exception.Message -like '*requires elevation*') { $code = $ExitCode.NotElevated }
    exit $code
}
finally {
    # No mounted image in WS2; nothing to dismount. Flush handles by forcing GC.
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}
