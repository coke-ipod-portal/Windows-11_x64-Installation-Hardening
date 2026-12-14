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
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'WS2 requires Windows. The Windows identity APIs are unavailable on this platform.'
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

function Get-RedactedIdentifierValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][AllowNull()][AllowEmptyString()][string] $Value,
        [Parameter(Mandatory = $false)][ValidateSet('Upn', 'Url')][string] $Kind = 'Upn'
    )

    # Deterministic, non-reversible display form for an incident identifier.
    # The goal is a stable correlation label that is useless off-host without a
    # dictionary: '<redacted upn>' plus a short hash of the normalized value.
    # Never embed the original value in the output.
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $normalized = $Value.Trim().ToLowerInvariant()
    $digest = Get-Sha256StringHex -Text $normalized
    $shortHash = $digest.Substring(0, 12)
    if ($Kind -eq 'Upn') { return "<redacted upn>#$shortHash" }
    # URL: keep nothing but a scheme marker; the host alone can identify a tenant.
    return "<redacted url>#$shortHash"
}

function Get-RegistryProviderSubPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    # NATIVE-ARGUMENT SAFETY: inventory locators are PowerShell provider paths
    # (for example 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\...'
    # or 'HKEY_LOCAL_MACHINE\SOFTWARE\...' or 'HKLM:\SOFTWARE\...'). reg.exe does not
    # accept provider-qualified or PSDrive paths, so any reg.exe call must first
    # convert to a bare HKLM\... form. Returns $null when the path is not an HKLM
    # registry path, which callers must treat as a refusal.
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $candidate = $Path.Trim()
    $providerPrefix = 'Microsoft.PowerShell.Core\Registry::'
    if ($candidate.StartsWith($providerPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $candidate = $candidate.Substring($providerPrefix.Length)
    }
    elseif ($candidate.StartsWith('Registry::', [System.StringComparison]::OrdinalIgnoreCase)) {
        $candidate = $candidate.Substring('Registry::'.Length)
    }
    if ($candidate.StartsWith('HKEY_LOCAL_MACHINE\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ('HKLM\' + $candidate.Substring('HKEY_LOCAL_MACHINE\'.Length))
    }
    if ($candidate.StartsWith('HKLM:\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ('HKLM\' + $candidate.Substring('HKLM:\'.Length))
    }
    if ($candidate.StartsWith('HKLM\', [System.StringComparison]::OrdinalIgnoreCase)) { return $candidate }
    return $null
}

function Assert-NativeArgumentFragment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]] $ArgumentList
    )

    # Windows PowerShell 5.1 joins a native argument list into one command line and the
    # target program re-splits it. An empty or space-containing fragment therefore shifts
    # or splits arguments silently. WS1 already had this guard; WS2 reg.exe/wevtutil calls
    # need the same protection because operator evidence directories routinely contain
    # spaces. Simple and strict: refuse empty fragments and refuse unquoted whitespace.
    foreach ($fragment in $ArgumentList) {
        if ($null -eq $fragment -or $fragment.Length -eq 0) {
            throw 'WS2 refuses an empty native argument fragment; pass an explicit quoted string.'
        }
        if ($fragment -match '^\s|\s$') {
            throw "WS2 refuses a native argument fragment with leading/trailing whitespace: '$fragment'."
        }
        if ($fragment -match '^[^"]*\s[^"]*$') {
            throw "WS2 refuses a native argument fragment containing unquoted whitespace: '$fragment'. Wrap the value in embedded double quotes."
        }
    }
}

function Get-EntraJoinState {
    [CmdletBinding()]
    param()
    # Privacy guard (G-INVENTORY-PRIVACY): dsregcmd /status emits DeviceId, TenantId,
    # TenantName, UserEmail/UPN, ExecutingAccountName and MDM service URLs. Those are
    # incident identifiers and must never reach a shareable artifact. Only an
    # allow-listed set of join-state booleans is retained; the raw text is hashed for
    # chain-of-custody and then discarded in memory. The hash still lets an operator
    # prove a specific local capture existed without shipping its contents.
    $retainedJoinKeys = @('AzureAdJoined', 'DomainJoined', 'EnterpriseJoined', 'DeviceAuthStatus')
    $result = @{ Category = 'EntraJoinState'; Source = 'dsregcmd /status'; Redaction = 'identifier-allowlist'; Parsed = @{}; Hash = $null; Attribution = 'unknown' }
    try {
        $tmpOut = [System.IO.Path]::GetTempFileName()
        $proc = Start-Process -FilePath 'dsregcmd.exe' -ArgumentList '/status' -NoNewWindow -PassThru -Wait -RedirectStandardOutput $tmpOut -ErrorAction Stop
        $raw = [System.IO.File]::ReadAllText($tmpOut)
        Remove-Item -LiteralPath $tmpOut -ErrorAction SilentlyContinue
        $result.Hash = Get-Sha256StringHex -Text $raw
        $parsed = @{}
        foreach ($line in $raw -split "`r?`n") {
            if ($line -match '^\s*(.+?)\s*:\s*(.+?)\s*$') {
                $key = $Matches[1].Trim()
                $value = $Matches[2].Trim()
                if ($retainedJoinKeys -contains $key) { $parsed[$key] = $value }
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
    # Safety net: never return identifier-bearing keys even if the parse changes.
    $forbiddenValueKeys = @('DeviceId', 'TenantId', 'TenantName', 'UserEmail', 'UPN', 'ExecutingAccountName')
    foreach ($forbidden in $forbiddenValueKeys) {
        if ($result.Parsed.ContainsKey($forbidden)) { $result.Parsed.Remove($forbidden) }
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
        # Privacy guard: a UPN and an MDM discovery URL can identify the tenant and the
        # user. Default behaviour stores a redacted display form so inventory.json and
        # inventory-report.txt are shareable; -IncludeIncidentIdentifiers keeps the raw
        # values and is only for operator-controlled evidence storage.
        $upnShown = if ($IncludeIncidentIdentifiers) { $upn } else { Get-RedactedIdentifierValue -Value $upn -Kind 'Upn' }
        $discoveryShown = if ($IncludeIncidentIdentifiers) { $discovery } else { Get-RedactedIdentifierValue -Value $discovery -Kind 'Url' }
        $items += @{
            Category    = 'MdmEnrollment'
            Locator     = $child.PSPath
            EnrollmentId = $guid
            Type        = 'RegistryKey'
            Observed    = @{ UPN = $upnShown; DiscoveryServiceFullURL = $discoveryShown; IdentifiersRedacted = (-not $IncludeIncidentIdentifiers) }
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
                # /ow:true is deliberately NOT used: an evidence export must never overwrite
                # an existing .evtx, and a silent overwrite would corrupt prior evidence.
                if (Test-Path -LiteralPath $exportedPath) {
                    throw "Event-log export destination already exists: '$exportedPath'."
                }
                $arguments = @('epl', $channel, ('"' + $exportedPath + '"'))
                Assert-NativeArgumentFragment -ArgumentList $arguments
                $wevtutil = Start-Process -FilePath 'wevtutil.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait
                if ($wevtutil.ExitCode -ne 0) {
                    throw "wevtutil epl returned exit code $($wevtutil.ExitCode) for channel '$channel'."
                }
                if (-not (Test-Path -LiteralPath $exportedPath -PathType Leaf)) {
                    throw "wevtutil reported success but '$exportedPath' was not created."
                }
                $hash = Get-Sha256FileHex -Path $exportedPath
                Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'eventlog-export'; channel = $channel; path = $exportedPath; hash = $hash }
            }
            catch {
                # Evidence-export failure must be visible, not swallowed.
                $exportedPath = $null
                Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'eventlog-export-failed'; channel = $channel; error = $_.Exception.Message }
                Write-Host "WS2 event-log export failed for '$channel': $($_.Exception.Message)"
            }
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
        [object] $Inventory,
        [string[]] $Selection,
        [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{64}$')][string] $InventorySha256
    )
    $plan = @{
        RunId        = $script:RunId
        Phase        = 'Plan'
        GeneratedUtc = [datetime]::UtcNow.ToString('o')
        Selection    = $Selection
        SourceInventorySha256 = $InventorySha256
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
            # No selection supplied: FAIL CLOSED. Only artifacts whose attribution is
            # 'linked' (positive linkage evidence) remain eligible. 'possibly-linked' is
            # the default attribution for most inventory rows and is only a hint, so
            # auto-planning removal for it would delete everything found. 'possibly-linked'
            # and 'unknown' are retained and reported; the operator must pass -Selection
            # with the locally discovered enrollment identifier to make them eligible.
            if ($artifact.Attribution -eq 'linked') { $linked = $true }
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
        if ($artifact.Category -eq 'EnrollmentScheduledTask' -or $artifact.Category -eq 'ManagementAgent') {
            $plan.Actions += @{
                Locator = $artifact.Locator
                Category = $artifact.Category
                Decision = 'retain'
                Reason = 'Apply is blocked until this artifact type has a validated, durable rollback path.'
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

function Assert-WS2PlanActionTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object] $Plan)

    foreach ($action in @($Plan.Actions)) {
        if ($action.Decision -ne 'remove') { continue }
        $locator = [string]$action.Locator
        $actionName = [string]$action.Action
        $allowed = $false
        switch ([string]$action.Category) {
            'MdmEnrollment' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Enrollments\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'MdmEnrollmentStatus' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Enrollments\Status\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'OmadmAccount' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -match '^HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'ManagementAgentRegistry' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup' -and $native -eq 'HKLM\SOFTWARE\Microsoft\IntuneManagementExtension')
            }
            'PushedPolicyProvider' {
                $native = Get-RegistryProviderSubPath -Path $locator
                $allowed = ($actionName -eq 'remove-key-with-backup-if-linked' -and $native -match '^HKLM\SOFTWARE\Microsoft\PolicyManager\Providers\[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')
            }
            'EnrollmentScheduledTask' {
                throw 'Apply refused: scheduled-task rollback has not been validated; no task will be unregistered.'
            }
            'Certificate' {
                $allowed = ($actionName -eq 'remove-cert-with-backup-if-linked' -and $locator -match '^Cert:\(?:LocalMachine\(?:My|CA|Root)|CurrentUser\My)\[0-9a-fA-F]{40}$')
            }
            'ManagementAgent' {
                throw 'Apply refused: service rollback is not implemented; no management service will be stopped or disabled.'
            }
        }
        if (-not $allowed) {
            throw "Apply refused unsupported WS2 action/target pair for category '$($action.Category)'."
        }
    }
}


function Get-WS2ValidatedApplyPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $PlanPath,
        [Parameter(Mandatory = $true)][string] $ExpectedPlanSha256,
        [Parameter(Mandatory = $true)][string] $InventoryPath
    )

    if (-not (Test-Path -LiteralPath $PlanPath -PathType Leaf)) { throw 'Apply plan file is missing.' }
    if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) { throw 'Apply source inventory is missing.' }

    # Hash and parse exactly the same snapshots; do not reopen either file after validation.
    $planBytes = [System.IO.File]::ReadAllBytes($PlanPath)
    $inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $actualPlanHash = ([System.BitConverter]::ToString($sha.ComputeHash($planBytes)) -replace '-', '').ToLowerInvariant()
        $sha.Initialize()
        $actualInventoryHash = ([System.BitConverter]::ToString($sha.ComputeHash($inventoryBytes)) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }

    if ($actualPlanHash -ne $ExpectedPlanSha256.ToLowerInvariant()) {
        throw "Plan hash mismatch (expected $ExpectedPlanSha256, got $actualPlanHash). Refusing Apply. ($ExitCode.PlanHashMismatch)"
    }

    $planText = [System.Text.Encoding]::UTF8.GetString($planBytes)
    $inventoryText = [System.Text.Encoding]::UTF8.GetString($inventoryBytes)
    if ($planText.Length -gt 0 -and $planText[0] -eq [char]0xFEFF) { $planText = $planText.Substring(1) }
    if ($inventoryText.Length -gt 0 -and $inventoryText[0] -eq [char]0xFEFF) { $inventoryText = $inventoryText.Substring(1) }
    $plan = $planText | ConvertFrom-Json -ErrorAction Stop
    $inventory = $inventoryText | ConvertFrom-Json -ErrorAction Stop

    if (-not $plan.SourceInventorySha256 -or [string]$plan.SourceInventorySha256 -ne $actualInventoryHash) {
        throw 'Plan source inventory hash mismatch. Refusing Apply.'
    }
    if ($plan.Phase -ne 'Plan') { throw 'Apply plan has an invalid phase marker.' }

    $selection = @()
    if ($null -ne $plan.Selection) { $selection = @($plan.Selection | ForEach-Object { [string]$_ }) }
    $expectedPlan = Invoke-Plan -Inventory $inventory -Selection $selection -InventorySha256 $actualInventoryHash
    Assert-WS2PlanActionTargets -Plan $expectedPlan
    $actualActions = @($plan.Actions)
    $expectedActions = @($expectedPlan.Actions)
    if ($actualActions.Count -ne $expectedActions.Count) { throw 'Apply plan action count does not match its source inventory; refusing Apply.' }

    for ($i = 0; $i -lt $expectedActions.Count; $i++) {
        $expectedAction = $expectedActions[$i]
        $actualAction = $actualActions[$i]
        $expectedNames = @($expectedAction.Keys | ForEach-Object { [string]$_ } | Sort-Object)
        $actualNames = @($actualAction.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
        if (($expectedNames -join '|') -cne ($actualNames -join '|')) {
            throw "Apply plan action $i has missing or unexpected fields; refusing Apply."
        }
        foreach ($name in $expectedNames) {
            $expectedValue = ConvertTo-Json -InputObject $expectedAction[$name] -Compress -Depth 20
            $actualValue = ConvertTo-Json -InputObject $actualAction.PSObject.Properties[$name].Value -Compress -Depth 20
            if ($expectedValue -cne $actualValue) {
                throw "Apply plan action $i field '$name' does not match the recomputed inventory plan; refusing Apply."
            }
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

    # Convert the PowerShell provider locator used by inventory into the bare HKLM\...
    # form reg.exe requires. Refuse rather than pass an unusable path.
    $nativePath = Get-RegistryProviderSubPath -Path $KeyPath
    if ($null -eq $nativePath) {
        throw "Backup refused: '$KeyPath' is not a convertible HKLM registry path, so no reg.exe export is possible."
    }
    $safe = ($nativePath -replace '[^\w]', '_')
    $out = Join-Path $BackupDir ("reg-$safe.reg")
    # Backup destinations are never overwritten; a stale file from a previous run must
    # not be mistaken for this run's verified export.
    if (Test-Path -LiteralPath $out) {
        throw "Backup refused: destination already exists: '$out'. Preserve it and re-run with a fresh output directory."
    }
    # Quote every fragment: reg.exe re-splits the joined command line, so an evidence
    # path containing a space would otherwise truncate the export silently.
    $arguments = @('export', ('"' + $nativePath + '"'), ('"' + $out + '"'), '/y')
    Assert-NativeArgumentFragment -ArgumentList $arguments
    $proc = $null
    try {
        $proc = Start-Process -FilePath 'reg.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
    }
    catch {
        throw "Backup failed: could not start reg.exe for '$nativePath'. $($_.Exception.Message)"
    }
    if ($null -eq $proc) {
        throw 'Backup failed: reg.exe did not return a process handle.'
    }
    if ($proc.ExitCode -ne 0) {
        throw "Backup failed: reg.exe export returned exit code $($proc.ExitCode) for '$nativePath'."
    }
    if (-not (Test-Path -LiteralPath $out -PathType Leaf)) {
        throw "Backup failed: reg.exe reported success but '$out' was not created."
    }
    $expectedHash = Get-Sha256FileHex -Path $out
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Backup failed: could not hash '$out'."
    }
    return @{ Path = $out; Sha256 = $expectedHash; Source = $nativePath }
}

function Invoke-Apply {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [object] $Plan,
        [string] $OutputDirectory,
        [string] $LogPath
    )
    Assert-WS2PlanActionTargets -Plan $Plan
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
                    # Backup-RegistryKey throws on any failure; the catch below records
                    # 'failed'. Removal never runs without a verified, hashed backup.
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                }
                'unregister-task-with-backup' {
                    $taskParent = Split-Path $target
                    if (-not $taskParent.EndsWith('\')) { $taskParent = $taskParent + '\' }
                    $task = Get-ScheduledTask -TaskPath $taskParent -TaskName (Split-Path $target -Leaf) -ErrorAction Stop
                    $xml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
                    $xmlPath = Join-Path $backupDir ("task-$($task.TaskName).xml")
                    if (Test-Path -LiteralPath $xmlPath) { throw "Backup refused: task XML destination already exists: '$xmlPath'." }
                    [System.IO.File]::WriteAllText($xmlPath, $xml, (New-Object System.Text.UTF8Encoding($false)))
                    if (-not (Test-Path -LiteralPath $xmlPath -PathType Leaf)) { throw 'Backup failed: task XML was not written.' }
                    $xmlSha = Get-Sha256FileHex -Path $xmlPath
                    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $xmlPath; BackupSha256 = $xmlSha }
                }
                'remove-cert-with-backup-if-linked' {
                    $cert = Get-ChildItem -LiteralPath $target -ErrorAction Stop
                    $pubPath = Join-Path $backupDir ("cert-$($cert.Thumbprint).cer")
                    if (Test-Path -LiteralPath $pubPath) { throw "Backup refused: certificate export destination already exists: '$pubPath'." }
                    Export-Certificate -Cert $cert -FilePath $pubPath -ErrorAction Stop | Out-Null
                    if (-not (Test-Path -LiteralPath $pubPath -PathType Leaf)) { throw 'Backup failed: certificate export was not written.' }
                    $cerSha = Get-Sha256FileHex -Path $pubPath
                    Remove-Item -LiteralPath $target -ErrorAction Stop
                    # Honest rollback statement: only the PUBLIC certificate was captured, so
                    # the associated private key cannot be restored locally.
                    $results += @{
                        Locator = $target; Outcome = 'removed'; Backup = $pubPath; BackupSha256 = $cerSha
                        Rollback = 'irreversible-public-metadata-only: public certificate re-import is possible; private key is not recoverable locally'
                    }
                }
                'stop-and-disable-with-backup' {
                    if ($target -like 'Service:*') {
                        $name = $target.Substring('Service:'.Length)
                        $svc = Get-Service -Name $name -ErrorAction Stop
                        $priorStartType = [string]$svc.StartType
                        $priorStatus = [string]$svc.Status
                        if ($svc.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop }
                        Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
                        # Record the prior start type so rollback has something to restore.
                        $results += @{
                            Locator = $target; Outcome = 'stopped-disabled'
                            PriorStartType = $priorStartType; PriorStatus = $priorStatus
                            Backup = $null; Rollback = "Set-Service -Name $name -StartupType $priorStartType"
                        }
                    }
                    else {
                        $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                        $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                    }
                }
                'remove-key-with-backup-if-linked' {
                    $backup = Backup-RegistryKey -KeyPath $target -BackupDir $backupDir
                    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
                    $results += @{ Locator = $target; Outcome = 'removed'; Backup = $backup.Path; BackupSha256 = $backup.Sha256; NativePath = $backup.Source }
                }
                default {
                    $results += @{ Locator = $target; Outcome = 'unsupported-action'; Action = $action.Action }
                }
            }
            $completedAction = $results[$results.Count - 1]
            $completedOutcome = [string]$completedAction.Outcome
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'apply-action'; locator = $target; outcome = $completedOutcome; action = $action.Action }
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
        [object] $Plan,
        [object] $FreshInventory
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
    $applyResultsPath = Join-Path $OutputDirectory 'apply-results.json'
    $restored = 0; $failed = 0; $unrestorable = @()
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) {
        Write-Host 'No backup directory found; nothing to roll back.'
        return @{ Restored = 0; Failed = 0; Unrestorable = @() }
    }
    if (-not (Test-Path -LiteralPath $applyResultsPath -PathType Leaf)) {
        throw 'Rollback refused: apply-results.json is missing; backup files will not be imported by directory scan.'
    }
    $applyResults = [System.IO.File]::ReadAllText($applyResultsPath) | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $applyResults.Results) { throw 'Rollback refused: apply-results.json has no Results collection.' }
    $backupRoot = [System.IO.Path]::GetFullPath($backupDir).TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar

    foreach ($result in @($applyResults.Results)) {
        if ($result.Outcome -eq 'stopped-disabled') {
            $unrestorable += @{ Artifact = $result.Locator; Reason = 'service state rollback is not implemented; service was not changed by current guarded Apply' }
            continue
        }
        if ($result.Outcome -ne 'removed') { continue }
        if ([string]::IsNullOrWhiteSpace([string]$result.Backup) -or [string]::IsNullOrWhiteSpace([string]$result.BackupSha256)) {
            $failed++
            continue
        }
        try {
            $backupPath = [System.IO.Path]::GetFullPath([string]$result.Backup)
            if (-not $backupPath.StartsWith($backupRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw 'Recorded backup path is outside this run backup directory.'
            }
            if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) { throw 'Recorded backup file is missing.' }
            $actualBackupHash = Get-Sha256FileHex -Path $backupPath
            if ($actualBackupHash -ne ([string]$result.BackupSha256).ToLowerInvariant()) { throw 'Recorded backup SHA-256 mismatch; refusing restore.' }

            $extension = [System.IO.Path]::GetExtension($backupPath).ToLowerInvariant()
            if ($extension -eq '.reg') {
                if (-not $PSCmdlet.ShouldProcess($backupPath, 'Re-import verified registry backup')) { continue }
                $arguments = @('import', ('"' + $backupPath + '"'))
                Assert-NativeArgumentFragment -ArgumentList $arguments
                $proc = $null
                try {
                    $proc = Start-Process -FilePath 'reg.exe' -ArgumentList $arguments -NoNewWindow -PassThru -Wait -ErrorAction Stop
                }
                catch {
                    throw "Rollback failed: could not start reg.exe for '$backupPath'. $($_.Exception.Message)"
                }
                if ($null -eq $proc) { throw 'Rollback failed: reg.exe did not return a process handle.' }
                if ($proc.ExitCode -eq 0) { $restored++ } else { $failed++ }
            }
            elseif ($extension -eq '.xml' -and $result.Locator) {
                if (-not $PSCmdlet.ShouldProcess($backupPath, 'Re-register verified scheduled-task backup')) { continue }
                $taskName = Split-Path -Leaf ([string]$result.Locator)
                $taskPath = Split-Path -Parent ([string]$result.Locator)
                if (-not $taskPath.EndsWith('\')) { $taskPath += '\' }
                $xmlText = [System.IO.File]::ReadAllText($backupPath)
                if ($xmlText.Length -gt 0 -and $xmlText[0] -eq [char]0xFEFF) { $xmlText = $xmlText.Substring(1) }
                Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Xml $xmlText -ErrorAction Stop | Out-Null
                $restored++
            }
            elseif ($extension -eq '.cer') {
                $unrestorable += @{
                    Artifact = $backupPath
                    Reason = 'verified public certificate only; re-import into correct store is a manual operator step and private key is not locally recoverable'
                }
            }
            else {
                throw "Unsupported backup artifact type '$extension'; refusing restore."
            }
        }
        catch {
            $failed++
            Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'rollback-action'; locator = $result.Locator; outcome = 'failed'; error = $_.Exception.Message }
        }
    }
    $reportPath = Join-Path $OutputDirectory 'rollback.json'
    $report = @{ RunId = $script:RunId; Restored = $restored; Failed = $failed; Unrestorable = @($unrestorable) }
    [System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Rollback report written: $reportPath"
    if ($unresturable.Count -gt 0) {
        Write-Host "Rollback: $($unresturable.Count) artifact(s) require manual restore or remain unrestorable; see rollback.json."
    }
    Write-JsonEventLogLine -LogPath $LogPath -Event @{ event = 'rollback'; restored = $restored; failed = $failed; unrestorable = $unrestorable.Count }
    return @{ Restored = $restored; Failed = $failed; Unrestorable = $unrestorable }
}

# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------
#
# Dot-source guard: the WS2 phase functions (Test-RiskGate, Invoke-Apply,
# Invoke-Verify, Invoke-Rollback) must be unit-testable without executing a live
# remediation. Executing the script file normally runs the main flow below; dot-
# sourcing it (". ./Invoke-EnrollmentRemediation.ps1") loads definitions only.
# The mission requires an offline adapter path for every phase, and an adapter that
# cannot be loaded without side effects cannot be exercised offline.
if ($MyInvocation.InvocationName -eq '.') {
    Write-Verbose 'WS2 loaded as a module (dot-sourced); main flow skipped.'
    return
}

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

# Parameter-domain guards. These run before any output/log/manifest creation so a
# misuse costs nothing and returns the documented ParamError class.
if ($RiskGateOverrideReason -and -not $RiskGateOverride) {
    throw "WS2 refuses -RiskGateOverrideReason without -RiskGateOverride. ($ExitCode.ParamError)"
}
if (-not $SkipCertificateInventory) {
    # Scope statement: removing an MDM/WorkplaceJoin enrollment reliably requires the
    # certificate inventory to be present, because enrollment certificates are part of the
    # linkage evidence. Allow the skip, but never let it pass silently.
    Write-Host 'WS2 note: certificate inventory is enabled (default). Pass -SkipCertificateInventory only when the operator has separately captured certificate state.'
}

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

if ($Phase -eq 'Apply') {
    try {
        $script:ValidatedApplyPlan = Get-WS2ValidatedApplyPlan -PlanPath $PlanPath -ExpectedPlanSha256 $PlanHash -InventoryPath $InventoryPath
    }
    catch {
        $preflightMessage = $_.Exception.Message
        $preflightCode = $ExitCode.ApplyFailed
        if ($preflightMessage -like '*Plan hash mismatch*') { $preflightCode = $ExitCode.PlanHashMismatch }
        Write-Error -Message $preflightMessage -ErrorAction Continue
        exit $preflightCode
    }
}

# -WhatIf performs no log, manifest, or system writes; only a plan goes to stdout.
if ($WhatIfPreference) {
    Write-Host 'WS2 preview: no log, manifest, or system writes performed.'
}

# Resolve output / log paths.
#
# -WhatIf must not create directories, logs, or manifests, but downstream phases still
# need a non-null directory for reporting and for Invoke-Apply's backup path. In preview
# mode we therefore compute the INTENDED paths without creating them, so Plan/Apply
# previews report a truthful plan instead of failing parameter binding. Only a real run
# creates the directory and the event log.
$resolvedOutput = $null
$resolvedLog = $null
$resolvedEventLog = $null
if (-not $WhatIfPreference) {
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $OutputDirectory = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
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
else {
    # Preview: compute intended paths only. No filesystem access, no writes.
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $resolvedOutput = Join-Path $env:TEMP ("WS2-$($script:RunId)")
    }
    else {
        $resolvedOutput = $OutputDirectory
    }
    $resolvedEventLog = if ([string]::IsNullOrWhiteSpace($LogPath)) { Join-Path $resolvedOutput 'ws2-eventlog.jsonl' } else { $LogPath }
    Write-Host "WS2 preview: would use output directory '$resolvedOutput' (not created)."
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
            if (-not $InventoryPath -and $resolvedOutput) {
                $InventoryPath = Join-Path $resolvedOutput 'inventory.json'
            }
            if ([string]::IsNullOrWhiteSpace($InventoryPath)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. ($ExitCode.PhaseGate)"
            }
            if (-not (Test-Path -LiteralPath $InventoryPath -PathType Leaf)) {
                throw "Plan requires an inventory file (-InventoryPath). Run -Phase Inventory first. ($ExitCode.PhaseGate)"
            }
            # Parse and hash the same byte snapshot so a concurrent file replacement
            # cannot make the plan actions derive from bytes different from its binding.
            $inventoryBytes = [System.IO.File]::ReadAllBytes($InventoryPath)
            $inventorySha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $inventoryDigest = ([System.BitConverter]::ToString($inventorySha.ComputeHash($inventoryBytes)) -replace '-', '').ToLowerInvariant()
            }
            finally { $inventorySha.Dispose() }
            $inventoryText = [System.Text.Encoding]::UTF8.GetString($inventoryBytes)
            if ($inventoryText.Length -gt 0 -and $inventoryText[0] -eq [char]0xFEFF) { $inventoryText = $inventoryText.Substring(1) }
            $inv = $inventoryText | ConvertFrom-Json
            $plan = Invoke-Plan -Inventory $inv -Selection $Selection -InventorySha256 $inventoryDigest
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
            # Consumed from the pre-output validated plan snapshot; no second disk read.
            $plan = $script:ValidatedApplyPlan
            Assert-Preconditions
            $results = Invoke-Apply -Plan $plan -OutputDirectory $resolvedOutput -LogPath $resolvedEventLog
            $resPath = Join-Path $resolvedOutput 'apply-results.json'
            Export-EvidenceManifest -ManifestPath $resPath -Manifest @{ RunId = $script:RunId; RiskGate = $script:RiskGateSummary; Results = $results }
            Write-Host "Apply results written: $resPath"
            # An Apply that produced any 'failed' outcome must not report success. The
            # per-action causes are already in apply-results.json and the event log.
            $applyFailures = @($results | Where-Object { $_.Outcome -eq 'failed' -or $_.Outcome -eq 'unsupported-action' }).Count
            if ($applyFailures -gt 0) {
                throw "Apply failed for $applyFailures action(s); see apply-results.json. Manual review required before retry. ($ExitCode.ApplyFailed)"
            }
        }
        'Verify' {
            if (-not $PlanPath) { throw "Verify requires -PlanPath. ($ExitCode.PhaseGate)" }
            if (-not $PlanHash) { throw "Verify requires -PlanHash (SHA-256 of the plan file). ($ExitCode.PhaseGate)" }
            $planBytes = [System.IO.File]::ReadAllBytes($PlanPath)
            $planSha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $actualPlanHash = ([System.BitConverter]::ToString($planSha.ComputeHash($planBytes)) -replace '-', '').ToLowerInvariant()
            }
            finally { $planSha.Dispose() }
            if ($actualPlanHash -ne $PlanHash.ToLowerInvariant()) {
                throw "Plan hash mismatch (expected $PlanHash, got $actualPlanHash). Refusing Verify. ($ExitCode.PlanHashMismatch)"
            }
            $planText = [System.Text.Encoding]::UTF8.GetString($planBytes)
            if ($planText.Length -gt 0 -and $planText[0] -eq [char]0xFEFF) { $planText = $planText.Substring(1) }
            $plan = $planText | ConvertFrom-Json -ErrorAction Stop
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
    $failureMessage = $_.Exception.Message
    if ($resolvedEventLog) {
        try { Write-JsonEventLogLine -LogPath $resolvedEventLog -Event @{ event = 'error'; phase = $Phase; error = $failureMessage } } catch { }
    }
    # EXIT-CODE CONTRACT: map the documented class BEFORE emitting any diagnostic.
    # Emitting a terminating diagnostic first ($ErrorActionPreference is 'Stop' at script
    # scope, so Write-Error throws) would skip the mapping and return an undocumented 1.
    $code = $ExitCode.ApplyFailed
    if ($failureMessage -like '*PhaseGate*') { $code = $ExitCode.PhaseGate }
    elseif ($failureMessage -like '*Plan hash mismatch*') { $code = $ExitCode.PlanHashMismatch }
    elseif ($failureMessage -like '*requires elevation*') { $code = $ExitCode.NotElevated }
    elseif ($failureMessage -like '*InventoryFailed*') { $code = $ExitCode.InventoryFailed }
    # Non-terminating diagnostic so the mapped exit code below is always reached.
    Write-Error -Message $failureMessage -ErrorAction Continue
    exit $code
}
finally {
    # No mounted image in WS2; nothing to dismount. Flush handles by forcing GC.
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}
