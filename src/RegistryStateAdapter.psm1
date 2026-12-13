<#
.SYNOPSIS
    Allow-listed registry snapshot adapter for WS2 re-enrollment policy values.
.DESCRIPTION
    Persists and restores only documented MDM / WorkplaceJoin policy DWORD values.
    Snapshot files use CreateNew semantics and include a SHA-256 digest. Restore is
    ShouldProcess-gated and operates only on the recorded value; unrelated values are
    preserved. This module does not itself select or apply policies from a plan.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# NOTE: no -Force here. -Force unloads and re-imports the module, which discards a
# -Global import performed by the caller and leaves the helpers' functions missing from
# the session (this broke the R4 Pester gate: the adapter imported after the helpers and
# silently removed them). Loading without -Force keeps one instance per session.
Import-Module (Join-Path $PSScriptRoot 'HardeningHelpers.psm1') -ErrorAction Stop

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
    if ($doc.schema -ne 1) { throw 'Unsupported registry snapshot schema.' }
    if ([string]::IsNullOrEmpty([string]$doc.path) -or [string]::IsNullOrEmpty([string]$doc.name) -or $null -eq $doc.state) {
        throw 'Registry snapshot document is missing required fields.'
    }
    Assert-AllowListedPolicyValue -Path ([string]$doc.path) -Name ([string]$doc.name)
    if ($doc.schema -isnot [int] -and $doc.schema -isnot [long]) { throw 'Registry snapshot schema must be an integer.' }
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
        $value = $Data
        switch ($Kind) {
            'Binary' { $value = [Convert]::FromBase64String([string]$Data) }
            'MultiString' { $value = [string[]]@($Data) }
            'DWord' {
                $unsigned = [Convert]::ToUInt32($Data)
                $value = [BitConverter]::ToInt32([BitConverter]::GetBytes($unsigned), 0)
            }
            'QWord' { $value = [long]$Data }
        }
        $key.SetValue($Name, $value, $registryKind)
    }
    finally { $key.Dispose() }
}

function Remove-RegistryPolicyValueState {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Name)
    Assert-AllowListedPolicyValue -Path $Path -Name $Name
    if (-not $PSCmdlet.ShouldProcess("$Path\\$Name", 'Remove allow-listed registry policy value')) { return }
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

Export-ModuleMember -Function @(
    'Assert-AllowListedPolicyValue',
    'Read-RegistryPolicyValueState',
    'Save-RegistryPolicyValueSnapshot',
    'Set-RegistryPolicyValueState',
    'Remove-RegistryPolicyValueState',
    'Remove-NewEmptyRegistryPolicyKey',
    'Restore-RegistryPolicyValueSnapshot'
)
