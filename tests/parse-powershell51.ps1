$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\WIM-Servicer-0.1.0.ps1'
$resolvedScriptPath = [System.IO.Path]::GetFullPath($scriptPath)
if (-not (Test-Path -LiteralPath $resolvedScriptPath -PathType Leaf)) {
    throw "Product script not found: $resolvedScriptPath"
}

$tokens = $null
$parseErrors = $null
$productAst = [System.Management.Automation.Language.Parser]::ParseFile(
    $resolvedScriptPath,
    [ref] $tokens,
    [ref] $parseErrors
)
if ($parseErrors.Count -ne 0) {
    $details = ($parseErrors | ForEach-Object { $_.Message }) -join '; '
    throw "Product script failed Windows PowerShell parsing: $details"
}
Write-Host 'Product script parsed successfully with Windows PowerShell parser.'

# Source-contract checks only: these assertions do not execute the script or prove
# that Windows, DISM, or registry behavior is safe at runtime.
$productText = [System.IO.File]::ReadAllText($resolvedScriptPath)
$requiredContracts = @(
    '[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = ''High'')]'
    'if ($Force) { throw ''-Force is no longer supported:'
    'if ($WhatIfPreference) {'
    '$PSCmdlet.ShouldProcess('
    "[System.IO.File]::Copy(`$ImageFile, `$backupPath, `$false)"
    "Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'"
)
foreach ($contract in $requiredContracts) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected token not found: $contract"
    }
}
function Test-SourceContractOrder {
    param([string] $SourceText)

    $previewIndex = $SourceText.IndexOf('if ($WhatIfPreference) {', [System.StringComparison]::Ordinal)
    $previewReturnIndex = $SourceText.IndexOf("Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'", [System.StringComparison]::Ordinal)
    $approvalIndex = $SourceText.IndexOf('$PSCmdlet.ShouldProcess(', [System.StringComparison]::Ordinal)
    $backupIndex = $SourceText.IndexOf('[System.IO.File]::Copy($ImageFile, $backupPath, $false)', [System.StringComparison]::Ordinal)
    return ($previewIndex -ge 0 -and $previewIndex -lt $previewReturnIndex -and $previewReturnIndex -lt $approvalIndex -and $approvalIndex -lt $backupIndex)
}
if (-not (Test-SourceContractOrder -SourceText $productText)) {
    throw 'Static source-contract ordering check failed; inspect preview/approval/backup source order.'
}
# Negative control: simulate an absent backup operation in memory and require
# the source-order assertion to reject it. This does not modify the product file.
$mutatedProductText = $productText.Replace('[System.IO.File]::Copy($ImageFile, $backupPath, $false)', '')
if (Test-SourceContractOrder -SourceText $mutatedProductText) {
    throw 'Static source-contract negative control failed: missing backup operation was accepted.'
}
Write-Host 'Static source-contract checks and missing-backup negative control passed (not runtime safety verification).'

# Source-contract only: enrollment inventory must be read-only metadata and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$enrollmentWiringMarker = '$enrollmentInventory = @(Get-OfflineEnrollmentInventory -HiveName $script:SoftwareHiveName -SubKeyReader {'
$enrollmentContractMarkers = @(
    'function Get-OfflineEnrollmentInventory {'
    'SOURCED MS-MDM-ENROLLMENT-DIAGNOSTICS-024'
    $enrollmentWiringMarker
    'no enrollment state was changed or removed'
)
foreach ($contract in $enrollmentContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected enrollment inventory token not found: $contract"
    }
}
$enrollmentWiringIndex = $productText.IndexOf($enrollmentWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndex = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($enrollmentWiringIndex -lt 0 -or $policyWriteIndex -lt 0 -or $enrollmentWiringIndex -ge $policyWriteIndex) {
    throw 'Static source-contract ordering check failed: enrollment inventory must be wired before policy writes.'
}
$mutatedEnrollmentText = $productText.Replace($enrollmentWiringMarker, '')
$mutatedWiringIndex = $mutatedEnrollmentText.IndexOf($enrollmentWiringMarker, [System.StringComparison]::Ordinal)
$mutatedPolicyIndex = $mutatedEnrollmentText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedWiringIndex -lt 0 -or $mutatedPolicyIndex -lt 0 -or $mutatedWiringIndex -ge $mutatedPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing enrollment wiring was accepted.'
}
Write-Host 'Static enrollment-inventory source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: Winlogon persistence inventory must be read-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$winlogonPersistenceWiringMarker = '$winlogonPersistenceInventory = @(Get-OfflineWinlogonPersistenceInventory -HiveName $script:SoftwareHiveName -KeyReader {'
$winlogonPersistenceContractMarkers = @(
    'function Get-OfflineWinlogonPersistenceInventory {'
    'Winlogon Shell/Userinit/Taskman'
    $winlogonPersistenceWiringMarker
    'no logon configuration was changed or classified'
)
foreach ($contract in $winlogonPersistenceContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected Winlogon persistence token not found: $contract"
    }
}
$winlogonPersistenceWiringIndex = $productText.IndexOf($winlogonPersistenceWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndex = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($winlogonPersistenceWiringIndex -lt 0 -or $policyWriteIndex -lt 0 -or $winlogonPersistenceWiringIndex -ge $policyWriteIndex) {
    throw 'Static source-contract ordering check failed: Winlogon persistence inventory must be wired before policy writes.'
}
$mutatedWinlogonPersistenceText = $productText.Replace($winlogonPersistenceWiringMarker, '')
$mutatedWinlogonWiringIndex = $mutatedWinlogonPersistenceText.IndexOf($winlogonPersistenceWiringMarker, [System.StringComparison]::Ordinal)
$mutatedWinlogonPolicyIndex = $mutatedWinlogonPersistenceText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedWinlogonWiringIndex -lt 0 -or $mutatedWinlogonPolicyIndex -lt 0 -or $mutatedWinlogonWiringIndex -ge $mutatedWinlogonPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing Winlogon persistence wiring was accepted.'
}
Write-Host 'Static Winlogon-persistence source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: LSA SSP/AP persistence inventory must be read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$lsaWiringMarker = '$lsaInventory = @(Get-OfflineLsaPersistenceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {'
$lsaContractMarkers = @(
    'function Get-OfflineLsaPersistenceInventory {'
    'LSA SSP/AP package lists'
    $lsaWiringMarker
    'no LSA configuration was changed or classified'
)
foreach ($contract in $lsaContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected LSA persistence token not found: $contract"
    }
}
$lsaWiringIndex = $productText.IndexOf($lsaWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndex = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($lsaWiringIndex -lt 0 -or $wpbtPolicyIndex -lt 0 -or $lsaWiringIndex -ge $wpbtPolicyIndex) {
    throw 'Static source-contract ordering check failed: LSA persistence inventory must be wired before WPBT write.'
}
$mutatedLsaText = $productText.Replace($lsaWiringMarker, '')
$mutatedLsaWiringIndex = $mutatedLsaText.IndexOf($lsaWiringMarker, [System.StringComparison]::Ordinal)
$mutatedWpbtPolicyIndex = $mutatedLsaText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedLsaWiringIndex -lt 0 -or $mutatedWpbtPolicyIndex -lt 0 -or $mutatedLsaWiringIndex -ge $mutatedWpbtPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing LSA persistence wiring was accepted.'
}
Write-Host 'Static LSA-persistence source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: print-monitor inventory must be read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$printMonitorWiringMarker = '$printMonitorInventory = @(Get-OfflinePrintMonitorInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {'
$printMonitorContractMarkers = @(
    'function Get-OfflinePrintMonitorInventory {'
    'print monitors'
    $printMonitorWiringMarker
    'no print configuration was changed or classified'
)
foreach ($contract in $printMonitorContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected print-monitor token not found: $contract"
    }
}
$printMonitorWiringIndex = $productText.IndexOf($printMonitorWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndex = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($printMonitorWiringIndex -lt 0 -or $wpbtPolicyIndex -lt 0 -or $printMonitorWiringIndex -ge $wpbtPolicyIndex) {
    throw 'Static source-contract ordering check failed: print-monitor inventory must be wired before WPBT write.'
}
$mutatedPrintMonitorText = $productText.Replace($printMonitorWiringMarker, '')
$mutatedPrintMonitorWiringIndex = $mutatedPrintMonitorText.IndexOf($printMonitorWiringMarker, [System.StringComparison]::Ordinal)
$mutatedWpbtPolicyIndex = $mutatedPrintMonitorText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedPrintMonitorWiringIndex -lt 0 -or $mutatedWpbtPolicyIndex -lt 0 -or $mutatedPrintMonitorWiringIndex -ge $mutatedWpbtPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing print-monitor wiring was accepted.'
}
Write-Host 'Static print-monitor source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: W32Time time-provider inventory must be read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$timeProviderWiringMarker = '$timeProviderInventory = @(Get-OfflineTimeProviderInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {'
$timeProviderContractMarkers = @(
    'function Get-OfflineTimeProviderInventory {'
    'W32Time time providers'
    $timeProviderWiringMarker
    'no time-provider configuration was changed or classified'
)
foreach ($contract in $timeProviderContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected time-provider token not found: $contract"
    }
}
$timeProviderWiringIndex = $productText.IndexOf($timeProviderWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndex = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($timeProviderWiringIndex -lt 0 -or $wpbtPolicyIndex -lt 0 -or $timeProviderWiringIndex -ge $wpbtPolicyIndex) {
    throw 'Static source-contract ordering check failed: time-provider inventory must be wired before WPBT write.'
}
$mutatedTimeProviderText = $productText.Replace($timeProviderWiringMarker, '')
$mutatedTimeProviderWiringIndex = $mutatedTimeProviderText.IndexOf($timeProviderWiringMarker, [System.StringComparison]::Ordinal)
$mutatedWpbtPolicyIndex = $mutatedTimeProviderText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedTimeProviderWiringIndex -lt 0 -or $mutatedWpbtPolicyIndex -lt 0 -or $mutatedTimeProviderWiringIndex -ge $mutatedWpbtPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing time-provider wiring was accepted.'
}
Write-Host 'Static time-provider source-contract checks and negative control passed (not runtime safety verification).'

$negativeTokens = $null
$negativeErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput(
    'function Broken { if (',
    [ref] $negativeTokens,
    [ref] $negativeErrors
)
if ($negativeErrors.Count -eq 0) {
    throw 'Parser negative control failed: deliberately malformed syntax was accepted.'
}
Write-Host 'Parser negative control passed: malformed syntax was rejected.'
