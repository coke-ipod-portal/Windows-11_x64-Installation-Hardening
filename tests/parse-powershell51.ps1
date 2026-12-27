$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\WIM-Servicer-2.0.0.ps1'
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
    $details = ($parseErrors | ForEach-Object {
        $message = $_.Message -replace '[\r\n]+', ' '
        if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
        '{0}:{1}:{2} {3}: {4}' -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Extent.EndColumnNumber, $_.ErrorId, $message
    }) -join '; '
    throw "Product script failed Windows PowerShell parsing: $details"
}
Write-Host 'Product script parsed successfully with Windows PowerShell parser.'

$previewHarnessPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'preview-powershell51.ps1'))
if (-not (Test-Path -LiteralPath $previewHarnessPath -PathType Leaf)) {
    throw "Preview harness not found: $previewHarnessPath"
}
$previewTokens = $null
$previewParseErrors = $null
$previewAst = [System.Management.Automation.Language.Parser]::ParseFile(
    $previewHarnessPath,
    [ref] $previewTokens,
    [ref] $previewParseErrors
)
if ($previewParseErrors.Count -ne 0) {
    $previewDetails = ($previewParseErrors | ForEach-Object { $_.Message }) -join '; '
    throw "Windows preview harness failed Windows PowerShell parsing: $previewDetails"
}
Write-Host 'Windows preview harness parsed successfully with Windows PowerShell parser.'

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

    # The in-file WS2 helpers can use ShouldProcess before WS1 dispatch. Assess
    # only the operational block; the standalone marker is shared with portable tests.
    $mainMarker = '# Main'
    $mainIndex = $SourceText.IndexOf($mainMarker, [System.StringComparison]::Ordinal)
    if ($mainIndex -lt 0) { return $false }
    $mainText = $SourceText.Substring($mainIndex)
    $previewIndex = $mainText.IndexOf('if ($WhatIfPreference) {', [System.StringComparison]::Ordinal)
    $previewReturnIndex = $mainText.IndexOf("Write-StatusLog 'Preview only: no log, backup, directory, mount or registry writes.'", [System.StringComparison]::Ordinal)
    $approvalIndex = $mainText.IndexOf('$PSCmdlet.ShouldProcess(', [System.StringComparison]::Ordinal)
    $backupIndex = $mainText.IndexOf('[System.IO.File]::Copy($ImageFile, $backupPath, $false)', [System.StringComparison]::Ordinal)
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

# Negative control: -Force must remain rejected (backup overwrite safety).
$forceRejectionMarker = 'if ($Force) { throw ''-Force is no longer supported: backups are never overwritten. Preserve the existing backup and use a new WIM copy.'' }'
if ($productText.IndexOf($forceRejectionMarker, [System.StringComparison]::Ordinal) -lt 0) {
    throw "Static source-contract check failed: expected -Force rejection token not found: $forceRejectionMarker"
}
$mutatedForceText = $productText.Replace($forceRejectionMarker, '')
if ($mutatedForceText.IndexOf($forceRejectionMarker, [System.StringComparison]::Ordinal) -ge 0) {
    throw 'Static source-contract negative control failed: -Force rejection marker removal did not mutate source as expected.'
}
# The required-contract presence check must reject the mutated source.
$forceStillPresent = $false
foreach ($contract in $requiredContracts) {
    if ($contract.IndexOf('-Force is no longer supported', [System.StringComparison]::Ordinal) -ge 0) {
        $forceStillPresent = $mutatedForceText.IndexOf($contract, [System.StringComparison]::Ordinal) -ge 0
    }
}
if ($forceStillPresent) {
    throw 'Static source-contract negative control failed: missing -Force rejection was accepted.'
}
Write-Host 'Static source-contract checks and missing-backup/-Force-rejection negative controls passed (not runtime safety verification).'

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

# Source-contract only: Run/RunOnce inventory must remain read-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$runKeyWiringMarker = '$runKeyInventory = @(Get-OfflineRunKeyInventory -HiveName $script:SoftwareHiveName -KeyReader {'
$runKeyContractMarkers = @(
    'function Get-OfflineRunKeyInventory {'
    $runKeyWiringMarker
    'no registry value was changed or classified'
)
foreach ($contract in $runKeyContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected Run/RunOnce token not found: $contract"
    }
}
$runKeyWiringIndex = $productText.IndexOf($runKeyWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexRunKey = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($runKeyWiringIndex -lt 0 -or $policyWriteIndexRunKey -lt 0 -or $runKeyWiringIndex -ge $policyWriteIndexRunKey) {
    throw 'Static source-contract ordering check failed: Run/RunOnce inventory must be wired before policy writes.'
}
$mutatedRunKeyText = $productText.Replace($runKeyWiringMarker, '')
$mutatedRunKeyWiringIndex = $mutatedRunKeyText.IndexOf($runKeyWiringMarker, [System.StringComparison]::Ordinal)
$mutatedRunKeyPolicyIndex = $mutatedRunKeyText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedRunKeyWiringIndex -lt 0 -or $mutatedRunKeyPolicyIndex -lt 0 -or $mutatedRunKeyWiringIndex -ge $mutatedRunKeyPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing Run/RunOnce wiring was accepted.'
}
Write-Host 'Static Run/RunOnce source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: shell-folder inventory must remain read-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$shellFolderWiringMarker = '$shellFolderInventory = @(Get-OfflineShellFolderInventory -HiveName $script:SoftwareHiveName -KeyReader {'
$shellFolderContractMarkers = @(
    'function Get-OfflineShellFolderInventory {'
    $shellFolderWiringMarker
    'paths not expanded or followed'
)
foreach ($contract in $shellFolderContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected shell-folder token not found: $contract"
    }
}
$shellFolderWiringIndex = $productText.IndexOf($shellFolderWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexShellFolder = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($shellFolderWiringIndex -lt 0 -or $policyWriteIndexShellFolder -lt 0 -or $shellFolderWiringIndex -ge $policyWriteIndexShellFolder) {
    throw 'Static source-contract ordering check failed: shell-folder inventory must be wired before policy writes.'
}
$mutatedShellFolderText = $productText.Replace($shellFolderWiringMarker, '')
$mutatedShellFolderWiringIndex = $mutatedShellFolderText.IndexOf($shellFolderWiringMarker, [System.StringComparison]::Ordinal)
$mutatedShellFolderPolicyIndex = $mutatedShellFolderText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedShellFolderWiringIndex -lt 0 -or $mutatedShellFolderPolicyIndex -lt 0 -or $mutatedShellFolderWiringIndex -ge $mutatedShellFolderPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing shell-folder wiring was accepted.'
}
Write-Host 'Static shell-folder source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: certificate-store inventory must remain name-only/read-only
# and wired before policy writes. Does not execute the script or prove runtime behavior.
$certificateWiringMarker = '$certificateInventory = @(Get-OfflineCertificateInventory -HiveName $script:SoftwareHiveName -SubKeyReader {'
$certificateContractMarkers = @(
    'function Get-OfflineCertificateInventory {'
    $certificateWiringMarker
    'no certificate data read, trust assessed, or entries changed'
)
foreach ($contract in $certificateContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected certificate-inventory token not found: $contract"
    }
}
$certificateWiringIndex = $productText.IndexOf($certificateWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexCertificate = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($certificateWiringIndex -lt 0 -or $policyWriteIndexCertificate -lt 0 -or $certificateWiringIndex -ge $policyWriteIndexCertificate) {
    throw 'Static source-contract ordering check failed: certificate inventory must be wired before policy writes.'
}
$mutatedCertificateText = $productText.Replace($certificateWiringMarker, '')
$mutatedCertificateWiringIndex = $mutatedCertificateText.IndexOf($certificateWiringMarker, [System.StringComparison]::Ordinal)
$mutatedCertificatePolicyIndex = $mutatedCertificateText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedCertificateWiringIndex -lt 0 -or $mutatedCertificatePolicyIndex -lt 0 -or $mutatedCertificateWiringIndex -ge $mutatedCertificatePolicyIndex)) {
    throw 'Static source-contract negative control failed: missing certificate-inventory wiring was accepted.'
}
Write-Host 'Static certificate-inventory source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: AppInit-related inventory must remain read-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$appInitWiringMarker = '$appInitInventory = @(Get-OfflineRegistryValueInventory -HiveName $script:SoftwareHiveName -KeyPath $appInitKeyPath -KeyReader {'
$appInitContractMarkers = @(
    '$appInitKeyPath = ''Microsoft\Windows NT\CurrentVersion\Windows'''
    $appInitWiringMarker
    'no DLL or load setting was classified or changed'
)
foreach ($contract in $appInitContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected AppInit token not found: $contract"
    }
}
$appInitWiringIndex = $productText.IndexOf($appInitWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexAppInit = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($appInitWiringIndex -lt 0 -or $policyWriteIndexAppInit -lt 0 -or $appInitWiringIndex -ge $policyWriteIndexAppInit) {
    throw 'Static source-contract ordering check failed: AppInit inventory must be wired before policy writes.'
}
$mutatedAppInitText = $productText.Replace($appInitWiringMarker, '')
$mutatedAppInitWiringIndex = $mutatedAppInitText.IndexOf($appInitWiringMarker, [System.StringComparison]::Ordinal)
$mutatedAppInitPolicyIndex = $mutatedAppInitText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedAppInitWiringIndex -lt 0 -or $mutatedAppInitPolicyIndex -lt 0 -or $mutatedAppInitWiringIndex -ge $mutatedAppInitPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing AppInit wiring was accepted.'
}
Write-Host 'Static AppInit source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: AutoLogon inventory must remain metadata-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$autoLogonWiringMarker = '$autoLogonInventory = @(Get-OfflineAutoLogonInventory -HiveName $script:SoftwareHiveName -KeyReader {'
$autoLogonContractMarkers = @(
    'function Get-OfflineAutoLogonInventory {'
    $autoLogonWiringMarker
    'Value data is deliberately omitted; no logon configuration was changed.'
)
foreach ($contract in $autoLogonContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected AutoLogon token not found: $contract"
    }
}
$autoLogonWiringIndex = $productText.IndexOf($autoLogonWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexAutoLogon = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($autoLogonWiringIndex -lt 0 -or $policyWriteIndexAutoLogon -lt 0 -or $autoLogonWiringIndex -ge $policyWriteIndexAutoLogon) {
    throw 'Static source-contract ordering check failed: AutoLogon inventory must be wired before policy writes.'
}
$mutatedAutoLogonText = $productText.Replace($autoLogonWiringMarker, '')
$mutatedAutoLogonWiringIndex = $mutatedAutoLogonText.IndexOf($autoLogonWiringMarker, [System.StringComparison]::Ordinal)
$mutatedAutoLogonPolicyIndex = $mutatedAutoLogonText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedAutoLogonWiringIndex -lt 0 -or $mutatedAutoLogonPolicyIndex -lt 0 -or $mutatedAutoLogonWiringIndex -ge $mutatedAutoLogonPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing AutoLogon wiring was accepted.'
}
Write-Host 'Static AutoLogon source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: IFEO inventory must remain read-only and wired
# before policy writes. Does not execute the script or prove runtime behavior.
$ifeoWiringMarker = '$ifeoRows = @(Get-OfflineRegistryPathInventory -HiveName $script:SoftwareHiveName -RootPath $ifeoRoot -SubKeyReader {'
$ifeoContractMarkers = @(
    $ifeoWiringMarker
    'no launch configuration was classified or changed.'
)
foreach ($contract in $ifeoContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected IFEO token not found: $contract"
    }
}
$ifeoWiringIndex = $productText.IndexOf($ifeoWiringMarker, [System.StringComparison]::Ordinal)
$policyWriteIndexIfeo = $productText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if ($ifeoWiringIndex -lt 0 -or $policyWriteIndexIfeo -lt 0 -or $ifeoWiringIndex -ge $policyWriteIndexIfeo) {
    throw 'Static source-contract ordering check failed: IFEO inventory must be wired before policy writes.'
}
$mutatedIfeoText = $productText.Replace($ifeoWiringMarker, '')
$mutatedIfeoWiringIndex = $mutatedIfeoText.IndexOf($ifeoWiringMarker, [System.StringComparison]::Ordinal)
$mutatedIfeoPolicyIndex = $mutatedIfeoText.IndexOf('foreach ($policy in $catalog) {', [System.StringComparison]::Ordinal)
if (-not ($mutatedIfeoWiringIndex -lt 0 -or $mutatedIfeoPolicyIndex -lt 0 -or $mutatedIfeoWiringIndex -ge $mutatedIfeoPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing IFEO wiring was accepted.'
}
Write-Host 'Static IFEO source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: firewall-rule inventory must remain read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$firewallWiringMarker = '$firewallInventory = @(Get-OfflineFirewallRuleInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -KeyReader {'
$firewallContractMarkers = @(
    'function Get-OfflineFirewallRuleInventory {'
    $firewallWiringMarker
    'no rule was created, changed, or evaluated for containment.'
)
foreach ($contract in $firewallContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected FirewallRules token not found: $contract"
    }
}
$firewallWiringIndex = $productText.IndexOf($firewallWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndexFirewall = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($firewallWiringIndex -lt 0 -or $wpbtPolicyIndexFirewall -lt 0 -or $firewallWiringIndex -ge $wpbtPolicyIndexFirewall) {
    throw 'Static source-contract ordering check failed: FirewallRules inventory must be wired before WPBT write.'
}
$mutatedFirewallText = $productText.Replace($firewallWiringMarker, '')
$mutatedFirewallWiringIndex = $mutatedFirewallText.IndexOf($firewallWiringMarker, [System.StringComparison]::Ordinal)
$mutatedFirewallWpbtPolicyIndex = $mutatedFirewallText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedFirewallWiringIndex -lt 0 -or $mutatedFirewallWpbtPolicyIndex -lt 0 -or $mutatedFirewallWiringIndex -ge $mutatedFirewallWpbtPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing FirewallRules wiring was accepted.'
}
Write-Host 'Static FirewallRules source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: service/driver inventory must remain read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$serviceWiringMarker = '$serviceInventory = @(Get-OfflineServiceInventory -HiveName $script:SystemHiveName -ControlSet $controlSet -SubKeyReader {'
$serviceContractMarkers = @(
    'function Get-OfflineServiceInventory {'
    $serviceWiringMarker
    'no service was classified, changed, or removed.'
)
foreach ($contract in $serviceContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected service/driver token not found: $contract"
    }
}
$serviceWiringIndex = $productText.IndexOf($serviceWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndexService = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($serviceWiringIndex -lt 0 -or $wpbtPolicyIndexService -lt 0 -or $serviceWiringIndex -ge $wpbtPolicyIndexService) {
    throw 'Static source-contract ordering check failed: service/driver inventory must be wired before WPBT write.'
}
$mutatedServiceText = $productText.Replace($serviceWiringMarker, '')
$mutatedServiceWiringIndex = $mutatedServiceText.IndexOf($serviceWiringMarker, [System.StringComparison]::Ordinal)
$mutatedServiceWpbtPolicyIndex = $mutatedServiceText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedServiceWiringIndex -lt 0 -or $mutatedServiceWpbtPolicyIndex -lt 0 -or $mutatedServiceWiringIndex -ge $mutatedServiceWpbtPolicyIndex)) {
    throw 'Static source-contract negative control failed: missing service/driver wiring was accepted.'
}
Write-Host 'Static service/driver source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: provisioning inventory must stay metadata-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or open package contents.
$provisioningWiringMarker = '$provisioningInventory = @(Get-OfflineProvisioningPackageInventory -ImageRoot $script:MountDirPath)'
$provisioningContractMarkers = @(
    'function Get-OfflineProvisioningPackageInventory {'
    $provisioningWiringMarker
    'no package contents were opened and no package was changed'
)
foreach ($contract in $provisioningContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected provisioning inventory token not found: $contract"
    }
}
$provisioningWiringIndex = $productText.IndexOf($provisioningWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndexProvisioning = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($provisioningWiringIndex -lt 0 -or $wpbtPolicyIndexProvisioning -lt 0 -or $provisioningWiringIndex -ge $wpbtPolicyIndexProvisioning) {
    throw 'Static source-contract ordering check failed: provisioning inventory must be wired before WPBT write.'
}
$mutatedProvisioningText = $productText.Replace($provisioningWiringMarker, '')
$mutatedProvisioningWiringIndex = $mutatedProvisioningText.IndexOf($provisioningWiringMarker, [System.StringComparison]::Ordinal)
$mutatedProvisioningWpbtIndex = $mutatedProvisioningText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedProvisioningWiringIndex -lt 0 -or $mutatedProvisioningWpbtIndex -lt 0 -or $mutatedProvisioningWiringIndex -ge $mutatedProvisioningWpbtIndex)) {
    throw 'Static source-contract negative control failed: missing provisioning inventory wiring was accepted.'
}
Write-Host 'Static provisioning-inventory source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: default-hive candidate must remain metadata-only and be
# discovered before WPBT/SYSTEM writes. Does not execute the script.
$defaultHiveWiringMarker = '$defaultHiveCandidate = Get-OfflineDefaultHiveCandidate -ImageRoot $script:MountDirPath'
$defaultHiveContractMarkers = @(
    'function Get-OfflineDefaultHiveCandidate {'
    $defaultHiveWiringMarker
    'Default-profile hive candidate (not loaded or validated): '
)
foreach ($contract in $defaultHiveContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected default-hive-candidate token not found: $contract"
    }
}
$defaultHiveWiringIndex = $productText.IndexOf($defaultHiveWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndexDefaultHive = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($defaultHiveWiringIndex -lt 0 -or $wpbtPolicyIndexDefaultHive -lt 0 -or $defaultHiveWiringIndex -ge $wpbtPolicyIndexDefaultHive) {
    throw 'Static source-contract ordering check failed: default-hive-candidate inventory must be wired before WPBT write.'
}
$mutatedDefaultHiveText = $productText.Replace($defaultHiveWiringMarker, '')
$mutatedDefaultHiveWiringIndex = $mutatedDefaultHiveText.IndexOf($defaultHiveWiringMarker, [System.StringComparison]::Ordinal)
$mutatedDefaultHiveWpbtIndex = $mutatedDefaultHiveText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedDefaultHiveWiringIndex -lt 0 -or $mutatedDefaultHiveWpbtIndex -lt 0 -or $mutatedDefaultHiveWiringIndex -ge $mutatedDefaultHiveWpbtIndex)) {
    throw 'Static source-contract negative control failed: missing default-hive-candidate wiring was accepted.'
}
Write-Host 'Static default-hive-candidate source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: startup-folder inventory must remain read-only and wired
# before WPBT/SYSTEM writes. Does not execute the script or prove runtime behavior.
$startupWiringMarker = '$startupInventory = @(Get-OfflineStartupFolderInventory -ImageRoot $script:MountDirPath)'
$startupContractMarkers = @(
    'function Get-OfflineStartupFolderInventory {'
    $startupWiringMarker
    'no shortcut was resolved or launched, and no item was changed.'
)
foreach ($contract in $startupContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected startup-folder token not found: $contract"
    }
}
$startupWiringIndex = $productText.IndexOf($startupWiringMarker, [System.StringComparison]::Ordinal)
$wpbtPolicyIndexStartup = $productText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if ($startupWiringIndex -lt 0 -or $wpbtPolicyIndexStartup -lt 0 -or $startupWiringIndex -ge $wpbtPolicyIndexStartup) {
    throw 'Static source-contract ordering check failed: startup-folder inventory must be wired before WPBT write.'
}
$mutatedStartupText = $productText.Replace($startupWiringMarker, '')
$mutatedStartupWiringIndex = $mutatedStartupText.IndexOf($startupWiringMarker, [System.StringComparison]::Ordinal)
$mutatedStartupWpbtIndex = $mutatedStartupText.IndexOf('$wpbtPolicy = @{ Hive = ''SYSTEM''; Path = "$controlSet\Control\Session Manager"; Name = ''DisableWpbtExecution''', [System.StringComparison]::Ordinal)
if (-not ($mutatedStartupWiringIndex -lt 0 -or $mutatedStartupWpbtIndex -lt 0 -or $mutatedStartupWiringIndex -ge $mutatedStartupWpbtIndex)) {
    throw 'Static source-contract negative control failed: missing startup-folder wiring was accepted.'
}
Write-Host 'Static startup-folder source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: offline hives must be unloaded before DISM /Commit and
# a failed unload must reject commit. Does not execute the script.
# Scoped to the WS1 main flow; the WS2 owner is checked by parse-ws2-powershell51.ps1.
$mainText = $productText.Substring($productText.IndexOf('# Main', [System.StringComparison]::Ordinal))
$softwareDismountMarker = 'Dismount-OfflineHive -HiveName $script:SoftwareHiveName'
$systemDismountMarker = 'Dismount-OfflineHive -HiveName $script:SystemHiveName'
$commitMarker = "'/Commit', '/CheckIntegrity'"
$unloadContractMarkers = @(
    'function Dismount-OfflineHive {'
    $softwareDismountMarker
    $systemDismountMarker
    $commitMarker
)
foreach ($contract in $unloadContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected unload-before-commit token not found: $contract"
    }
}
$systemDismountIndex = $mainText.IndexOf($systemDismountMarker, [System.StringComparison]::Ordinal)
$softwareDismountIndex = $mainText.IndexOf($softwareDismountMarker, [System.StringComparison]::Ordinal)
$commitIndex = $mainText.IndexOf($commitMarker, [System.StringComparison]::Ordinal)
if ($systemDismountIndex -lt 0 -or $softwareDismountIndex -lt 0 -or $commitIndex -lt 0 -or $systemDismountIndex -ge $commitIndex -or $softwareDismountIndex -ge $commitIndex) {
    throw 'Static source-contract ordering check failed: SYSTEM and SOFTWARE hives must be unloaded before DISM commit.'
}
$mutatedUnloadText = $mainText.Remove($softwareDismountIndex, $softwareDismountMarker.Length)
$mutatedSystemDismountIndex = $mutatedUnloadText.IndexOf($systemDismountMarker, [System.StringComparison]::Ordinal)
$mutatedSoftwareDismountIndex = $mutatedUnloadText.IndexOf($softwareDismountMarker, [System.StringComparison]::Ordinal)
$mutatedCommitIndex = $mutatedUnloadText.IndexOf($commitMarker, [System.StringComparison]::Ordinal)
if (-not ($mutatedSystemDismountIndex -lt 0 -or $mutatedSoftwareDismountIndex -lt 0 -or $mutatedCommitIndex -lt 0 -or $mutatedSystemDismountIndex -ge $mutatedCommitIndex -or $mutatedSoftwareDismountIndex -ge $mutatedCommitIndex)) {
    throw 'Static source-contract negative control failed: missing main-flow SOFTWARE dismount was accepted.'
}
Write-Host 'Static unload-before-commit source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: backup copy must be created and hashed before DISM mount.
# Does not execute the script or prove runtime behavior.
$backupCopyMarker = '[System.IO.File]::Copy($ImageFile, $backupPath, $false)'
$mountMarker = 'Invoke-NativeCommand -FilePath $script:DismExe -ArgumentList $mountArgs -Description ''DISM /Mount-Image'''
$backupMountContractMarkers = @(
    $backupCopyMarker
    $mountMarker
)
foreach ($contract in $backupMountContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected backup-before-mount token not found: $contract"
    }
}
$backupCopyIndex = $productText.IndexOf($backupCopyMarker, [System.StringComparison]::Ordinal)
$mountIndex = $productText.IndexOf($mountMarker, [System.StringComparison]::Ordinal)
if ($backupCopyIndex -lt 0 -or $mountIndex -lt 0 -or $backupCopyIndex -ge $mountIndex) {
    throw 'Static source-contract ordering check failed: backup copy must occur before DISM mount.'
}
$mutatedBackupMountText = $productText.Replace($backupCopyMarker, '')
$mutatedBackupCopyIndex = $mutatedBackupMountText.IndexOf($backupCopyMarker, [System.StringComparison]::Ordinal)
$mutatedMountIndex = $mutatedBackupMountText.IndexOf($mountMarker, [System.StringComparison]::Ordinal)
if (-not ($mutatedBackupCopyIndex -lt 0 -or $mutatedMountIndex -lt 0 -or $mutatedBackupCopyIndex -ge $mutatedMountIndex)) {
    throw 'Static source-contract negative control failed: missing backup copy before mount was accepted.'
}
Write-Host 'Static backup-before-mount source-contract checks and negative control passed (not runtime safety verification).'

# Source-contract only: Discard/WhatIf must not take the DISM commit path.
# Does not execute the script or prove runtime behavior.
$doCommitGateMarker = '$doCommit = (-not $Discard) -and (-not $WhatIfPreference)'
$doCommitContractMarkers = @(
    $doCommitGateMarker
    'if ($doCommit) {'
    "'/Commit', '/CheckIntegrity'"
    "DISM /Unmount-Image /Discard'"
)
foreach ($contract in $doCommitContractMarkers) {
    if ($productText.IndexOf($contract, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Static source-contract check failed: expected doCommit-gate token not found: $contract"
    }
}
$doCommitGateIndex = $mainText.IndexOf($doCommitGateMarker, [System.StringComparison]::Ordinal)
$doCommitIfIndex = $mainText.IndexOf('if ($doCommit) {', [System.StringComparison]::Ordinal)
$commitIndexGate = $mainText.IndexOf("'/Commit', '/CheckIntegrity'", [System.StringComparison]::Ordinal)
$discardIndexGate = $mainText.IndexOf("DISM /Unmount-Image /Discard'", [System.StringComparison]::Ordinal)
if ($doCommitGateIndex -lt 0 -or $doCommitIfIndex -lt 0 -or $commitIndexGate -lt 0 -or $discardIndexGate -lt 0 -or -not ($doCommitGateIndex -lt $doCommitIfIndex -and $doCommitIfIndex -lt $commitIndexGate -and $commitIndexGate -lt $discardIndexGate)) {
    throw 'Static source-contract ordering check failed: doCommit gate must guard commit before discard path.'
}
$mutatedDoCommitText = $mainText.Replace($doCommitGateMarker, '')
$mutatedDoCommitGateIndex = $mutatedDoCommitText.IndexOf($doCommitGateMarker, [System.StringComparison]::Ordinal)
$mutatedDoCommitIfIndex = $mutatedDoCommitText.IndexOf('if ($doCommit) {', [System.StringComparison]::Ordinal)
$mutatedCommitIndexGate = $mutatedDoCommitText.IndexOf("'/Commit', '/CheckIntegrity'", [System.StringComparison]::Ordinal)
$mutatedDiscardIndexGate = $mutatedDoCommitText.IndexOf("DISM /Unmount-Image /Discard'", [System.StringComparison]::Ordinal)
if (-not ($mutatedDoCommitGateIndex -lt 0 -or $mutatedDoCommitIfIndex -lt 0 -or $mutatedCommitIndexGate -lt 0 -or $mutatedDiscardIndexGate -lt 0 -or -not ($mutatedDoCommitGateIndex -lt $mutatedDoCommitIfIndex -and $mutatedDoCommitIfIndex -lt $mutatedCommitIndexGate -and $mutatedCommitIndexGate -lt $mutatedDiscardIndexGate))) {
    throw 'Static source-contract negative control failed: missing doCommit gate was accepted.'
}
Write-Host 'Static doCommit-gate source-contract checks and negative control passed (not runtime safety verification).'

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

# Fail-first twins (researched pattern, 2026-12-16): prove this gate is
# sensitive to the two classes a pwsh-only CI would never see.
# Class 1 - PS7-only syntax: ternary and ?? must be REJECTED by the 5.1
# parser, and (executable caveat) pwsh must ACCEPT them - that asymmetry is
# exactly why a pwsh parse result is never labeled Windows PowerShell 5.1.
foreach ($ps7Sample in @(
    'function T7 { $x = $true ? 1 : 0 }',
    'function T7 { $x = $null ?? 1 }'
)) {
    $t7 = $null
    $e7 = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($ps7Sample, [ref] $t7, [ref] $e7)
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        if ($e7.Count -eq 0) {
            throw "Fail-first twin failed: Windows PowerShell accepted PS7-only syntax: $ps7Sample"
        }
    } elseif ($e7.Count -ne 0) {
        throw "Fail-first twin failed: pwsh rejected its own syntax (gate misconfigured): $ps7Sample"
    }
}
Write-Host 'PS7-syntax fail-first twins passed (5.1 rejects / pwsh accepts - weaker-rung caveat is executable).'

# Class 2 - encoding: a BOM-less non-ASCII byte sequence in a double-quoted
# string must fail the 5.1 parser when the ANSI code page is 1252 (the UTF-8
# em dash decodes to U+201D, which closes the string early). On any other
# code page or under pwsh the twin is SKIPPED with an explicit message -
# a UTF-8 runner would make the assertion vacuous, so it never pretends to run.
if ($PSVersionTable.PSEdition -eq 'Desktop' -and [System.Text.Encoding]::Default.CodePage -eq 1252) {
    $encTwinPath = Join-Path $env:TEMP ('enc-twin-' + [guid]::NewGuid().ToString('N') + '.ps1')
    try {
        $ascii = [System.Text.Encoding]::ASCII
        $bytes = $ascii.GetBytes('Write-Host "a ') + [byte[]] (0xE2, 0x80, 0x94) + $ascii.GetBytes(' b"')
        [System.IO.File]::WriteAllBytes($encTwinPath, $bytes)
        $et = $null
        $ee = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($encTwinPath, [ref] $et, [ref] $ee)
        if ($ee.Count -eq 0) {
            throw 'Encoding fail-first twin failed: 5.1 parser accepted BOM-less non-ASCII text under ANSI 1252.'
        }
        Write-Host 'Encoding fail-first twin passed: BOM-less non-ASCII rejected under ANSI 1252.'
    } finally {
        if (Test-Path -LiteralPath $encTwinPath) { Remove-Item -LiteralPath $encTwinPath -Force }
    }
} else {
    $cp = [System.Text.Encoding]::Default.CodePage
    Write-Host "Encoding fail-first twin SKIPPED: needs Desktop + ANSI 1252 (this run: $($PSVersionTable.PSEdition), code page $cp)."
}
