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
