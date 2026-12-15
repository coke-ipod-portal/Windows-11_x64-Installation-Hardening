<#
.SYNOPSIS
    Windows PowerShell 5.1 parse + source-contract checks for the WS2 files.
.DESCRIPTION
    R1 (parse) and R0-equivalent static contract checks for Invoke-EnrollmentRemediation.ps1
    and src/HardeningHelpers.psm1. Runs in CI on windows-latest. Does NOT execute the scripts
    or prove runtime/registry/DISM behavior. Includes a malformed-syntax negative control.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$files = @(
    (Join-Path $repoRoot 'Invoke-EnrollmentRemediation.ps1'),
    (Join-Path $repoRoot 'src\HardeningHelpers.psm1'),
    # The registry adapter performs the only guarded live registry mutations, so it must
    # be inside the same parse + BOM gate as the entry point. It was previously outside.
    (Join-Path $repoRoot 'src\RegistryStateAdapter.psm1'),
    (Join-Path $repoRoot 'WIM-Servicer-0.1.0.ps1')
)

function Test-BomPresent {
    param([string] $Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
}

function Test-ParseAndContracts {
    param(
        [string] $Path,
        [string[]] $RequiredMarkers
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "WS2 script not found: $Path"
    }
    if (-not (Test-BomPresent -Path $Path)) {
        throw "UTF-8 BOM missing on: $Path (PS 5.1 misreads BOM-less UTF-8)."
    }
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref] $tokens, [ref] $parseErrors)
    if ($parseErrors.Count -ne 0) {
        $details = ($parseErrors | ForEach-Object { $_.Message }) -join '; '
        throw "WS2 script failed Windows PowerShell parsing: $details"
    }
    Write-Host "Parsed successfully with Windows PowerShell parser: $Path"
    $text = [System.IO.File]::ReadAllText($Path)
    foreach ($marker in $RequiredMarkers) {
        if ($text.IndexOf($marker, [System.StringComparison]::Ordinal) -lt 0) {
            throw "Static source-contract check failed on ${Path}: expected marker not found: $marker"
        }
    }
}

# Per-file required contract markers (source-contract only; not runtime safety).
$ws2Markers = @(
    '[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = ''High'')]'
    '[string] $ImageRoot'
    'Live-endpoint inventory and remediation are intentionally not exposed'
    '. $product'
    '& $product @forward'
)

$moduleMarkers = @(
    '. $product'
    'New-HardeningRunId'
    'Get-Sha256FileHex'
    'Export-EvidenceManifest'
    'Import-SettingsCatalogue'
    'Export-ModuleMember'
)

$adapterMarkers = @(
    '. $product'
    'Assert-AllowListedPolicyValue'
    'Read-RegistryPolicyValueState'
    'Save-RegistryPolicyValueSnapshot'
    'Restore-RegistryPolicyValueSnapshot'
    'Export-ModuleMember'
)

Test-ParseAndContracts -Path $files[0] -RequiredMarkers $ws2Markers
Test-ParseAndContracts -Path $files[1] -RequiredMarkers $moduleMarkers
Test-ParseAndContracts -Path $files[2] -RequiredMarkers $adapterMarkers
$canonicalMarkers = @(
    'function Assert-NotWs1Parameters'
    'function Assert-NotMountedImagePath'
    'function Get-WS2OfflineRiskGateSummary'
    'function Get-WS2ReEnrollmentPolicyRows'
    'function Invoke-WS2OfflineRemediation'
    'Get-OfflineEnrollmentInventory'
    'Offline WS2 Apply requires both -PlanPath and -PlanHash'
    'Offline WS2 Plan hash mismatch'
    'Dismount-OfflineHive -HiveName $offlineSysHive'
)
Test-ParseAndContracts -Path $files[3] -RequiredMarkers $canonicalMarkers
$canonicalText = [System.IO.File]::ReadAllText($files[3])
foreach ($retiredMarker in @('LiveRemediation', 'Invoke-WS2LiveRemediation', 'Get-WS2LivePolicyRows')) {
    if ($canonicalText.Contains($retiredMarker)) { throw "Retired live WS2 marker still present: $retiredMarker" }
}

# Negative control: a deliberately malformed script body must be rejected by the parser.
$negTokens = $null
$negErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput('function Broken { if (', [ref] $negTokens, [ref] $negErrors)
if ($negErrors.Count -eq 0) {
    throw 'Parser negative control failed: deliberately malformed syntax was accepted.'
}
Write-Host 'Parser negative control passed: malformed syntax was rejected.'

# Negative control: removing a required marker must fail the contract check.
$mutatedPath = Join-Path $env:TEMP ('ws2-mutated-' + [guid]::NewGuid().ToString('N') + '.ps1')
try {
    $original = [System.IO.File]::ReadAllText($files[3])
    $mutated = $original.Replace('WS2 refuses WS1 parameter', 'WS2 does NOT refuse')
    [System.IO.File]::WriteAllText($mutatedPath, $mutated)
    $threw = $false
    try {
        Test-ParseAndContracts -Path $mutatedPath -RequiredMarkers $canonicalMarkers
    }
    catch {
        $threw = $true
    }
    if (-not $threw) {
        throw 'Static source-contract negative control failed: missing WS1-refusal marker was accepted.'
    }
    Write-Host 'Static source-contract negative control passed: missing WS1-refusal marker was rejected.'
}
finally {
    if (Test-Path -LiteralPath $mutatedPath) { Remove-Item -LiteralPath $mutatedPath -Force }
}

Write-Host 'WS2 parse + source-contract checks and negative controls passed (not runtime safety verification).'
