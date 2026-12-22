<#
.SYNOPSIS
    Windows PowerShell 5.1 parse + source-contract checks for the single-file product.
.DESCRIPTION
    R1 (parse) and R0-equivalent static contract checks for WIM-Servicer-2.0.0.ps1, the only
    permitted production script (the first-boot payload is emitted from an in-file here-string).
    Runs in CI on windows-latest. Does NOT execute the script or prove runtime/registry/DISM
    behavior. Includes a malformed-syntax negative control.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
# Single-file architecture: all production logic lives in WIM-Servicer-2.0.0.ps1.
$files = @(
    (Join-Path $repoRoot 'WIM-Servicer-2.0.0.ps1')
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
$canonicalMarkers = @(
    'function Assert-NotWs1Parameters'
    'function Assert-NotMountedImagePath'
    'function Get-WS2OfflineRiskGateSummary'
    'function Get-WS2ReEnrollmentPolicyRows'
    'function Invoke-WS2OfflineRemediation'
    'Get-OfflineEnrollmentInventory'
    'Offline WS2 Apply requires both -PlanPath and -PlanHash'
    'function Invoke-WS2ImageTransaction'
    'Dismount-OfflineHive -HiveName $script:SystemHiveName -AllowMissing'
    'Dismount-OfflineHive -HiveName $script:SoftwareHiveName -AllowMissing'
    'New-WimServicerFirstBootPayload'
)

Test-ParseAndContracts -Path $files[0] -RequiredMarkers $canonicalMarkers
$canonicalText = [System.IO.File]::ReadAllText($files[0])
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

# Negative control: removing a required marker must fail the contract check (preserving UTF-8 BOM
# so the failure comes from the missing marker, not from Test-BomPresent).
$mutatedPath = Join-Path $env:TEMP ('ws2-mutated-' + [guid]::NewGuid().ToString('N') + '.ps1')
try {
    $original = [System.IO.File]::ReadAllText($files[0])
    $markerToDrop = 'function Assert-NotWs1Parameters'
    if (-not $original.Contains($markerToDrop)) {
        throw "Negative control precondition failed: marker not present in source: $markerToDrop"
    }
    $mutated = $original.Replace($markerToDrop, 'function Removed-AssertNotWs1Parameters')
    [System.IO.File]::WriteAllText($mutatedPath, $mutated, (New-Object System.Text.UTF8Encoding($true)))
    $threw = $false
    $caughtMessage = ''
    try {
        Test-ParseAndContracts -Path $mutatedPath -RequiredMarkers $canonicalMarkers
    }
    catch {
        $threw = $true
        $caughtMessage = $_.Exception.Message
    }
    if (-not $threw -or $caughtMessage -notmatch 'expected marker not found') {
        throw "Static source-contract negative control failed: expected missing-marker refusal, got: $caughtMessage"
    }
    Write-Host 'Static source-contract negative control passed: missing required marker was rejected.'
}
finally {
    if (Test-Path -LiteralPath $mutatedPath) { Remove-Item -LiteralPath $mutatedPath -Force }
}

Write-Host 'WS2 parse + source-contract checks and negative controls passed (not runtime safety verification).'
