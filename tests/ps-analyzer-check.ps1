#Requires -Version 5.1
<#
.SYNOPSIS
    R2 (PSScriptAnalyzer) gate for the Windows PowerShell 5.1 product scripts.
.DESCRIPTION
    Analyses WIM-Servicer-0.1.0.ps1, Invoke-EnrollmentRemediation.ps1 and
    src/HardeningHelpers.psm1 against the repo settings
    (PSScriptAnalyzerSettings.psd1: PSUseCompatibleSyntax targeting 5.1 and
    PSUseCompatibleCommands targeting the 5.1 framework profile).

    The gate runs a negative control first: an intentional PS 7-only syntax fixture
    ($x = $a ?? $b) must be flagged by PSUseCompatibleSyntax. Findings are reported
    via stdout as well as ::warning:: annotations; the gate fails on Error-severity
    findings. This is a static-analysis gate, not a substitute for the R7 Windows gate.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$settingsPath = Join-Path $root 'PSScriptAnalyzerSettings.psd1'
if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
    throw "Settings file not found: $settingsPath"
}

$productFiles = @(
    (Join-Path $root 'WIM-Servicer-0.1.0.ps1'),
    (Join-Path $root 'Invoke-EnrollmentRemediation.ps1'),
    (Join-Path $root 'src\HardeningHelpers.psm1')
)
foreach ($f in $productFiles) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Product file not found: $f" }
}

# Negative control: an intentional PS 7-only syntax fixture must be flagged.
$negativePath = Join-Path $env:TEMP ('pssa-neg-' + [guid]::NewGuid().ToString('N') + '.ps1')
try {
    Set-Content -LiteralPath $negativePath -Value '$x = $a ?? $b' -Encoding ASCII
    $negative = Invoke-ScriptAnalyzer -Path $negativePath -Settings $settingsPath
    $negativeFlagged = $negative | Where-Object { $_.RuleName -eq 'PSUseCompatibleSyntax' }
    if (-not $negativeFlagged) {
        throw 'R2 negative control FAILED: PS 7-only syntax fixture was accepted.'
    }
    Write-Host 'R2 negative control passed: PSUseCompatibleSyntax flagged the PS 7-only fixture.'
}
finally {
    if (Test-Path -LiteralPath $negativePath) { Remove-Item -LiteralPath $negativePath -Force }
}

$findings = @()
foreach ($f in $productFiles) {
    $findings += @(Invoke-ScriptAnalyzer -Path $f -Settings $settingsPath)
}
Write-Host "R2 diagnostics: $($findings.Count) finding(s)"
foreach ($finding in $findings) {
    $firstLine = $finding.Message.Split("`n")[0]
    Write-Host ("  [{0}] {1} ({2}): {3}" -f $finding.Severity, $finding.RuleName, $finding.ScriptName, $firstLine)
    $annotation = ("{0}: {1} line {2}: {3}" -f $finding.RuleName, $finding.ScriptName, $finding.Line, $firstLine).Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Output "::warning title=PSScriptAnalyzer::$annotation"
}

$scriptErrors = @($findings | Where-Object { $_.Severity -eq 'Error' })
if ($scriptErrors.Count -gt 0) {
    $summary = ($scriptErrors | ForEach-Object { "$($_.RuleName) $($_.ScriptName):$($_.Line)" }) -join '; '
    throw "R2 failed: $($scriptErrors.Count) Error-severity finding(s): $summary"
}
Write-Host 'R2 passed: no Error-severity findings on product files.'
