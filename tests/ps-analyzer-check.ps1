#Requires -Version 5.1
<#
.SYNOPSIS
    R2 (PSScriptAnalyzer) gate for the Windows PowerShell 5.1 product script.
.DESCRIPTION
    Analyses WIM-Servicer-0.1.0.ps1 (the single permitted production script) and the
    .ps1 harnesses in tests/ against the repo settings (PSScriptAnalyzerSettings.psd1).

    The gate fails the build on ANY R2 finding on the product and test files. Findings are
    reported via stdout as well as ::warning:: annotations so CI surfaces them.

    Negative controls (both must fail loudly - the gate must NOT pass silently):
      1. Malformed settings  -> Invoke-ScriptAnalyzer must throw.
      2. Finding present     -> an override-settings run of a fixture that triggers a
                               real PSUseCompatibleSyntax diagnostic ([MyClass]::new()
                               targeted at 3.0 - unsupported syntax for that target)
                               must return a diagnostic. This path (constructor flag for
                               3/4 targets) is unguarded in the net462 build and works
                               under PS 5.1.

    Runtime caveat (honest): under PS 5.1 (net462 build of PSScriptAnalyzer)
    PSUseCompatibleSyntax cannot flag PS 7-only syntax - those rules are net8-only
    (`#if PSV7`) and the PS 5.1 parser cannot even parse the constructs. Syntax
    compatibility is therefore enforced by the R1 parse harness (tests/parse-*.ps1)
    and the banned-construct detector (tests/test_ws2_source_contract.py); the R2
    command-compatibility gate below is the static-analysis component that works here.
.NOTES
    This is a static-analysis gate, not a substitute for the R7 Windows gate.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$settingsPath = Join-Path $root 'PSScriptAnalyzerSettings.psd1'
if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
    throw "Settings file not found: $settingsPath"
}

$productFiles = @(
    (Join-Path $root 'WIM-Servicer-0.1.0.ps1')
)
$testsDir = Join-Path $root 'tests'
$testsPs1 = @(Get-ChildItem -LiteralPath $testsDir -Filter '*.ps1' -File | ForEach-Object { $_.FullName })
$productFiles += $testsPs1

# Repository review P6-20 mitigation (single-file spec prevents a payload module):
# extract the emitted first-boot payload here-string and analyse it as real code,
# so the payload body is no longer invisible to R2 just because it ships inside a
# here-string. The terminator line (^'@) cannot occur inside the payload - the
# product script itself would not parse if it did.
$productText = Get-Content -LiteralPath $productFiles[0] -Raw
$payloadMatch = [regex]::Match($productText, "(?sm)\$payloadTemplate = @'\r?\n(.*?)\r?\n^'@")
if (-not $payloadMatch.Success) { throw 'R2 payload extraction failed: payloadTemplate here-string not found.' }
$payloadExtractPath = Join-Path ([System.IO.Path]::GetTempPath()) ('wimservicer-payload-' + [guid]::NewGuid().ToString('N') + '.ps1')
Set-Content -LiteralPath $payloadExtractPath -Value $payloadMatch.Groups[1].Value -Encoding UTF8
$productFiles += $payloadExtractPath

foreach ($f in $productFiles) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Product file not found: $f" }
}

# Negative control 1: a malformed settings file must fail the gate.
$badSettingsPath = Join-Path ([System.IO.Path]::GetTempPath()) ('pssa-bad-' + [guid]::NewGuid().ToString('N') + '.psd1')
try {
    Set-Content -LiteralPath $badSettingsPath -Value '$this = [this is not valid powershell' -Encoding ASCII
    $threw = $false
    try {
        $null = Invoke-ScriptAnalyzer -Path $productFiles[0] -Settings $badSettingsPath
    } catch {
        $threw = $true
    }
    if (-not $threw) {
        throw 'R2 negative control 1 FAILED: Invoke-ScriptAnalyzer accepted a malformed settings file.'
    }
    Write-Host 'R2 negative control passed (malformed settings rejected).'
} finally {
    if (Test-Path -LiteralPath $badSettingsPath) { Remove-Item -LiteralPath $badSettingsPath -Force }
}

# Negative control 2: a real finding must be produced by the analyzer.
# Edition-aware (2026-12-16): under Windows PowerShell 5.1 (net462 build) the
# constructor-vs-3.0 flag fires; under pwsh (net8 build) the PS7-syntax checks
# gated #if PSV7 fire against a 5.1 target - the exact rule the 5.1 runtime can
# never execute. Each rung proves ITS build detects incompatible syntax.
$fixturePath = Join-Path ([System.IO.Path]::GetTempPath()) ('pssa-neg-' + [guid]::NewGuid().ToString('N') + '.ps1')
try {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Set-Content -LiteralPath $fixturePath -Value '$x = [MyClass]::new()' -Encoding ASCII
        $negSettings = @{ Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('3.0') } } }
        $negExpect = 'a constructor targeted at 3.0'
    } else {
        Set-Content -LiteralPath $fixturePath -Value '$x = $null ?? 1' -Encoding ASCII
        $negSettings = @{ Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') } } }
        $negExpect = 'null-coalescing targeted at 5.1'
    }
    $negativeFindings = @(Invoke-ScriptAnalyzer -Path $fixturePath -Settings $negSettings)
    $negativeFlagged = @($negativeFindings | Where-Object { $_.RuleName -eq 'PSUseCompatibleSyntax' })
    if ($negativeFlagged.Count -lt 1) {
        throw "R2 negative control 2 FAILED: analyzer returned no PSUseCompatibleSyntax finding for $negExpect."
    }
    $negMsg = $negativeFlagged[0].Message.Split("`n")[0]
    Write-Host "R2 negative control passed (finding detected: $negMsg)."
} finally {
    if (Test-Path -LiteralPath $fixturePath) { Remove-Item -LiteralPath $fixturePath -Force }
}

# The gate: analyse product + test files, report everything, fail on any finding.
$findings = @()
foreach ($f in $productFiles) {
    $findings += @(Invoke-ScriptAnalyzer -Path $f -Settings $settingsPath)
}

Write-Host "R2 diagnostics: $($findings.Count) finding(s)"
foreach ($finding in $findings) {
    $firstLine = $finding.Message.Split("`n")[0]
    Write-Host ("  [{0}] {1} ({2}) line {3}: {4}" -f $finding.Severity, $finding.RuleName, $finding.ScriptName, $finding.Line, $firstLine)
    $annotation = ("{0}: {1} line {2}: {3}" -f $finding.RuleName, $finding.ScriptName, $finding.Line, $firstLine).Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Output "::warning title=PSScriptAnalyzer::$annotation"
}

if ($findings.Count -gt 0) {
    $summary = ($findings | ForEach-Object { "$($_.RuleName) $($_.ScriptName):$($_.Line)" }) -join '; '
    throw "R2 failed: $($findings.Count) finding(s): $summary"
}
try { if (Test-Path -LiteralPath $payloadExtractPath) { Remove-Item -LiteralPath $payloadExtractPath -Force -ErrorAction SilentlyContinue } } catch { }
Write-Host 'R2 passed: no findings on product, payload-extraction and test files.'
