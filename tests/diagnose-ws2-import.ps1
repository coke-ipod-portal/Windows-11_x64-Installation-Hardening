<#
.SYNOPSIS
    Diagnostic: import the WS2 shared helper module exactly as tests/WS2.Remediation.Tests.ps1 does.
.DESCRIPTION
    Mirrors the BeforeAll import path resolution of the Pester test file (Get-Location-based).
    Prints the import result and each exported pure helper; exits nonzero on failure.
    NOT a product test; a temporary R4 diagnostic.
#>
$ErrorActionPreference = 'Stop'
$resolvedModule = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) 'src\HardeningHelpers.psm1'))
Write-Host "module path: $resolvedModule"
if (-not (Test-Path -LiteralPath $resolvedModule -PathType Leaf)) {
    throw "WS2 helper module not found at: $resolvedModule"
}
$mod = Import-Module -Name $resolvedModule -Force -PassThru
Write-Host "import OK: $($mod.Name) $($mod.Version)"
Write-Host "New-HardeningRunId: $(New-HardeningRunId)"
Write-Host "Get-Sha256StringHex: $(Get-Sha256StringHex -Text 'hello')"
Write-Host "Get-Sha256FileHex: $(Get-Sha256FileHex -Path (Join-Path (Get-Location) 'README.md'))"
$tmp = Join-Path $env:TEMP ('ws2-diag-' + [guid]::NewGuid().ToString('N') + '.json')
Export-EvidenceManifest -ManifestPath $tmp -Manifest @{ run = 'diag'; ok = $true }
$raw = [System.IO.File]::ReadAllBytes($tmp)
Write-Host "first byte: 0x$($raw[0].ToString('x2'))"
Remove-Item -LiteralPath $tmp -Force
Write-Host 'diagnostic import OK'
