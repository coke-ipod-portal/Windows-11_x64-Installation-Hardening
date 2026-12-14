<#
.SYNOPSIS
    Compatibility/test forwarding shim for canonical helpers in WIM-Servicer-0.1.0.ps1.
.DESCRIPTION
    No production helper bodies are defined here. Dot-sourcing the canonical script
    loads definitions only; this module exports the historical names for tests/callers.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$product = Join-Path (Split-Path -Parent $PSScriptRoot) 'WIM-Servicer-0.1.0.ps1'
if (-not (Test-Path -LiteralPath $product -PathType Leaf)) { throw "Canonical WIM/WS2 script not found: $product" }
. $product
Export-ModuleMember -Function @(
    'New-HardeningRunId', 'Get-FileHashSha256Hex', 'Get-Sha256FileHex', 'Get-Sha256StringHex',
    'Add-FileLine', 'Write-JsonEventLogLine', 'Write-HumanTranscriptLine', 'Export-EvidenceManifest',
    'Import-SettingsCatalogue', 'ConvertTo-RegistryValueSnapshot', 'Get-RegistryValueRestorePlan'
)
