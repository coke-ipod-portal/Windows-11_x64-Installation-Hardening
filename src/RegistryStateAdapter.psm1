<#
.SYNOPSIS
    Compatibility/test forwarding shim for the canonical WS2 registry adapter.
.DESCRIPTION
    The implementation and its allow-list live only in WIM-Servicer-0.1.0.ps1.
    Dot-sourcing that file loads definitions only. No registry operation occurs here.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$product = Join-Path (Split-Path -Parent $PSScriptRoot) 'WIM-Servicer-0.1.0.ps1'
if (-not (Test-Path -LiteralPath $product -PathType Leaf)) { throw "Canonical WIM/WS2 script not found: $product" }
. $product
Export-ModuleMember -Function @(
    'Assert-AllowListedPolicyValue', 'Read-RegistryPolicyValueState', 'Save-RegistryPolicyValueSnapshot',
    'Set-RegistryPolicyValueState', 'Remove-RegistryPolicyValueState', 'Remove-NewEmptyRegistryPolicyKey',
    'Restore-RegistryPolicyValueSnapshot'
)
