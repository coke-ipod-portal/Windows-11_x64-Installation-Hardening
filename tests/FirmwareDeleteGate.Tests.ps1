<#
.SYNOPSIS
    Pester contracts for the A-001 firmware-delete allow-list and scope validator.
.DESCRIPTION
    Dot-sources the product (definitions only) and exercises Resolve-FirmwareDeleteScope.
    No firmware, registry, image or endpoint is touched. Run on Windows CI or a
    Windows host with Pester 5:  Invoke-Pester -Path tests/FirmwareDeleteGate.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'
$global:FwDeleteRepoRoot = Split-Path -Parent $PSScriptRoot
$global:FwDeleteProduct = Join-Path $global:FwDeleteRepoRoot 'WIM-Servicer-2.0.0.ps1'
if (-not (Test-Path -LiteralPath $global:FwDeleteProduct -PathType Leaf)) { throw 'WIM product script missing.' }

Describe 'A-001 firmware-delete allow-list' {
    # Pester 5 runs It bodies in the run phase, so definitions are loaded here, not at file
    # top level (discovery phase). Dot-sourcing is definitions-only, as in the product's own tests.
    BeforeAll {
        . $global:FwDeleteProduct
    }

    It 'contains exactly the five authorised variables with their namespaces' {
        $pairs = @($script:FirmwareDeleteAllowList | ForEach-Object { $_.Namespace + ':' + $_.Name } | Sort-Object)
        $pairs.Count | Should -Be 5
        $pairs | Should -Contain '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}:FORCED_NETWORK_FLAG'
        $pairs | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkId'
        $pairs | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkJwtCompressed'
        $pairs | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkJwtLastWrite'
        $pairs | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkCreationTimeUtc'
    }

    It 'resolves an exact authorised name' {
        $r = Resolve-FirmwareDeleteScope -Names @('DeviceLinkId')
        @($r).Count | Should -Be 1
        $r[0].Name | Should -Be 'DeviceLinkId'
    }

    It 'refuses the unverified older names' {
        { Resolve-FirmwareDeleteScope -Names @('DeviceLinkBlob') } | Should -Throw '*allow-list*'
        { Resolve-FirmwareDeleteScope -Names @('DeviceLinkUtc') } | Should -Throw '*allow-list*'
    }

    It 'refuses a case variant' {
        { Resolve-FirmwareDeleteScope -Names @('deviceLinkId') } | Should -Throw '*allow-list*'
    }

    It 'refuses an empty request' {
        { Resolve-FirmwareDeleteScope -Names @() } | Should -Throw '*empty*'
    }

    It 'refuses a duplicate name' {
        { Resolve-FirmwareDeleteScope -Names @('DeviceLinkId', 'DeviceLinkId') } | Should -Throw '*duplicate*'
    }

    It 'refuses a request that mixes an authorised and an unlisted name' {
        { Resolve-FirmwareDeleteScope -Names @('DeviceLinkId', 'SecureBoot') } | Should -Throw '*allow-list*'
    }
}
