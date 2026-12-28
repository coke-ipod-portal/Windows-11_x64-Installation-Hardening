<#
.SYNOPSIS
    Pester contracts for the A-001 firmware-delete allow-list and scope validator.
.DESCRIPTION
    A child Windows PowerShell process dot-sources the product (definitions only), probes
    Get-FirmwareDeleteAllowList and Resolve-FirmwareDeleteScope, and prints one result line
    per case. The parent asserts on those lines. This follows the child-process pattern of
    WIM-Servicer.DotSource.Tests.ps1, so no Pester scope is shared with the product.
    No firmware, registry, image or endpoint is touched.
    Run on Windows CI or a Windows host with Pester 5:
        Invoke-Pester -Path tests/FirmwareDeleteGate.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'
$global:FwDeleteRepoRoot = Split-Path -Parent $PSScriptRoot
$global:FwDeleteProduct = Join-Path $global:FwDeleteRepoRoot 'WIM-Servicer-2.0.0.ps1'

function global:Invoke-FwDeleteProbe {
    param([string] $ProductPath)
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) { throw 'Windows PowerShell executable missing.' }
    $dir = Join-Path $env:TEMP ('fwgate-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    try {
        $escaped = $ProductPath.Replace("'", "''")
        $wrapper = Join-Path $dir 'probe.ps1'
        $body = @"
`$ErrorActionPreference = 'Stop'
. '$escaped'
Get-FirmwareDeleteAllowList | ForEach-Object { 'ALLOW=' + `$_.Namespace + ':' + `$_.Name }
foreach (`$case in @(
    @{ Id = 'exact'; Names = @('DeviceLinkId') },
    @{ Id = 'blob'; Names = @('DeviceLinkBlob') },
    @{ Id = 'utc'; Names = @('DeviceLinkUtc') },
    @{ Id = 'forced'; Names = @('FORCED_NETWORK_FLAG') },
    @{ Id = 'case'; Names = @('deviceLinkId') },
    @{ Id = 'empty'; Names = @() },
    @{ Id = 'dup'; Names = @('DeviceLinkId', 'DeviceLinkId') },
    @{ Id = 'mixed'; Names = @('DeviceLinkId', 'SecureBoot') }
)) {
    try {
        `$r = Resolve-FirmwareDeleteScope -Names `$case.Names
        'CASE=' + `$case.Id + '|OK|' + `$r.Count + '|' + `$r[0].Name
    }
    catch { 'CASE=' + `$case.Id + '|ERR|' + `$_.Exception.Message }
}
'PROBE_DONE'
"@
        [System.IO.File]::WriteAllText($wrapper, $body, [System.Text.Encoding]::UTF8)
        $saved = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $wrapper 2>&1 | ForEach-Object { $_.ToString() })
            $exit = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $saved }
        return [pscustomobject]@{ ExitCode = $exit; Lines = $output }
    }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

$global:FwDeleteProbe = Invoke-FwDeleteProbe -ProductPath $global:FwDeleteProduct

Describe 'A-001 firmware-delete allow-list and scope validator' {
    It 'probe runs to completion in a child Windows PowerShell' {
        $global:FwDeleteProbe.ExitCode | Should -Be 0 -Because ('child output: ' + (($global:FwDeleteProbe.Lines | Select-Object -Last 25) -join ' || '))
        @($global:FwDeleteProbe.Lines | Where-Object { $_ -eq 'PROBE_DONE' }).Count | Should -Be 1
    }

    It 'allow-list contains exactly the nine authorised namespace/name entries' {
        $allow = @($global:FwDeleteProbe.Lines | Where-Object { $_ -like 'ALLOW=*' } | ForEach-Object { $_.Substring(6) } | Sort-Object)
        $allow.Count | Should -Be 9
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkBlob'
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkUtc'
        $allow | Should -Contain '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}:AUTOPILOT_MARKER'
        $allow | Should -Contain '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}:FORCED_NETWORK_FLAG'
        $allow | Should -Contain '{8be4df61-93ca-11d2-aa0d-00e098032b8c}:FORCED_NETWORK_FLAG'
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkId'
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkJwtCompressed'
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkJwtLastWrite'
        $allow | Should -Contain '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}:DeviceLinkCreationTimeUtc'
    }

    It 'resolves an exact authorised name' {
        $line = $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=exact|*' }
        $line | Should -Be 'CASE=exact|OK|1|DeviceLinkId'
    }

    It 'accepts the operator-approved Blob and Utc names and FORCED_NETWORK_FLAG' {
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=blob|OK|1|DeviceLinkBlob' } | Should -Not -BeNullOrEmpty
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=utc|OK|1|DeviceLinkUtc' } | Should -Not -BeNullOrEmpty
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=forced|OK|2|FORCED_NETWORK_FLAG' } | Should -Not -BeNullOrEmpty
    }

    It 'refuses a case variant' {
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=case|ERR|*allow-list*' } | Should -Not -BeNullOrEmpty
    }

    It 'refuses an empty request' {
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=empty|ERR|*empty*' } | Should -Not -BeNullOrEmpty
    }

    It 'refuses a duplicate name' {
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=dup|ERR|*duplicate*' } | Should -Not -BeNullOrEmpty
    }

    It 'refuses a mixed request with an unlisted name' {
        $global:FwDeleteProbe.Lines | Where-Object { $_ -like 'CASE=mixed|ERR|*allow-list*' } | Should -Not -BeNullOrEmpty
    }
}
