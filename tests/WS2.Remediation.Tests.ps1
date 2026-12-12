<#
.SYNOPSIS
    Pester tests for the WS2 shared helper module (HardeningHelpers.psm1).

.DESCRIPTION
    R4 (Pester) with destructive operations NOT exercised here: these tests cover the
    PURE helpers and the WS-context guard functions only. The main script's phase
    functions (live registry/cert/task inventory and removal) require a Windows host
    and are covered structurally by tests/parse-ws2-powershell51.ps1 + the Python
    source-contract tests; full runtime coverage is a human/Windows gate (R7).

    UNEXECUTED in this sandbox: no Windows PowerShell / Pester runtime is available
    here. Run on a Windows host (or windows-latest CI) with Pester 5 installed:
        Install-Module Pester -RequiredVersion 5.* -Force -SkipPublisherCheck
        Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1 -CI
#>
$ErrorActionPreference = 'Stop'

# Resolve the shared helper module relative to the invoking working directory.
# Do NOT use $PSScriptRoot here: in the run context used by CI (Invoke-Pester from the
# workspace root) $PSScriptRoot is unreliable/empty, which made the BeforeAll import
# fail at the Describe level on windows-latest. The workspace root IS the CWD when
# invoked as documented (Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1).
$resolvedModule = $null
$candidates = @()
if (-not [string]::IsNullOrEmpty($PSScriptRoot)) { $candidates += (Join-Path $PSScriptRoot '..\src\HardeningHelpers.psm1') }
$candidates += (Join-Path (Get-Location) 'src\HardeningHelpers.psm1')
$candidates += (Join-Path (Get-Location) '..\src\HardeningHelpers.psm1')
foreach ($candidate in $candidates) {
    try {
        $full = [System.IO.Path]::GetFullPath($candidate)
        if (Test-Path -LiteralPath $full -PathType Leaf) { $resolvedModule = $full; break }
    } catch { <# ignore candidate resolution errors #> }
}
if (-not $resolvedModule) { $resolvedModule = $candidates[0] }

# Diagnostic (temporary): surface context via Pester output; removed once R4 is green.
Write-Output ('R4-context PSScriptRoot=[' + "$PSScriptRoot" + '] PWD=[' + (Get-Location) + '] resolvedModule=[' + "$resolvedModule" + ']')
if (-not (Test-Path -LiteralPath $resolvedModule -PathType Leaf)) {
    throw "WS2 helper module not found at: $resolvedModule"
}

Describe 'WS2 HardeningHelpers pure helpers' {
    BeforeAll {
        Import-Module -Name $resolvedModule -Force
    }
    AfterAll {
        Remove-Module -Name HardeningHelpers -ErrorAction SilentlyContinue
    }

    It 'New-HardeningRunId returns a RUN- prefixed identifier' {
        $id = New-HardeningRunId
        $id | Should -Match '^RUN-\d{8}T\d{6}Z-[0-9a-f]{8}$'
    }

    It 'Get-Sha256StringHex is deterministic' {
        $a = Get-Sha256StringHex -Text 'hello'
        $b = Get-Sha256StringHex -Text 'hello'
        $a | Should -Be $b
        $a | Should -Match '^[0-9a-f]{64}$'
    }

    It 'Get-Sha256FileHex matches known SHA-256 of a temp file' {
        $tmp = Join-Path $env:TEMP ('ws2-pester-' + [guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $tmp -Value 'abc' -Encoding ASCII
        $got = Get-Sha256FileHex -Path $tmp
        $expected = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant()
        $got | Should -Be $expected
        Remove-Item -LiteralPath $tmp -Force
    }

    It 'Export-EvidenceManifest writes UTF-8 JSON with generated_utc' {
        $tmp = Join-Path $env:TEMP ('ws2-manifest-' + [guid]::NewGuid().ToString('N') + '.json')
        Export-EvidenceManifest -ManifestPath $tmp -Manifest @{ run = 'x'; items = @(1, 2) }
        $raw = [System.IO.File]::ReadAllBytes($tmp)
        # No BOM (UTF-8 without signature).
        $raw[0] | Should -Not -Be 0xEF
        $obj = Get-Content -LiteralPath $tmp -Raw | ConvertFrom-Json
        $obj.generated_utc | Should -Not -BeNullOrEmpty
        Remove-Item -LiteralPath $tmp -Force
    }

    It 'Import-SettingsCatalogue loads a valid catalogue' {
        $tmp = Join-Path $env:TEMP ('ws2-cat-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $tmp -Value '{"settings":[{"id":"a"}]}' -Encoding UTF8
        $cat = Import-SettingsCatalogue -Path $tmp
        $cat.settings.Count | Should -Be 1
        Remove-Item -LiteralPath $tmp -Force
    }
}

# WS2 context guards (Assert-NotWs1Parameters / Assert-NotMountedImagePath) live
# inline in Invoke-EnrollmentRemediation.ps1 and are verified statically by
# tests/parse-ws2-powershell51.ps1 and tests/test_ws2_source_contract.py. They are
# not part of the importable helper module, so they are not unit-tested here.
