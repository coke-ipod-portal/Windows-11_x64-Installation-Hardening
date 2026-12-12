<#
.SYNOPSIS
    Pester tests for the WS2 shared helper module (HardeningHelpers.psm1).

.DESCRIPTION
    R4 (Pester) with destructive operations NOT exercised here: these tests cover the
    PURE helpers only. The main script's phase functions (live registry/cert/task inventory
    and removal) require a Windows host and are covered structurally by
    tests/parse-ws2-powershell51.ps1 + the Python source-contract tests; full runtime
    coverage is a human/Windows gate (R7).

    Run on windows-latest CI (green, R4) or a Windows host with Pester 5 installed:
        Install-Module Pester -RequiredVersion 5.* -Force -SkipPublisherCheck
        Invoke-Pester -Path tests/WS2.Remediation.Tests.ps1 -CI
    NOTE: module resolution must happen inside BeforeAll; Pester test files cannot
    rely on script-scope state (or $PSScriptRoot) for module imports.
#>
$ErrorActionPreference = 'Stop'

Describe 'WS2 HardeningHelpers pure helpers' {
    BeforeAll {
        # Resolve the shared helper module inside BeforeAll so the import does not
        # depend on any script-scope scope guarantees inside Pester.
        $resolvedModule = $null
        foreach ($candidate in @(
            (Join-Path (Get-Location) 'src\HardeningHelpers.psm1')
            (Join-Path (Get-Location) '..\src\HardeningHelpers.psm1')
        )) {
            try {
                $full = [System.IO.Path]::GetFullPath($candidate)
                if (Test-Path -LiteralPath $full -PathType Leaf) { $resolvedModule = $full; break }
            } catch { <# ignore candidate resolution errors #> }
        }
        if (-not $resolvedModule) { throw 'WS2 helper module not found' }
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
