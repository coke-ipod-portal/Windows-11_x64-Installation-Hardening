<#
.SYNOPSIS
    Windows PowerShell 5.1 runtime check that dot-sourcing WS1 loads definitions only.
.DESCRIPTION
    This test runs the product in a child PowerShell process with no image arguments.
    It verifies clean completion, absence of the normal operation banner, and no writes
    into an isolated working directory. A negative control proves the file-change detector
    rejects an added file. No image, registry hive, DISM operation, or endpoint is used.
#>
$ErrorActionPreference = 'Stop'
$global:WimDotSourceRepoRoot = Split-Path -Parent $PSScriptRoot

Describe 'WIM-Servicer dot-source is definitions-only' {
    It 'loads without dispatching an operation or writing into the isolated directory' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        if (-not (Test-Path -LiteralPath $productPath -PathType Leaf)) { throw 'WIM product script missing.' }
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) { throw 'Windows PowerShell executable missing.' }

        $isolated = Join-Path $TestDrive 'wim-dot-source-isolated'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'load-only.ps1'
        $escapedProductPath = $productPath.Replace("'", "''")
        $wrapperText = '$ErrorActionPreference = ''Stop''' + "`r`n. '$escapedProductPath'`r`n[Console]::WriteLine('DOTSOURCE_OK')`r`n"
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)

        $before = @(Get-ChildItem -LiteralPath $isolated -Force -ErrorAction Stop | ForEach-Object { $_.Name } | Sort-Object)
        Push-Location -LiteralPath $isolated
        try {
            $output = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $wrapper 2>&1 | ForEach-Object { $_.ToString() })
            $childExitCode = $LASTEXITCODE
        }
        finally { Pop-Location }
        $after = @(Get-ChildItem -LiteralPath $isolated -Force -ErrorAction Stop | ForEach-Object { $_.Name } | Sort-Object)

        $childExitCode | Should -Be 0
        @($output | Where-Object { $_ -eq 'DOTSOURCE_OK' }).Count | Should -Be 1
        @($output | Where-Object { $_ -like '*offline WIM servicing starting*' }).Count | Should -Be 0
        function Test-SameFileSnapshot {
            param([string[]] $Before, [string[]] $After)
            return (($Before -join '|') -ceq ($After -join '|'))
        }
        Test-SameFileSnapshot -Before $before -After $after | Should -BeTrue

        # Negative control: the same directory comparison must notice an added file.
        $mutatedAfter = @($after + 'unexpected-output.log' | Sort-Object)
        Test-SameFileSnapshot -Before $before -After $mutatedAfter | Should -BeFalse
    }

    It 'rejects mixing LiveRemediation parameters with OfflineImage parameters in either direction' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $productPath -PathType Leaf)) { throw 'WIM product script missing.' }
        if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) { throw 'Windows PowerShell executable missing.' }

        # Live-only Phase plus an OfflineImage-only ImageFile must fail in parameter
        # binding before the script can reach its guarded operation body.
        $global:LASTEXITCODE = 0
        $mixedLiveOffline = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $productPath -Phase Inventory -ImageFile $productPath 2>&1 | ForEach-Object { $_.ToString() })
        $liveOfflineExit = $LASTEXITCODE
        $mixedLiveOfflineText = $mixedLiveOffline -join "`n"
        $liveOfflineExit | Should -Not -Be 0
        $mixedLiveOfflineText | Should -Match 'Parameter set cannot be resolved'
        $mixedLiveOfflineText | Should -Not -Match 'LiveRemediation is fail-closed'

        # OfflineImage-only Index plus a LiveRemediation-only output path must also
        # fail in binding. The existing directory is passed only as data; no operation
        # executes and the script's live branch remains fail-closed.
        $global:LASTEXITCODE = 0
        $mixedOfflineLive = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $productPath -Index 1 -OutputDirectory $PSScriptRoot 2>&1 | ForEach-Object { $_.ToString() })
        $offlineLiveExit = $LASTEXITCODE
        $mixedOfflineLiveText = $mixedOfflineLive -join "`n"
        $offlineLiveExit | Should -Not -Be 0
        $mixedOfflineLiveText | Should -Match 'Parameter set cannot be resolved'
        $mixedOfflineLiveText | Should -Not -Match 'LiveRemediation is fail-closed'

        # Negative control: a valid LiveRemediation-only invocation passes binding
        # and reaches the deliberate no-write refusal, distinguishing that from a
        # parameter cross-context failure.
        $global:LASTEXITCODE = 0
        $validLive = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $productPath -Phase Inventory 2>&1 | ForEach-Object { $_.ToString() })
        $validLiveText = $validLive -join "`n"
        $validLiveText | Should -Match 'LiveRemediation is fail-closed'

        # The explicit reduction phase is a valid phase name but remains behind the
        # same public no-write boundary until the unified dispatcher is validated.
        $global:LASTEXITCODE = 0
        $validReduction = @(& $powershell -NoLogo -NoProfile -NonInteractive -File $productPath -Phase ReEnrollmentReduction 2>&1 | ForEach-Object { $_.ToString() })
        $validReductionText = $validReduction -join "`n"
        $validReductionText | Should -Match 'LiveRemediation is fail-closed'
    }
}
