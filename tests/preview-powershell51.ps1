$ErrorActionPreference = 'Stop'
$scriptPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\WIM-Servicer-0.1.0.ps1'))
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "Product script not found: $scriptPath"
}

$workRoot = Join-Path $env:TEMP ('WIM Servicer Preview ' + [guid]::NewGuid().ToString('N'))
$sourceRoot = Join-Path $workRoot 'source files'
$wimPath = Join-Path $workRoot 'fixture image.wim'
$logPath = Join-Path $workRoot 'preview log.txt'
$mountPath = Join-Path $workRoot 'mount directory'
$scratchPath = Join-Path $workRoot 'scratch directory'
$backupPath = "$wimPath.bak"
if (Test-Path -LiteralPath $workRoot) {
    throw "Refusing to reuse non-unique test fixture directory: $workRoot"
}

function Assert-ForceRejected {
    param(
        [int] $ExitCode,
        [string] $Output,
        [string[]] $UnexpectedPaths
    )

    if ($ExitCode -eq 0) { throw 'Force rejection assertion failed: invocation returned success.' }
    if ($Output.IndexOf('-Force is no longer supported:', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Force rejection diagnostic was absent. Output: $Output"
    }
    foreach ($path in $UnexpectedPaths) {
        if (Test-Path -LiteralPath $path) { throw "Rejected Force invocation created unexpected output: $path" }
    }
}

function Assert-PreviewNoWrites {
    param(
        [string] $BeforeWimHash,
        [string] $AfterWimHash,
        [string] $BeforeFixtureHash,
        [string] $AfterFixtureHash,
        [string] $PreviewOutput,
        [string[]] $UnexpectedPaths
    )

    if ($BeforeWimHash -cne $AfterWimHash) { throw 'Preview changed the disposable WIM hash.' }
    if ($BeforeFixtureHash -cne $AfterFixtureHash) { throw 'Preview changed fixture source contents.' }
    if ($PreviewOutput.IndexOf('Preview only: no log, backup, directory, mount or registry writes.', [System.StringComparison]::Ordinal) -lt 0) {
        throw 'Preview completion marker was absent.'
    }
    foreach ($path in $UnexpectedPaths) {
        if (Test-Path -LiteralPath $path) { throw "Preview created unexpected output: $path" }
    }
}

# Negative control: prove the assertion rejects a deliberately changed WIM hash.
$negativeControlRejected = $false
try {
    Assert-PreviewNoWrites -BeforeWimHash 'before' -AfterWimHash 'mutated' `
        -BeforeFixtureHash 'same' -AfterFixtureHash 'same' -PreviewOutput 'Preview only: no log, backup, directory, mount or registry writes.' -UnexpectedPaths @()
}
catch {
    if ($_.Exception.Message -eq 'Preview changed the disposable WIM hash.') {
        $negativeControlRejected = $true
    }
    else { throw }
}
if (-not $negativeControlRejected) { throw 'Preview assertion negative control failed to reject a changed WIM hash.' }
Write-Host 'Preview assertion negative control passed: changed WIM hash rejected.'

# Negative control: a simulated successful Force invocation must be rejected.
$forceNegativeControlRejected = $false
try {
    Assert-ForceRejected -ExitCode 0 -Output '' -UnexpectedPaths @()
}
catch {
    if ($_.Exception.Message -eq 'Force rejection assertion failed: invocation returned success.') {
        $forceNegativeControlRejected = $true
    }
    else { throw }
}
if (-not $forceNegativeControlRejected) { throw 'Force assertion negative control failed to reject a successful invocation.' }
Write-Host 'Force assertion negative control passed: successful invocation rejected.'

try {
    New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $sourceRoot -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $sourceRoot 'fixture.txt'), 'synthetic disposable image fixture')
    $dismExe = Join-Path $env:WINDIR 'System32\dism.exe'
    & $dismExe '/Capture-Image' "/ImageFile:$wimPath" "/CaptureDir:$sourceRoot" '/Name:Disposable Preview Fixture' '/Compress:fast' '/CheckIntegrity' 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $wimPath -PathType Leaf)) {
        throw "DISM fixture capture failed (exit $LASTEXITCODE)."
    }

    $wimHashBefore = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $fixturePath = Join-Path $sourceRoot 'fixture.txt'
    $fixtureHashBefore = (Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256 -ErrorAction Stop).Hash
    $childPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

    $forceWimPath = Join-Path $workRoot 'force rejection.wim'
    $forceLogPath = Join-Path $workRoot 'force rejection log.txt'
    $forceMountPath = Join-Path $workRoot 'force rejection mount'
    $forceScratchPath = Join-Path $workRoot 'force rejection scratch'
    [System.IO.File]::WriteAllBytes($forceWimPath, [byte[]] @())
    $forceHashBefore = (Get-FileHash -LiteralPath $forceWimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $forceArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $forceWimPath, '-Index', '1', '-Force', '-Backup',
        '-LogPath', $forceLogPath, '-MountDir', $forceMountPath, '-ScratchDir', $forceScratchPath
    )
    $forceOutput = @(& $childPowerShell @forceArguments 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
    $forceExitCode = $LASTEXITCODE
    Assert-ForceRejected -ExitCode $forceExitCode -Output $forceOutput `
        -UnexpectedPaths @("$forceWimPath.bak", $forceLogPath, $forceMountPath, $forceScratchPath)
    $forceHashAfter = (Get-FileHash -LiteralPath $forceWimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($forceHashBefore -cne $forceHashAfter) { throw 'Rejected Force invocation changed its disposable input file.' }
    Write-Host 'Unsupported -Force was rejected before image inspection or output creation.'

    $scriptArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $wimPath, '-Index', '1', '-WhatIf', '-Backup',
        '-LogPath', $logPath, '-MountDir', $mountPath, '-ScratchDir', $scratchPath
    )
    $output = @(& $childPowerShell @scriptArguments 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
    $scriptExitCode = $LASTEXITCODE
    if ($scriptExitCode -ne 0) {
        throw "Preview script exited $scriptExitCode. Output: $output"
    }
    $wimHashAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $fixtureHashAfter = (Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-PreviewNoWrites -BeforeWimHash $wimHashBefore -AfterWimHash $wimHashAfter `
        -BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashAfter `
        -PreviewOutput $output -UnexpectedPaths @($backupPath, $logPath, $mountPath, $scratchPath)
    Write-Host 'Preview no-write contract passed: WIM/source hashes unchanged; backup, log, mount, and scratch outputs absent.'
}
finally {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
