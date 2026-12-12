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

function Invoke-ServicerChild {
    param(
        [Parameter(Mandatory = $true)] [string] $Executable,
        [Parameter(Mandatory = $true)] [string[]] $Arguments
    )

    $savedPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 converts native stderr into ErrorRecords;
        # Continue lets expected nonzero child results reach our assertions.
        $ErrorActionPreference = 'Continue'
        $captured = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedPreference
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = ($captured -join "`n") }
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

function Assert-EqualSha256 {
    param([string] $Expected, [string] $Actual, [string] $Context)
    if ($Expected -cne $Actual) { throw "$Context SHA-256 mismatch." }
}
$hashNegativeControlRejected = $false
try { Assert-EqualSha256 -Expected 'before' -Actual 'changed' -Context 'Negative control' }
catch {
    if ($_.Exception.Message -eq 'Negative control SHA-256 mismatch.') { $hashNegativeControlRejected = $true }
    else { throw }
}
if (-not $hashNegativeControlRejected) { throw 'Hash assertion negative control failed to reject different hashes.' }
Write-Host 'Hash assertion negative control passed: mismatched hashes rejected.'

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
    $forceResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments $forceArguments
    Assert-ForceRejected -ExitCode $forceResult.ExitCode -Output $forceResult.Output `
        -UnexpectedPaths @("$forceWimPath.bak", $forceLogPath, $forceMountPath, $forceScratchPath)
    $forceHashAfter = (Get-FileHash -LiteralPath $forceWimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($forceHashBefore -cne $forceHashAfter) { throw 'Rejected Force invocation changed its disposable input file.' }
    Write-Host 'Unsupported -Force was rejected before image inspection or output creation.'

    $scriptArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $wimPath, '-Index', '1', '-WhatIf', '-Backup',
        '-LogPath', $logPath, '-MountDir', $mountPath, '-ScratchDir', $scratchPath
    )
    $previewResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments $scriptArguments
    $output = $previewResult.Output
    if ($previewResult.ExitCode -ne 0) {
        throw "Preview script exited $($previewResult.ExitCode). Output: $output"
    }
    $wimHashAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $fixtureHashAfter = (Get-FileHash -LiteralPath $fixturePath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-PreviewNoWrites -BeforeWimHash $wimHashBefore -AfterWimHash $wimHashAfter `
        -BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashAfter `
        -PreviewOutput $output -UnexpectedPaths @($backupPath, $logPath, $mountPath, $scratchPath)
    Write-Host 'Preview no-write contract passed: WIM/source hashes unchanged; backup, log, mount, and scratch outputs absent.'

    # Exercise the real discard cleanup using only the synthetic WIM. It has no
    # Windows registry hives, so the product must fail after mount and discard.
    $discardMountPath = Join-Path $workRoot 'discard mount'
    $discardLogPath = Join-Path $workRoot 'discard log.txt'
    $quoteForPowerShell = { param([string] $Value) "'" + $Value.Replace("'", "''") + "'" }
    $discardCommand = '& ' + (& $quoteForPowerShell $scriptPath) +
        ' -ImageFile ' + (& $quoteForPowerShell $wimPath) +
        ' -Index 1 -Discard -Backup -Confirm:$false -LogPath ' + (& $quoteForPowerShell $discardLogPath) +
        ' -MountDir ' + (& $quoteForPowerShell $discardMountPath)
    $discardArguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $discardCommand)
    $discardResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments $discardArguments
    $discardOutput = $discardResult.Output
    if ($discardResult.ExitCode -eq 0) { throw "Synthetic image unexpectedly serviced successfully. Output: $discardOutput" }
    if ($discardOutput.IndexOf('Mounted image is missing', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Synthetic image did not reach the expected missing-hive failure. Output: $discardOutput"
    }
    if ($discardOutput.IndexOf('Cleanup discard succeeded.', [System.StringComparison]::Ordinal) -lt 0) {
        throw "DISM discard cleanup did not report success. Output: $discardOutput"
    }
    if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) { throw 'Expected independent backup was not created.' }
    if (-not (Test-Path -LiteralPath $discardLogPath -PathType Leaf)) { throw 'Expected isolated failure log was not created.' }
    $wimHashAfterDiscard = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $backupHash = (Get-FileHash -LiteralPath $backupPath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $wimHashAfterDiscard -Context 'Discarded WIM'
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $backupHash -Context 'Independent backup'
    if (-not (Test-Path -LiteralPath $discardMountPath -PathType Container)) { throw 'Expected explicit mount directory was not retained for inspection.' }
    if (@(Get-ChildItem -LiteralPath $discardMountPath -Force -ErrorAction Stop).Count -ne 0) { throw 'Mount directory is not empty after discard cleanup.' }
    $mountedInfo = @(& $dismExe '/Get-MountedImageInfo' 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
    $mountedInfoExitCode = $LASTEXITCODE
    if ($mountedInfoExitCode -ne 0) { throw "DISM /Get-MountedImageInfo failed: $mountedInfo" }
    if ($mountedInfo.IndexOf($discardMountPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "Synthetic image mount remains registered after discard: $discardMountPath"
    }
    Write-Host 'Discard failure-cleanup contract passed: synthetic WIM unchanged, backup matches source hash, and mount is discarded.'

    # --- Evidence manifest emission (R5 / Part 11 step 9) ---
    $manifestPath = Join-Path $workRoot 'evidence manifest.jsonl'
    $manifestMountPath = Join-Path $workRoot 'manifest mount'
    $manifestCommand = '& ' + (& $quoteForPowerShell $scriptPath) +
        ' -ImageFile ' + (& $quoteForPowerShell $wimPath) +
        ' -Index 1 -Discard -Confirm:$false -EvidenceManifestPath ' + (& $quoteForPowerShell $manifestPath) +
        ' -MountDir ' + (& $quoteForPowerShell $manifestMountPath)
    $manifestResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $manifestCommand)
    $manifestOutput = $manifestResult.Output
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Evidence manifest was not written on a real run (finally emission failed).' }
    $manifestLines = @(Get-Content -LiteralPath $manifestPath -Encoding UTF8)
    if ($manifestLines.Count -lt 1) { throw 'Evidence manifest is empty.' }
    $envelope = $manifestLines[0] | ConvertFrom-Json
    if ($envelope.schema -ne 'ws1-evidence-manifest/1') { throw "Manifest schema unexpected: $($envelope.schema)" }
    if ($envelope.source_sha256 -cne $wimHashBefore) { throw 'Manifest source_sha256 does not match the WIM source hash.' }
    if ($envelope.image_file -cne $wimPath) { throw 'Manifest image_file does not match the serviced WIM.' }
    for ($li = 1; $li -lt $manifestLines.Count; $li++) {
        $null = $manifestLines[$li] | ConvertFrom-Json
    }
    Write-Host 'Evidence manifest emitted: valid JSON-lines envelope with matching source SHA-256.'

    # Negative control: reusing an existing manifest path must be refused (never overwrite).
    $manifestRetry = Invoke-ServicerChild -Executable $childPowerShell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $manifestCommand)
    if ($manifestRetry.ExitCode -eq 0) { throw 'Reusing an existing manifest path unexpectedly succeeded.' }
    if ($manifestRetry.Output.IndexOf('EvidenceManifestPath already exists', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Reused manifest path was not refused: $($manifestRetry.Output)"
    }
    $reRead = @(Get-Content -LiteralPath $manifestPath -Encoding UTF8)
    if ($reRead.Count -ne $manifestLines.Count) { throw 'Manifest was overwritten/truncated on the rejected retry.' }
    Write-Host 'Evidence manifest overwrite guard passed: reused path refused, original intact.'
}
finally {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
