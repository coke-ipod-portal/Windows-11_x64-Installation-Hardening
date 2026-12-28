$ErrorActionPreference = 'Stop'
$scriptPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\WIM-Servicer-2.0.0.ps1'))
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "Product script not found: $scriptPath"
}

$workRoot = Join-Path $env:TEMP ('WIM Servicer Preview ' + [guid]::NewGuid().ToString('N'))
$sourceRoot = Join-Path $workRoot 'source files'
$wimPath = Join-Path $workRoot 'fixture image.wim'
$workingCopyPath = Join-Path $workRoot 'serviced working copy.wim'
$logPath = Join-Path $workRoot 'preview log.txt'
$mountPath = Join-Path $workRoot 'mount directory'
$scratchPath = Join-Path $workRoot 'scratch directory'
$backupPath = "$workingCopyPath.bak"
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
    $output = $captured -join "`n"
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $output; ComparableOutput = ($output -replace '\s+', ' ') }
}

# Match paths without console line wrapping or short/long Windows component aliases.
# Use the same provider translation as the servicer for not-yet-existing destinations.
function Get-ServicerExpectedPath {
    param([Parameter(Mandatory = $true)][string] $Path)
    $provider = $null
    $drive = $null
    $result = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    return [System.IO.Path]::GetFullPath($result)
}

function Get-ServicerCompactText {
    param([string] $Text)
    return ($Text -replace '\s', '')
}

function Test-ServicerPathInOutput {
    param([string] $Text, [string] $Path)
    $compact = Get-ServicerCompactText -Text $Text
    foreach ($candidate in @($Path, (Get-ServicerExpectedPath -Path $Path))) {
        if ($compact.IndexOf((Get-ServicerCompactText -Text $candidate), [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function Test-ServicerPathEquals {
    param([string] $Actual, [string] $Path)
    foreach ($candidate in @($Path, (Get-ServicerExpectedPath -Path $Path))) {
        if ([string]::Equals($Actual, $candidate, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Invoke-ServicerCommandChild {
    # Invoke the servicer through -Command so switches can carry an explicit value.
    # With -File every argument is a literal string: '-Confirm:$false' arrives as the
    # string '$false' and cannot bind to [switch]. Building a command string lets
    # PowerShell BIND the switch, which is what makes -Confirm:$false real.
    param(
        [Parameter(Mandatory = $true)] [string] $Executable,
        [Parameter(Mandatory = $true)] [string] $ScriptPath,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary] $Parameters
    )

    $scriptLiteral = "'" + $ScriptPath.Replace("'", "''") + "'"
    $parts = @('&', $scriptLiteral)
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($value -is [bool]) {
            # Switch: -Name:$true / -Name:$false are evaluated by the child, not passed as text.
            $parts += ('-{0}:${1}' -f $key, $value.ToString().ToLowerInvariant())
        }
        else {
            $literal = "'" + ([string]$value).Replace("'", "''") + "'"
            $parts += ('-{0} {1}' -f $key, $literal)
        }
    }
    $command = $parts -join ' '
    return Invoke-ServicerChild -Executable $Executable -Arguments @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $command
    )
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
    $PreviewOutput = $PreviewOutput -replace '\s+', ' '
    if ($PreviewOutput.IndexOf('Preview only: no log, backup, directory, mount or registry writes.', [System.StringComparison]::Ordinal) -lt 0) {
        throw 'Preview completion marker was absent.'
    }
    if ($PreviewOutput.IndexOf('Preview: no native DISM command is invoked', [System.StringComparison]::Ordinal) -lt 0) {
        throw 'Strict preview did not disclose that native DISM was suppressed.'
    }
    if ($PreviewOutput.IndexOf('Listing images in', [System.StringComparison]::Ordinal) -ge 0) {
        throw 'Strict preview invoked native DISM index enumeration.'
    }
    foreach ($path in $UnexpectedPaths) {
        if (Test-Path -LiteralPath $path) { throw "Preview created unexpected output: $path" }
    }
}

# Negative control: prove the assertion rejects a deliberately changed WIM hash.
$negativeControlRejected = $false
try {
    Assert-PreviewNoWrites -BeforeWimHash 'before' -AfterWimHash 'mutated' `
        -BeforeFixtureHash 'same' -AfterFixtureHash 'same' -PreviewOutput 'Preview: no native DISM command is invoked; Preview only: no log, backup, directory, mount or registry writes.' -UnexpectedPaths @()
}
catch {
    if ($_.Exception.Message -eq 'Preview changed the disposable WIM hash.') {
        $negativeControlRejected = $true
    }
    else { throw }
}
if (-not $negativeControlRejected) { throw 'Preview assertion negative control failed to reject a changed WIM hash.' }
Write-Host 'Preview assertion negative control passed: changed WIM hash rejected.'

function Get-NativeDismLogSnapshot {
    $path = Join-Path $env:WINDIR 'Logs\DISM\dism.log'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return 'absent' }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    return '{0}|{1}|{2}' -f $item.Length, $item.LastWriteTimeUtc.Ticks, $hash
}

function Assert-NativeDismLogUnchanged {
    param([string] $Before, [string] $After, [string] $Context)
    if ($Before -cne $After) { throw "$Context changed the native DISM diagnostic log." }
}

function Get-PreviewFixtureHash {
    # Hash every file under the fixture root in sorted order, so a preview that writes
    # a stray file, adds a directory or edits the fixture is detectable. Returns a single
    # stable digest; $null means the root is absent (which is also a change).
    param([string] $Root)

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return 'absent' }
    $files = @(Get-ChildItem -LiteralPath $Root -Recurse -Force -File -ErrorAction Stop | Sort-Object -Property FullName)
    if ($files.Count -eq 0) { return 'empty' }
    $manifest = ($files | ForEach-Object {
        $relative = $_.FullName.Substring($Root.Length).TrimStart('\', '/')
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        '{0}|{1}|{2}' -f $relative, $_.Length, $hash
    }) -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($manifest)
        return ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '')
    }
    finally {
        $sha.Dispose()
    }
}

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

    $childPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

    # Exercise parent-reparse refusals on disposable junctions. These apply-mode
    # runs use only the synthetic WIM under this unique temp root and -Discard;
    # Confirm:$false is scoped to the child invocation, not to any real image.
    # These calls go through -Command (see Invoke-ServicerCommandChild) because -File
    # cannot express a switch value at all: '-Confirm:$false' arrives as the string
    # '$false' and two tokens make it positional. Both were observed failing in CI.
    $junctionTarget = Join-Path $workRoot 'junction target'
    $junctionPath = Join-Path $workRoot 'junction parent'
    $mountViaJunction = Join-Path $junctionPath 'mount target'
    $scratchViaJunction = Join-Path $junctionPath 'scratch target'
    $scratchGuardMount = Join-Path $workRoot 'scratch guard mount'
    $mountGuardCopy = Join-Path $workRoot 'mount guard copy.wim'
    $scratchGuardCopy = Join-Path $workRoot 'scratch guard copy.wim'
    $scratchCleanupCopy = Join-Path $workRoot 'scratch cleanup copy.wim'
    New-Item -ItemType Directory -Path $junctionTarget | Out-Null
    New-Item -ItemType Directory -Path $scratchGuardMount | Out-Null
    New-Item -ItemType Junction -Path $junctionPath -Target $junctionTarget | Out-Null

    $wimHashAfterCapture = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $mountGuardResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; WorkingCopyPath = $mountGuardCopy; Confirm = $false; MountDir = $mountViaJunction
    })
    if ($mountGuardResult.ExitCode -eq 0 -or
        $mountGuardResult.ComparableOutput.IndexOf('MountDir path contains a reparse-point directory', [System.StringComparison]::Ordinal) -lt 0 -or
        (Test-Path -LiteralPath $mountViaJunction) -or (Test-Path -LiteralPath $mountGuardCopy)) {
        throw "MountDir reparse-parent guard failed or created its target/working copy. Output: $($mountGuardResult.Output)"
    }
    Write-Host 'MountDir reparse-parent guard passed: rejected before creating redirected destination.'

    $scratchGuardResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; Confirm = $false
        WorkingCopyPath = $scratchGuardCopy; MountDir = $scratchGuardMount; ScratchDir = $scratchViaJunction
    })
    if ($scratchGuardResult.ExitCode -eq 0 -or
        $scratchGuardResult.ComparableOutput.IndexOf('ScratchDir path contains a reparse-point directory', [System.StringComparison]::Ordinal) -lt 0 -or
        (Test-Path -LiteralPath $scratchViaJunction)) {
        throw "ScratchDir reparse-parent guard failed or created its target. Output: $($scratchGuardResult.Output)"
    }
    Assert-EqualSha256 -Expected $wimHashAfterCapture -Actual (Get-FileHash -LiteralPath $scratchGuardCopy -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Scratch refusal working copy'
    Write-Host 'ScratchDir reparse-parent guard passed: rejected before creating redirected destination.'

    # If scratch validation fails after the script creates an explicit mount
    # directory, finally must remove that newly-created empty directory.
    $createdMountOnScratchFailure = Join-Path $workRoot 'created mount cleaned after scratch refusal'
    $scratchCleanupResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; Confirm = $false
        WorkingCopyPath = $scratchCleanupCopy; MountDir = $createdMountOnScratchFailure; ScratchDir = $scratchViaJunction
    })
    if ($scratchCleanupResult.ExitCode -eq 0 -or
        $scratchCleanupResult.ComparableOutput.IndexOf('ScratchDir path contains a reparse-point directory', [System.StringComparison]::Ordinal) -lt 0 -or
        (Test-Path -LiteralPath $createdMountOnScratchFailure)) {
        throw "Created MountDir was not cleaned after scratch validation refusal. Output: $($scratchCleanupResult.Output)"
    }
    Assert-EqualSha256 -Expected $wimHashAfterCapture -Actual (Get-FileHash -LiteralPath $scratchCleanupCopy -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Scratch cleanup working copy'
    Assert-EqualSha256 -Expected $wimHashAfterCapture -Actual (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Source after junction refusals'
    Write-Host 'Explicit MountDir cleanup passed: newly-created empty directory removed after scratch refusal.'

    $wimHashBefore = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $fixturePath = Join-Path $sourceRoot 'fixture.txt'
    if (-not (Test-Path -LiteralPath $fixturePath -PathType Leaf)) { throw 'Fixture source file is missing.' }
    # Hash the whole fixture tree with the same function used after the run, so the
    # before/after comparison covers the same set of files (a single-file hash compared
    # against a tree hash would always differ and prove nothing).
    $fixtureHashBefore = Get-PreviewFixtureHash -Root $sourceRoot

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
    $nativeLogBefore = Get-NativeDismLogSnapshot
    $previewResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments $scriptArguments
    $nativeLogAfter = Get-NativeDismLogSnapshot
    Assert-NativeDismLogUnchanged -Before $nativeLogBefore -After $nativeLogAfter -Context 'Positive-index preview'
    $output = $previewResult.Output
    if ($previewResult.ExitCode -ne 0) {
        throw "Preview script exited $($previewResult.ExitCode). Output: $output"
    }
    $wimHashAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $fixtureHashAfter = Get-PreviewFixtureHash -Root $sourceRoot
    Assert-PreviewNoWrites -BeforeWimHash $wimHashBefore -AfterWimHash $wimHashAfter `
        -BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashAfter `
        -PreviewOutput $output -UnexpectedPaths @($backupPath, $logPath, $mountPath, $scratchPath)
    Write-Host 'Preview no-write contract passed: WIM/source hashes unchanged; backup, log, mount, and scratch outputs absent.'

    # -KitchenSink meta-switch preview: the same no-write contract must hold,
    # and the plan must disclose the expansion line plus every enabled
    # opt-in's planned-write warning (variable-based readers observe the
    # post-bind assignments exactly like explicit flags).
    $kitchenWimHashBefore = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $kitchenFixtureHashBefore = Get-PreviewFixtureHash -Root $sourceRoot
    $kitchenPreview = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; WhatIf = $true; KitchenSink = $true
    })
    if ($kitchenPreview.ExitCode -ne 0) {
        throw "KitchenSink preview exited $($kitchenPreview.ExitCode). Output: $($kitchenPreview.Output)"
    }
    foreach ($token in @(
        '-KitchenSink enabled maximum explicit opt-ins',
        # 19th-increment maximum-scope KitchenSink implies the UNVERIFIED WPBT
        # opt-in and payload staging; the plan must disclose both as planned.
        'opt-in write of unverified DisableWpbtExecution value',
        'Would stage the post-setup verification kit into',
        'Would disable remote management services',
        'Would write OOBE unattend answers',
        'Would disable EnterpriseMgmt enrollment task XML files',
        'Would export the committed servicing result',
        'Store AutoDownload=2 is planned',
        'Network Protection block mode (EnableNetworkProtection=1) is planned',
        'backup=True'
    )) {
        if ($kitchenPreview.ComparableOutput.IndexOf($token, [System.StringComparison]::Ordinal) -lt 0) {
            throw "KitchenSink preview did not disclose '$token'. Output: $($kitchenPreview.Output)"
        }
    }
    $kitchenWimHashAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $kitchenFixtureHashAfter = Get-PreviewFixtureHash -Root $sourceRoot
    Assert-PreviewNoWrites -BeforeWimHash $kitchenWimHashBefore -AfterWimHash $kitchenWimHashAfter `
        -BeforeFixtureHash $kitchenFixtureHashBefore -AfterFixtureHash $kitchenFixtureHashAfter `
        -PreviewOutput $kitchenPreview.Output -UnexpectedPaths @($backupPath, $logPath, $mountPath, $scratchPath)
    Write-Host 'KitchenSink preview disclosed every enabled opt-in and wrote nothing.'

    # Explicit opt-out contract: -KitchenSink fills only unnamed flags, so
    # -EnableUnverifiedWpbtValue:$false must survive the expansion (presence-guard
    # semantics validated here on real PS5.1). -Backup is the documented exception:
    # -KitchenSink always forces the backup (F-R2-11), so an explicit -Backup:$false is refused.
    $optOutWimHashBefore = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $optOutFixtureHashBefore = Get-PreviewFixtureHash -Root $sourceRoot
    $optOutPreview = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; WhatIf = $true; KitchenSink = $true; EnableUnverifiedWpbtValue = $false
    })
    if ($optOutPreview.ExitCode -ne 0) {
        throw "KitchenSink opt-out preview exited $($optOutPreview.ExitCode). Output: $($optOutPreview.Output)"
    }
    foreach ($token in @(
        '-KitchenSink enabled maximum explicit opt-ins',
        'WPBT value unchanged (opt-in not selected)',
        'backup=True'
    )) {
        if ($optOutPreview.ComparableOutput.IndexOf($token, [System.StringComparison]::Ordinal) -lt 0) {
            throw "KitchenSink opt-out preview did not disclose '$token'. Output: $($optOutPreview.Output)"
        }
    }
    if ($optOutPreview.ComparableOutput.IndexOf('opt-in write of unverified DisableWpbtExecution value', [System.StringComparison]::Ordinal) -ge 0) {
        throw "KitchenSink opt-out preview still planned the opted-out WPBT write. Output: $($optOutPreview.Output)"
    }
    $optOutWimHashAfter = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $optOutFixtureHashAfter = Get-PreviewFixtureHash -Root $sourceRoot
    Assert-PreviewNoWrites -BeforeWimHash $optOutWimHashBefore -AfterWimHash $optOutWimHashAfter `
        -BeforeFixtureHash $optOutFixtureHashBefore -AfterFixtureHash $optOutFixtureHashAfter `
        -PreviewOutput $optOutPreview.Output -UnexpectedPaths @($backupPath, $logPath, $mountPath, $scratchPath)
    Write-Host 'KitchenSink explicit opt-outs survived the expansion and wrote nothing.'

    # Negative control (F-R2-11): an explicit -Backup:$false with -KitchenSink must be refused.
    $backupRefusal = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; WhatIf = $true; KitchenSink = $true; Backup = $false
    })
    if ($backupRefusal.ExitCode -eq 0 -or $backupRefusal.ComparableOutput.IndexOf('always creates the .bak backup', [System.StringComparison]::Ordinal) -lt 0) {
        throw "KitchenSink -Backup:`$false negative control was not refused. Output: $($backupRefusal.Output)"
    }
    Write-Host 'KitchenSink -Backup:$false negative control refused as expected.'

    $catalogueCopy = Join-Path $workRoot 'operator catalogue.json'
    $catalogueSource = Join-Path $PSScriptRoot '..\WIM-Servicer-Catalogue.json'
    Copy-Item -LiteralPath $catalogueSource -Destination $catalogueCopy -ErrorAction Stop
    $catalogueHash = (Get-FileHash -LiteralPath $catalogueCopy -Algorithm SHA256 -ErrorAction Stop).Hash
    $previewManifest = Join-Path $workRoot 'preview catalogue manifest.jsonl'
    $cataloguePreview = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; WhatIf = $true; CataloguePath = $catalogueCopy; EvidenceManifestPath = $previewManifest
    })
    $catalogueExpectedPath = Get-ServicerExpectedPath -Path $catalogueCopy
    $cataloguePreviewCompact = Get-ServicerCompactText -Text $cataloguePreview.Output
    if ($cataloguePreview.ExitCode -ne 0 -or -not (Test-ServicerPathInOutput -Text $cataloguePreview.Output -Path $catalogueCopy) -or $cataloguePreviewCompact.IndexOf($catalogueHash, [System.StringComparison]::Ordinal) -lt 0) {
        throw "Custom catalogue preview did not disclose its selected path and hash: $($cataloguePreview.Output)"
    }
    if (Test-Path -LiteralPath $previewManifest) { throw 'Custom catalogue preview wrote an evidence manifest.' }
    Assert-EqualSha256 -Expected $catalogueHash -Actual (Get-FileHash -LiteralPath $catalogueCopy -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Custom catalogue after preview'
    Write-Host 'Catalogue preview accepted the custom path and hash without output.'

    $junctionCatalogue = Join-Path $junctionPath 'catalogue via junction.json'
    $junctionCatalogueTarget = Join-Path $junctionTarget 'catalogue via junction.json'
    Copy-Item -LiteralPath $catalogueSource -Destination $junctionCatalogueTarget -ErrorAction Stop
    $catalogueReparse = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; WhatIf = $true; CataloguePath = $junctionCatalogue
    })
    if ($catalogueReparse.ExitCode -eq 0 -or $catalogueReparse.ComparableOutput.IndexOf('CataloguePath path contains a reparse-point directory', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Catalogue reparse ancestor was not refused: $($catalogueReparse.Output)"
    }
    Assert-EqualSha256 -Expected $catalogueHash -Actual (Get-FileHash -LiteralPath $junctionCatalogueTarget -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Catalogue behind junction after refusal'
    Write-Host 'Catalogue reparse ancestor refused without modifying the target.'

    $noIndexLog = Join-Path $workRoot 'no index preview log.txt'
    $noIndexMount = Join-Path $workRoot 'no index preview mount'
    $noIndexArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $wimPath, '-Index', '0', '-WhatIf', '-LogPath', $noIndexLog, '-MountDir', $noIndexMount
    )
    $nativeLogBeforeNoIndex = Get-NativeDismLogSnapshot
    $noIndexPreview = Invoke-ServicerChild -Executable $childPowerShell -Arguments $noIndexArguments
    $nativeLogAfterNoIndex = Get-NativeDismLogSnapshot
    Assert-NativeDismLogUnchanged -Before $nativeLogBeforeNoIndex -After $nativeLogAfterNoIndex -Context 'Zero-index preview'
    if ($noIndexPreview.ExitCode -eq 0 -or $noIndexPreview.ComparableOutput.IndexOf('Preview requires -Index with a positive value; native DISM enumeration is suppressed.', [System.StringComparison]::Ordinal) -lt 0 -or $noIndexPreview.ComparableOutput.IndexOf('Listing images in', [System.StringComparison]::Ordinal) -ge 0 -or $noIndexPreview.ComparableOutput.IndexOf('Specify the index', [System.StringComparison]::Ordinal) -ge 0) {
        throw "Zero-index preview did not fail before native enumeration/prompt: $($noIndexPreview.Output)"
    }
    if ((Test-Path -LiteralPath $noIndexLog) -or (Test-Path -LiteralPath $noIndexMount)) { throw 'Zero-index preview created a log or mount directory.' }
    Assert-EqualSha256 -Expected $wimHashBefore -Actual (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Source after zero-index preview'
    Write-Host 'Zero-index preview failed closed without native DISM, prompting, or output creation.'

    # Working-copy WhatIf: planned target is displayed, but no destination or other artifact is created.
    $workingCopyPreviewLog = Join-Path $workRoot 'working-copy preview log.txt'
    $workingCopyPreviewMount = Join-Path $workRoot 'working-copy preview mount'
    $workingCopyPreviewScratch = Join-Path $workRoot 'working-copy preview scratch'
    $workingCopyPreviewArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $wimPath, '-Index', '1', '-WhatIf', '-WorkingCopyPath', $workingCopyPath,
        '-LogPath', $workingCopyPreviewLog, '-MountDir', $workingCopyPreviewMount,
        '-ScratchDir', $workingCopyPreviewScratch
    )
    $nativeLogBeforeWorkingCopy = Get-NativeDismLogSnapshot
    $workingCopyPreview = Invoke-ServicerChild -Executable $childPowerShell -Arguments $workingCopyPreviewArguments
    $nativeLogAfterWorkingCopy = Get-NativeDismLogSnapshot
    Assert-NativeDismLogUnchanged -Before $nativeLogBeforeWorkingCopy -After $nativeLogAfterWorkingCopy -Context 'Working-copy preview'
    if ($workingCopyPreview.ExitCode -ne 0) { throw "Working-copy WhatIf failed: $($workingCopyPreview.Output)" }
    $workingCopyExpectedPath = Get-ServicerExpectedPath -Path $workingCopyPath
    if (-not (Test-ServicerPathInOutput -Text $workingCopyPreview.Output -Path $workingCopyPath)) {
        throw "Working-copy WhatIf did not display the planned destination '$workingCopyPath' (provider '$workingCopyExpectedPath'). Output: $($workingCopyPreview.Output)"
    }
    $wimHashAfterWorkingCopyPreview = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $wimHashAfterWorkingCopyPreview -Context 'Source after working-copy WhatIf'
    # T111: the fixture hash must be re-read AFTER the preview, not echoed from before it.
    # Passing $fixtureHashBefore to both slots made this assertion compare a value with
    # itself, so it could never detect a preview that modified the scratch fixture.
    $fixtureHashAfterWorkingCopyPreview = Get-PreviewFixtureHash -Root $sourceRoot
    Assert-PreviewNoWrites -BeforeWimHash $wimHashBefore -AfterWimHash $wimHashAfterWorkingCopyPreview `
        -BeforeFixtureHash $fixtureHashBefore -AfterFixtureHash $fixtureHashAfterWorkingCopyPreview -PreviewOutput $workingCopyPreview.Output `
        -UnexpectedPaths @($workingCopyPath, $backupPath, $workingCopyPreviewLog, $workingCopyPreviewMount, $workingCopyPreviewScratch)
    Write-Host 'Working-copy WhatIf passed: source hash unchanged and destination/log/backup/mount/scratch absent.'

    # Existing output paths must be rejected without clobbering the caller's file.
    $collisionPath = Join-Path $workRoot 'existing destination.wim'
    [System.IO.File]::WriteAllText($collisionPath, 'do not overwrite')
    $collisionHash = (Get-FileHash -LiteralPath $collisionPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $collisionArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath,
        '-ImageFile', $wimPath, '-Index', '1', '-WhatIf', '-WorkingCopyPath', $collisionPath
    )
    $collisionResult = Invoke-ServicerChild -Executable $childPowerShell -Arguments $collisionArguments
    if ($collisionResult.ExitCode -eq 0 -or $collisionResult.ComparableOutput.IndexOf('WorkingCopyPath already exists', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Existing working-copy destination was not refused: $($collisionResult.Output)"
    }
    Assert-EqualSha256 -Expected $collisionHash -Actual (Get-FileHash -LiteralPath $collisionPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Existing destination after refusal'
    Assert-EqualSha256 -Expected $wimHashBefore -Actual (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Source after destination collision'
    Write-Host 'Working-copy collision guard passed: existing destination and source hashes unchanged.'

    # A known-existing backup target must be detected before any working copy/log/manifest write.
    $backupCollisionCopy = Join-Path $workRoot 'backup collision copy.wim'
    $backupCollisionPath = "$backupCollisionCopy.bak"
    $backupCollisionLog = Join-Path $workRoot 'backup collision log.txt'
    $backupCollisionManifest = Join-Path $workRoot 'backup collision manifest.jsonl'
    [System.IO.File]::WriteAllText($backupCollisionPath, 'preserve existing backup')
    $backupCollisionHash = (Get-FileHash -LiteralPath $backupCollisionPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $backupCollisionResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Backup = $true; Confirm = $false
        WorkingCopyPath = $backupCollisionCopy; LogPath = $backupCollisionLog
        EvidenceManifestPath = $backupCollisionManifest
    })
    if ($backupCollisionResult.ExitCode -eq 0 -or $backupCollisionResult.ComparableOutput.IndexOf('Backup destination already exists', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Existing backup destination was not refused by preflight: $($backupCollisionResult.Output)"
    }
    foreach ($unexpected in @($backupCollisionCopy, $backupCollisionLog, $backupCollisionManifest)) {
        if (Test-Path -LiteralPath $unexpected) { throw "Backup collision preflight created an unexpected output: $unexpected" }
    }
    Assert-EqualSha256 -Expected $backupCollisionHash -Actual (Get-FileHash -LiteralPath $backupCollisionPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Existing backup after refusal'
    Assert-EqualSha256 -Expected $wimHashBefore -Actual (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Source after backup collision'
    Write-Host 'Working-copy backup preflight passed: existing backup preserved; no copy/log/manifest created.'

    # Exercise the real discard cleanup using only the synthetic WIM. It has no
    # Windows registry hives, so the product must fail after mount and discard.
    $discardMountPath = Join-Path $workRoot 'discard mount'
    $discardLogPath = Join-Path $workRoot 'discard log.txt'
    $discardResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; Backup = $true; Confirm = $false
        WorkingCopyPath = $workingCopyPath; LogPath = $discardLogPath; MountDir = $discardMountPath
    })
    $discardOutput = $discardResult.Output
    if ($discardResult.ExitCode -eq 0) { throw "Synthetic image unexpectedly serviced successfully. Output: $discardOutput" }
    if (($discardOutput -replace '\s+', ' ').IndexOf('Mounted image is missing', [System.StringComparison]::Ordinal) -lt 0) {
        throw "Synthetic image did not reach the expected missing-hive failure. Output: $discardOutput"
    }
    if (($discardOutput -replace '\s+', ' ').IndexOf('Cleanup discard succeeded.', [System.StringComparison]::Ordinal) -lt 0) {
        throw "DISM discard cleanup did not report success. Output: $discardOutput"
    }
    if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) { throw 'Expected independent backup was not created.' }
    if (-not (Test-Path -LiteralPath $discardLogPath -PathType Leaf)) { throw 'Expected isolated failure log was not created.' }
    $wimHashAfterDiscard = (Get-FileHash -LiteralPath $wimPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $workingCopyHashAfterDiscard = (Get-FileHash -LiteralPath $workingCopyPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $backupHash = (Get-FileHash -LiteralPath $backupPath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $wimHashAfterDiscard -Context 'Original source after working-copy discard'
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $workingCopyHashAfterDiscard -Context 'Discarded working copy'
    Assert-EqualSha256 -Expected $wimHashBefore -Actual $backupHash -Context 'Working-copy backup'
    # Contract: after a script-created MountDir has been discarded AND DISM confirms the
    # mount is gone, the servicer removes its own empty directory and says so. Retaining an
    # empty directory forever is not promised anywhere; leaving residue behind would be the
    # actual defect. So the assertion is: no leftover content, and either the directory is
    # gone (reported) or, if present, it is empty.
    # The servicer reports removal from two paths with different capitalisation
    # ('Removed temporary mount directory' on the success path in the main flow,
    # 'Cleanup: removed temporary mount directory.' from the finally block), so match
    # case-insensitively on the phrase rather than pinning one path's wording.
    $removalReported = ($discardOutput -replace '\s+', ' ').IndexOf('removed temporary mount directory', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    if (Test-Path -LiteralPath $discardMountPath) {
        if (@(Get-ChildItem -LiteralPath $discardMountPath -Force -ErrorAction Stop).Count -ne 0) {
            throw 'Mount directory is not empty after discard cleanup.'
        }
        if ($removalReported) {
            throw 'Servicer reported removing the mount directory but it is still present.'
        }
    }
    elseif (-not $removalReported) {
        throw 'Mount directory is absent but removal was never reported; ownership is unproven.'
    }
    $mountedInfo = @(& $dismExe '/Get-MountedImageInfo' 2>&1 | ForEach-Object { $_.ToString() }) -join "`n"
    $mountedInfoExitCode = $LASTEXITCODE
    if ($mountedInfoExitCode -ne 0) { throw "DISM /Get-MountedImageInfo failed: $mountedInfo" }
    if (Test-ServicerPathInOutput -Text $mountedInfo -Path $discardMountPath) {
        throw "Synthetic image mount remains registered after discard: $discardMountPath"
    }
    Write-Host 'Discard failure-cleanup contract passed: synthetic WIM unchanged, backup matches source hash, and mount is discarded.'

    # --- Evidence manifest emission (R5 / Part 11 step 9) ---
    $manifestPath = Join-Path $workRoot 'evidence manifest.jsonl'
    $manifestWorkingCopyPath = Join-Path $workRoot 'manifest working copy.wim'
    $manifestMountPath = Join-Path $workRoot 'manifest mount'
    $manifestCopyExpected = Get-ServicerExpectedPath -Path $manifestWorkingCopyPath
    $manifestResult = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; Confirm = $false
        WorkingCopyPath = $manifestWorkingCopyPath; EvidenceManifestPath = $manifestPath
        MountDir = $manifestMountPath; CataloguePath = $catalogueCopy
    })
    $manifestOutput = $manifestResult.Output
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Evidence manifest was not written on a real run (finally emission failed). Output: $manifestOutput" }
    $manifestLines = @(Get-Content -LiteralPath $manifestPath -Encoding UTF8)
    if ($manifestLines.Count -lt 1) { throw "Evidence manifest is empty. Output: $manifestOutput" }
    $envelope = $manifestLines[0] | ConvertFrom-Json
    if ($envelope.schema -ne 'ws1-evidence-manifest/1') { throw "Manifest schema unexpected: $($envelope.schema)" }
    if ($envelope.source_sha256 -cne $wimHashBefore) { throw 'Manifest source_sha256 does not match the WIM source hash.' }
    $manifestSourceExpected = (Resolve-Path -LiteralPath (Get-ServicerExpectedPath -Path $wimPath) -ErrorAction Stop).ProviderPath
    if (-not (Test-ServicerPathEquals -Actual $envelope.source_image_file -Path $wimPath) -and $envelope.source_image_file -cne $manifestSourceExpected) { throw "Manifest source_image_file does not match the original input WIM: '$($envelope.source_image_file)' (expected '$wimPath' or '$manifestSourceExpected')." }
    if (-not (Test-ServicerPathEquals -Actual $envelope.image_file -Path $manifestWorkingCopyPath) -and $envelope.image_file -cne $manifestCopyExpected) { throw "Manifest image_file does not match the working-copy target: '$($envelope.image_file)' (expected '$manifestWorkingCopyPath' or '$manifestCopyExpected')." }
    if (-not (Test-ServicerPathEquals -Actual $envelope.catalogue_path -Path $catalogueCopy) -or $envelope.catalogue_sha256 -cne $catalogueHash -or $envelope.catalogue_schema_version -cne '1') { throw "Manifest catalogue path/hash/schema did not match the captured custom file: '$($envelope.catalogue_path)' (expected '$catalogueCopy' or '$catalogueExpectedPath'); '$($envelope.catalogue_sha256)' (expected '$catalogueHash'); '$($envelope.catalogue_schema_version)'." }
    Assert-EqualSha256 -Expected $catalogueHash -Actual (Get-FileHash -LiteralPath $catalogueCopy -Algorithm SHA256 -ErrorAction Stop).Hash -Context 'Custom catalogue after manifest run'
    $classRegistrySource = Join-Path $PSScriptRoot '..\catalog\classes.json'
    $classRegistryHash = (Get-FileHash -LiteralPath $classRegistrySource -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($envelope.PSObject.Properties.Name -notcontains 'class_registry_sha256' -or [string]::IsNullOrWhiteSpace([string]$envelope.class_registry_sha256)) { throw 'Manifest class_registry_sha256 is missing.' }
    if ($envelope.class_registry_sha256 -cne $classRegistryHash) { throw "Manifest class_registry_sha256 '$($envelope.class_registry_sha256)' does not match catalog\classes.json '$classRegistryHash'." }
    if ($envelope.class_registry_schema -ne 'classes/1') { throw "Manifest class_registry_schema unexpected: '$($envelope.class_registry_schema)'." }
    $classRegistryExpectedRows = @((Get-Content -LiteralPath $classRegistrySource -Raw -Encoding UTF8 | ConvertFrom-Json).classes).Count
    if ($envelope.class_registry_rows -ne $classRegistryExpectedRows) { throw "Manifest class_registry_rows '$($envelope.class_registry_rows)' does not match catalog\classes.json ($classRegistryExpectedRows)." }
    for ($li = 1; $li -lt $manifestLines.Count; $li++) {
        $null = $manifestLines[$li] | ConvertFrom-Json
    }
    Write-Host 'Evidence manifest emitted: valid JSON-lines envelope with matching source SHA-256.'

    # Negative control: reusing an existing manifest path must be refused (never overwrite).
    # Use a FRESH working copy: reusing the first one is refused earlier (and correctly) by
    # the working-copy-exists guard, which would never reach the manifest guard this test
    # exists to prove (CI run 49126946542).
    $manifestRetryWorkingCopy = Join-Path $workRoot 'manifest retry copy.wim'
    $manifestRetryMountPath = Join-Path $workRoot 'manifest retry mount'
    $manifestRetry = Invoke-ServicerCommandChild -Executable $childPowerShell -ScriptPath $scriptPath -Parameters ([ordered]@{
        ImageFile = $wimPath; Index = '1'; Discard = $true; Confirm = $false
        WorkingCopyPath = $manifestRetryWorkingCopy; EvidenceManifestPath = $manifestPath
        MountDir = $manifestRetryMountPath
    })
    if ($manifestRetry.ExitCode -eq 0) { throw 'Reusing an existing manifest path unexpectedly succeeded.' }
    if ($manifestRetry.ComparableOutput.IndexOf('EvidenceManifestPath already exists', [System.StringComparison]::Ordinal) -lt 0) {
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

# GitHub's `shell: powershell` wrapper exits with $LASTEXITCODE when one exists. Several
# assertions deliberately capture NONZERO native exits from the child servicer (a refusal is
# a success for the test), so a fully passing run still reported exit code 1 with no error
# message at all (runs 49127296771, 49127663760, 49128021171). Reset it explicitly.
$global:LASTEXITCODE = 0
Write-Host 'Preview and discard integration checks passed.'
