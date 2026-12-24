#Requires -Version 5.1
<#
.SYNOPSIS
    Prerelease kit smoke test: runs the documented Prerelease 1 test steps from a
    COPY of the Prerelease/ folder, the way an operator will run it.

.DESCRIPTION
    The canonical-script tests run from the repository root, so they never prove
    that the kit folder works on its own. This test copies Prerelease\ to a fresh
    directory, builds a tiny synthetic WIM with DISM, and runs the README steps as
    child processes under Windows PowerShell 5.1:

      0. PowerShell 7 is refused (README: "PowerShell 7 is refused"), if pwsh exists.
      1. Preview (-WhatIf, positive index): exit 0, the kit's own catalogue and class
         registry are the files read, and nothing is created or changed.
      2. Discard rehearsal (-Discard): the source WIM is byte-identical afterwards.
      3. Commit without -Backup: refused before any working copy is created.
      4. Commit with -Backup on the synthetic (non-Windows) image: invariants only.
         The source WIM is unchanged, and any .bak matches the source hash.

    The synthetic image is not Windows, so the real servicing outcome is not asserted.
    Only invariants (no source change, no stray mount, no unexpected output) are.
    Throws on any violated invariant. Elevated context required (CI runner is admin).
#>
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$kitSource = Join-Path $repoRoot 'Prerelease'
if (-not (Test-Path -LiteralPath (Join-Path $kitSource 'WIM-Servicer-2.0.0.ps1') -PathType Leaf)) {
    throw "Prerelease kit script not found under: $kitSource"
}

$tempBase = $env:RUNNER_TEMP
if ([string]::IsNullOrEmpty($tempBase)) { $tempBase = $env:TEMP }
$root = Join-Path $tempBase ('kit-smoke-' + [guid]::NewGuid().ToString('N'))
$kit = Join-Path $root 'kit'
$work = Join-Path $root 'work'
$src = Join-Path $root 'src'
$dism = Join-Path $env:WINDIR 'System32\dism.exe'
$powershell51 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $dism -PathType Leaf)) { throw "DISM not found: $dism" }
if (-not (Test-Path -LiteralPath $powershell51 -PathType Leaf)) { throw "Windows PowerShell 5.1 not found: $powershell51" }

New-Item -ItemType Directory -Path $kit, $work, $src | Out-Null
Copy-Item -Path (Join-Path $kitSource '*') -Destination $kit -Recurse -Force
$kitScript = Join-Path $kit 'WIM-Servicer-2.0.0.ps1'
$wim = Join-Path $root 'fixture.wim'
$mountLeftovers = @()
$results = New-Object System.Collections.Generic.List[string]

function Get-ChildOutcome {
    param([string]$Exe, [string[]]$ChildArgs)
    $outFile = Join-Path $root ('out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $errFile = Join-Path $root ('err-' + [guid]::NewGuid().ToString('N') + '.txt')
    $inFile = Join-Path $root 'empty-stdin.txt'
    if (-not (Test-Path -LiteralPath $inFile)) { [System.IO.File]::WriteAllText($inFile, '') }
    # RedirectStandardInput from an empty file: any prompt reads EOF instead of hanging.
    # Windows PowerShell 5.1 Start-Process joins -ArgumentList items with spaces and does NOT
    # quote them, so a value with a space (for example /Name:Kit Smoke Fixture) would split.
    $quoted = @(foreach ($a in $ChildArgs) {
            if ($a -match '\s' -and -not $a.StartsWith('"')) { '"' + $a + '"' } else { $a }
        })
    $proc = Start-Process -FilePath $Exe -ArgumentList $quoted -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile -RedirectStandardInput $inFile
    $text = ''
    foreach ($f in @($outFile, $errFile)) {
        if (Test-Path -LiteralPath $f -PathType Leaf) { $text += [System.IO.File]::ReadAllText($f) + "`n" }
    }
    Write-Host ('--- child exit ' + $proc.ExitCode + ': ' + ($ChildArgs -join ' '))
    $tail = if ($text.Length -gt 1200) { $text.Substring($text.Length - 1200) } else { $text }
    return [pscustomobject]@{ ExitCode = [int]$proc.ExitCode; Output = $text; Tail = $tail }
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Get-MountedPaths {
    $outcome = Get-ChildOutcome -Exe $dism -ChildArgs @('/English', '/Get-MountedImages')
    return $outcome.Output
}

function Assert-True {
    param([bool]$Condition, [string]$Message, [string]$Detail = '')
    if (-not $Condition) { throw ("KIT SMOKE FAILED: $Message" + $(if ($Detail) { " || DETAIL: $Detail" } else { '' })) }
    $results.Add("PASS: $Message")
}

try {
    # Synthetic image: DISM can capture any tree. It is not a Windows image, on purpose.
    $null = New-Item -ItemType Directory -Path (Join-Path $src 'Windows\System32') -Force
    [System.IO.File]::WriteAllText((Join-Path $src 'Windows\System32\marker.txt'), 'synthetic fixture')
    $capture = Get-ChildOutcome -Exe $dism -ChildArgs @('/English', '/Capture-Image', "/ImageFile:$wim", "/CaptureDir:$src", '/Name:Kit Smoke Fixture', '/Compress:fast', '/CheckIntegrity')
    if ($capture.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $wim -PathType Leaf)) {
        throw ('KIT SMOKE FAILED: DISM capture exit ' + $capture.ExitCode + '; output: ' + $capture.Output)
    }
    $results.Add('PASS: synthetic fixture WIM captured by DISM')
    $sourceHash = Get-Sha256 -Path $wim

    # Step 0: PowerShell 7 must be refused. Only when pwsh is installed on the runner.
    $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($pwsh) {
        $ps7Wc = Join-Path $work 'ps7-refusal.wim'
        $ps7 = Get-ChildOutcome -Exe $pwsh.Source -ChildArgs @('-NoProfile', '-NonInteractive', '-File', $kitScript, '-ImageFile', $wim, '-Index', '1', '-WorkingCopyPath', $ps7Wc, '-WhatIf')
        # The script's #Requires statement (PSEdition Desktop) refuses PowerShell 7 before any code runs;
        # the message is PowerShell's own, so accept either the #requires text or the script's text.
        Assert-True ($ps7.ExitCode -ne 0 -and ($ps7.Output.Contains("'Desktop'") -or $ps7.Output.Contains('Windows PowerShell 5.1 Desktop'))) 'PowerShell 7 run is refused (#Requires Desktop or the documented message)' -Detail ('exit ' + $ps7.ExitCode + ': ' + $ps7.Tail)
        Assert-True (-not (Test-Path -LiteralPath $ps7Wc)) 'PowerShell 7 refusal creates no working copy'
    }
    else { $results.Add('SKIP: pwsh not installed; PowerShell 7 refusal not exercised') }

    # Step 1: preview. Must succeed, read the KIT's own data files, and write nothing.
    $wc1 = Join-Path $work 'preview.wim'
    $preview = Get-ChildOutcome -Exe $powershell51 -ChildArgs @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $kitScript, '-ImageFile', $wim, '-Index', '1', '-WorkingCopyPath', $wc1, '-WhatIf')
    Assert-True ($preview.ExitCode -eq 0) 'step 1 preview exits 0' -Detail ('exit ' + $preview.ExitCode + ': ' + $preview.Tail)
    Assert-True ($preview.Output.Contains('WIM-Servicer-Catalogue.json') -and $preview.Output.Contains('classes.json')) 'step 1 reads the catalogue and class registry' -Detail ('exit ' + $preview.ExitCode + ': ' + $preview.Tail)
    Assert-True ($preview.Output.Contains($kit) -or $preview.Output.Contains('Prerelease')) 'step 1 resolves data files inside the kit folder' -Detail ('exit ' + $preview.ExitCode + ': ' + $preview.Tail)
    Assert-True (-not (Test-Path -LiteralPath $wc1)) 'step 1 preview creates no working copy'
    Assert-True ((Get-Sha256 -Path $wim) -eq $sourceHash) 'step 1 preview leaves the source WIM unchanged'

    # Step 2: discard rehearsal. Source must be byte-identical afterwards; no backup may appear.
    $wc2 = Join-Path $work 'discard.wim'
    $mount2 = Join-Path $work 'mount-discard'
    # -Command, not -File: under -File, '-Confirm:$false' is passed as the literal string and fails.
    $discardCmd = "& '$kitScript' -ImageFile '$wim' -Index 1 -WorkingCopyPath '$wc2' -MountDir '$mount2' -Discard -Confirm:`$false"
    $discard = Get-ChildOutcome -Exe $powershell51 -ChildArgs @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', $discardCmd)
    Write-Host ('step 2 discard exit code: ' + $discard.ExitCode)
    Assert-True ((Get-Sha256 -Path $wim) -eq $sourceHash) 'step 2 discard leaves the source WIM byte-identical' -Detail ('exit ' + $discard.ExitCode + ': ' + $discard.Tail)
    Assert-True (-not (Test-Path -LiteralPath ($wc2 + '.bak'))) 'step 2 discard creates no .bak'
    if (Get-MountedPaths | Select-String -SimpleMatch $mount2) { $mountLeftovers += $mount2 }

    # Step 3: commit without -Backup must be refused before any working copy exists.
    $wc3 = Join-Path $work 'commit-nobackup.wim'
    $commit = Get-ChildOutcome -Exe $powershell51 -ChildArgs @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $kitScript, '-ImageFile', $wim, '-Index', '1', '-WorkingCopyPath', $wc3)
    Assert-True ($commit.ExitCode -ne 0 -and $commit.Output.Contains('requires -Backup')) 'step 3 commit without -Backup is refused with the documented message' -Detail ('exit ' + $commit.ExitCode + ': ' + $commit.Tail)
    Assert-True (-not (Test-Path -LiteralPath $wc3)) 'step 3 refusal creates no working copy'

    # Step 4: commit with -Backup on the synthetic image. Outcome not asserted; invariants are.
    $wc4 = Join-Path $work 'commit-backup.wim'
    $mount4 = Join-Path $work 'mount-commit'
    $commit4Cmd = "& '$kitScript' -ImageFile '$wim' -Index 1 -WorkingCopyPath '$wc4' -MountDir '$mount4' -Backup -Confirm:`$false"
    $commit4 = Get-ChildOutcome -Exe $powershell51 -ChildArgs @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', $commit4Cmd)
    Write-Host ('step 4 commit exit code (not asserted, synthetic image): ' + $commit4.ExitCode)
    Assert-True ((Get-Sha256 -Path $wim) -eq $sourceHash) 'step 4 commit leaves the source WIM byte-identical' -Detail ('exit ' + $commit4.ExitCode + ': ' + $commit4.Tail)
    if (Test-Path -LiteralPath ($wc4 + '.bak') -PathType Leaf) {
        Assert-True ((Get-Sha256 -Path ($wc4 + '.bak')) -eq $sourceHash) 'step 4 .bak matches the source hash'
    }
    else { $results.Add('NOTE: step 4 wrote no .bak (run stopped before backup on this image)') }
    if (Get-MountedPaths | Select-String -SimpleMatch $mount4) { $mountLeftovers += $mount4 }

    Assert-True ($mountLeftovers.Count -eq 0) ('no DISM mount left behind (leftovers: ' + ($mountLeftovers -join ', ') + ')')
}
finally {
    # Always clean up any synthetic mount this run created, then report.
    foreach ($m in @((Join-Path $work 'mount-discard'), (Join-Path $work 'mount-commit'))) {
        if (Test-Path -LiteralPath $m -PathType Container) {
            $null = Get-ChildOutcome -Exe $dism -ChildArgs @('/English', '/Unmount-Image', "/MountDir:$m", '/Discard')
        }
    }
    foreach ($line in $results) { Write-Host $line }
}
Write-Host 'Prerelease kit smoke: all invariants held.'
