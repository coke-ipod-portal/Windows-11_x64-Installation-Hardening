#Requires -Version 5.1
<#
.SYNOPSIS
    WS2 CLI exit-code smoke (review P4-13): the real script CLI as a child
    process, asserting the documented exit codes.

.DESCRIPTION
    Runs WIM-Servicer-2.0.0.ps1 against placeholder files that are not real
    images, so nothing can be mounted:

      * -WhatIf previews of all five phases with the full WS2 parameter set -> 0
      * missing or removed parameters and WS1-only parameters (refused by
        parameter binding)                                                  -> 1
      * bad source, index, working copy, mount dir or egress list           -> 10
      * real runs refused by a phase gate or plan hash before anything is
        copied                                                              -> 12, 13
      * Rollback against a crafted transaction record                       -> 0 / 12

    The servicing path itself runs in tests/ws2-transaction-e2e.ps1.
    Elevated context required (CI runner is admin). Throws on any mismatch.
#>
$ErrorActionPreference = 'Continue'

$repoRoot = $null
if ($PSScriptRoot) { $repoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $repoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $repoRoot = (Get-Location).Path }
$scriptPath = Join-Path $repoRoot 'WIM-Servicer-2.0.0.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw "product script not found: $scriptPath" }

$failures = New-Object System.Collections.Generic.List[string]

function Invoke-SmokeCase {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string[]] $Argv,
        [Parameter(Mandatory = $true)][int[]] $Expected
    )
    $captured = (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath @Argv 2>&1 | Out-String)
    $code = $LASTEXITCODE
    if ($Expected -notcontains [int]$code) {
        # Include the child's tail so the CI annotation shows the real refusal
        # message (which class marker it carried, or that it carried none).
        $tail = $captured -replace '\s+', ' '
        if ($tail.Length -gt 600) { $tail = $tail.Substring($tail.Length - 600) }
        $script:failures.Add(('FAIL {0}: expected exit [{1}] got {2}; child output tail: {3}' -f $Name, ($Expected -join ','), $code, $tail))
        Write-Host ("SMOKE FAIL {0}: exit {1} (expected {2})" -f $Name, $code, ($Expected -join ',')) -ForegroundColor Red
    }
    else {
        Write-Host ("SMOKE OK   {0}: exit {1}" -f $Name, $code)
    }
}

function Get-Sha256 {
    param([string] $Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# --- fixtures: placeholder files, never a mountable image ---
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('ws2smoke-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$source = Join-Path $work 'source.wim'
Set-Content -LiteralPath $source -Value 'smoke placeholder, not an image' -Encoding ASCII
$sourceSha = Get-Sha256 $source
$esd = Join-Path $work 'source.esd'
Set-Content -LiteralPath $esd -Value 'smoke placeholder' -Encoding ASCII
$existing = Join-Path $work 'existing.wim'
Set-Content -LiteralPath $existing -Value 'already there' -Encoding ASCII
$fullMount = Join-Path $work 'full-mount'
New-Item -ItemType Directory -Path $fullMount | Out-Null
Set-Content -LiteralPath (Join-Path $fullMount 'file.txt') -Value 'not empty' -Encoding ASCII
$egress = Join-Path $work 'egress.json'
Set-Content -LiteralPath $egress -Encoding ASCII -Value '[{"id":"smoke1","remote_addresses":["198.51.100.1"],"evidence":"ws2 cli smoke fixture"}]'
$badEgress = Join-Path $work 'egress-bad.json'
Set-Content -LiteralPath $badEgress -Encoding ASCII -Value 'this is not json'
$plan = Join-Path $work 'plan.json'
Set-Content -LiteralPath $plan -Encoding ASCII -Value '{}'
$zeroHash = ('0' * 64)
$working = Join-Path $work 'serviced.wim'
$evidence = Join-Path $work 'evidence'

$image = @('-ImageFile', $source, '-Index', '1')
$preview = $image + @(
    '-WorkingCopyPath', $working,
    '-MountDir', (Join-Path $work 'mount'),
    '-ReferenceSha256', $sourceSha,
    '-OutputDirectory', $evidence,
    '-PlanPath', $plan,
    '-PlanHash', $zeroHash,
    '-LogPath', (Join-Path $work 'ws2.log'),
    '-InventoryPath', (Join-Path $work 'inventory.json'),
    '-SkipCertificateInventory',
    '-OfflineRecoverySourceAvailable',
    '-RiskGateOverride', '-RiskGateOverrideReason', 'DisposableLab',
    '-EgressBlockListPath', $egress,
    '-Discard',
    '-Confirm'
)

# 1) every phase preview with the full WS2 parameter set -> 0
foreach ($phase in @('Inventory', 'Plan', 'Apply', 'Verify', 'Rollback')) {
    Invoke-SmokeCase -Name "phase-$phase-full-params-whatif" -Expected @(0) -Argv (@('-Phase', $phase, '-WhatIf') + $preview)
}

# 2) parameter binding refusals (before any script code) -> 1
Invoke-SmokeCase -Name 'missing-ImageFile' -Expected @(1) -Argv @('-Phase', 'Inventory', '-Index', '1', '-WhatIf')
Invoke-SmokeCase -Name 'missing-Index' -Expected @(1) -Argv @('-Phase', 'Inventory', '-ImageFile', $source, '-WhatIf')
Invoke-SmokeCase -Name 'nonexistent-ImageFile' -Expected @(1) -Argv @('-Phase', 'Inventory', '-ImageFile', (Join-Path $work 'none.wim'), '-Index', '1', '-WhatIf')
Invoke-SmokeCase -Name 'removed-ImageRoot' -Expected @(1) -Argv (@('-Phase', 'Inventory', '-ImageRoot', $work, '-WhatIf') + $image)
foreach ($ws1Only in @('-KitchenSink', '-Force', '-SkipEdge', '-Backup')) {
    Invoke-SmokeCase -Name "WS1-only-$ws1Only" -Expected @(1) -Argv (@('-Phase', 'Inventory', $ws1Only, '-WhatIf') + $image)
}

# 3) script refusals on a preview -> 10
Invoke-SmokeCase -Name 'source-not-wim' -Expected @(10) -Argv @('-Phase', 'Inventory', '-ImageFile', $esd, '-Index', '1', '-WhatIf')
Invoke-SmokeCase -Name 'index-zero' -Expected @(10) -Argv @('-Phase', 'Inventory', '-ImageFile', $source, '-Index', '0', '-WhatIf')
Invoke-SmokeCase -Name 'working-copy-is-source' -Expected @(10) -Argv (@('-Phase', 'Inventory', '-WorkingCopyPath', $source, '-WhatIf') + $image)
Invoke-SmokeCase -Name 'working-copy-exists' -Expected @(10) -Argv (@('-Phase', 'Inventory', '-WorkingCopyPath', $existing, '-WhatIf') + $image)
Invoke-SmokeCase -Name 'working-copy-not-wim' -Expected @(10) -Argv (@('-Phase', 'Inventory', '-WorkingCopyPath', (Join-Path $work 'serviced.esd'), '-WhatIf') + $image)
Invoke-SmokeCase -Name 'mount-dir-not-empty' -Expected @(10) -Argv (@('-Phase', 'Inventory', '-MountDir', $fullMount, '-WhatIf') + $image)
Invoke-SmokeCase -Name 'malformed-egress-list' -Expected @(1, 10) -Argv (@('-Phase', 'Inventory', '-EgressBlockListPath', $badEgress, '-WhatIf') + $image)

# 4) real runs refused before anything is copied or mounted
$apply = @('-Phase', 'Apply', '-WorkingCopyPath', $working, '-OutputDirectory', $evidence) + $image
$gates = @('-OfflineRecoverySourceAvailable', '-AuthorizeOfflineApply', '-AuthorizeOfflinePolicyWrite')
Invoke-SmokeCase -Name 'apply-without-authorization' -Expected @(12) -Argv $apply
Invoke-SmokeCase -Name 'apply-without-plan' -Expected @(12) -Argv ($apply + $gates)
Invoke-SmokeCase -Name 'apply-wrong-plan-hash' -Expected @(13) -Argv ($apply + $gates + @('-PlanPath', $plan, '-PlanHash', $zeroHash))
Invoke-SmokeCase -Name 'reference-hash-mismatch' -Expected @(10) -Argv ($apply + @('-ReferenceSha256', $zeroHash))
Invoke-SmokeCase -Name 'verify-without-record' -Expected @(12) -Argv (@('-Phase', 'Verify', '-WorkingCopyPath', $working, '-OutputDirectory', $evidence) + $image)
Invoke-SmokeCase -Name 'inventory-without-working-copy' -Expected @(10) -Argv (@('-Phase', 'Inventory') + $image)

# 5) Rollback reads the Apply record and mounts nothing
$recorded = Join-Path $work 'recorded'
New-Item -ItemType Directory -Path $recorded | Out-Null
Set-Content -LiteralPath (Join-Path $recorded 'ws2-offline-transaction.json') -Encoding ASCII -Value (@{
        disposition = 'Committed'; source_image_sha256 = $sourceSha; committed_image_sha256 = $zeroHash; image_index = 1
    } | ConvertTo-Json)
Invoke-SmokeCase -Name 'rollback-to-recorded-source' -Expected @(0) -Argv (@('-Phase', 'Rollback', '-OutputDirectory', $recorded) + $image)
Invoke-SmokeCase -Name 'rollback-other-image' -Expected @(12) -Argv @('-Phase', 'Rollback', '-ImageFile', $existing, '-Index', '1', '-OutputDirectory', $recorded)

$leftovers = @(Get-ChildItem -LiteralPath $work -Recurse -Force | Where-Object { $_.Name -like 'serviced.wim*' -or $_.Name -eq 'evidence' })
if ($leftovers.Count -gt 0) { $failures.Add('refused runs created: ' + (($leftovers | ForEach-Object { $_.FullName }) -join ', ')) }

# --- cleanup ---
try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } catch { }

if ($failures.Count -gt 0) {
    # Throw (not exit): this script runs in-process inside the CI step, where a
    # bare `exit 1` never reaches the step's try/catch and $LASTEXITCODE still
    # reflects the last native child (a refusal case), making the step fail
    # even when every assertion passed.
    throw ('WS2 CLI smoke FAILED: ' + ($failures -join ' | '))
}
Write-Host 'WS2 CLI smoke passed: all previews and refusal codes matched.'
