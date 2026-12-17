#Requires -Version 5.1
<#
.SYNOPSIS
    WS2 CLI end-to-end smoke (review P4-13): real script CLI per phase with -WhatIf
    and every WS2 parameter, asserting the documented exit codes.

.DESCRIPTION
    Runs WIM-Servicer-0.3.0.ps1 as a CHILD POWERSHELL PROCESS for each WS2 phase
    against a synthetic mounted-image fixture (dummy SYSTEM/SOFTWARE files), so the
    process exit code - not a PowerShell return value - is what gets asserted:

      * Inventory/Plan/Apply/Verify/Rollback previews with the full WS2 parameter
        set        -> 0
      * missing ImageRoot, drive-root ImageRoot, live C:\Windows ImageRoot,
        fixture without hives, malformed egress list                -> 10 / nonzero
      * WS1-only parameters on the WS2 invocation -> nonzero (parameter binding
        rejects them before the script body; they can never trigger a code path)

    No hive is ever loaded (all successful cases are -WhatIf; refusal cases stop
    before hive loading). Elevated context required (CI runner is admin).
    Exit 0 = all assertions passed; exit 1 = failures listed on stderr.
#>
$ErrorActionPreference = 'Continue'

$repoRoot = $null
if ($PSScriptRoot) { $repoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $repoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $repoRoot = (Get-Location).Path }
$scriptPath = Join-Path $repoRoot 'WIM-Servicer-0.3.0.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw "product script not found: $scriptPath" }

$failures = New-Object System.Collections.Generic.List[string]

function Invoke-SmokeCase {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string[]] $Argv,
        [Parameter(Mandatory = $true)][int[]] $Expected
    )
    $captured = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath @Argv 2>&1 | Out-String)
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

# --- fixture: a fake mounted Windows root with dummy hive files ---
$fxRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ws2smoke-' + [guid]::NewGuid().ToString('N'))
$configDir = Join-Path $fxRoot 'Windows\System32\config'
New-Item -ItemType Directory -Path $configDir -Force | Out-Null
Set-Content -LiteralPath (Join-Path $configDir 'SYSTEM') -Value 'smoke-dummy-system-hive' -Encoding ASCII
Set-Content -LiteralPath (Join-Path $configDir 'SOFTWARE') -Value 'smoke-dummy-software-hive' -Encoding ASCII
$noHiveRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ws2smoke-empty-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $noHiveRoot 'Windows') -Force | Out-Null

# Evidence/plan/log paths must live OUTSIDE the fixture root: WS2 correctly
# refuses output paths whose ancestors contain Windows\System32 (they would be
# writes into the mounted image), and that refusal is unmarked -> exit 1.
$workRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ws2smoke-work-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
$outDir = Join-Path $workRoot 'out'
$planPath = Join-Path $workRoot 'plan.json'
$logPath = Join-Path $workRoot 'ws2.log'
$invPath = Join-Path $workRoot 'inventory.json'
$egressPath = Join-Path $workRoot 'egress.json'
Set-Content -LiteralPath $egressPath -Encoding ASCII -Value '[{"id":"smoke1","remote_addresses":["198.51.100.1"],"evidence":"ws2 cli smoke fixture"}]'
$badEgressPath = Join-Path $workRoot 'egress-bad.json'
Set-Content -LiteralPath $badEgressPath -Encoding ASCII -Value 'this is not json'
$planHash = ('ab' * 32)

$common = @(
    '-SystemHiveName', 'SMOKESYS',
    '-SoftwareHiveName', 'SMOKESOFT',
    '-OutputDirectory', $outDir,
    '-PlanPath', $planPath,
    '-PlanHash', $planHash,
    '-LogPath', $logPath,
    '-SkipCertificateInventory',
    '-OfflineRecoverySourceAvailable',
    '-RiskGateOverride', '-RiskGateOverrideReason', 'DisposableLab',
    '-EgressBlockListPath', $egressPath,
    '-InventoryPath', $invPath,
    '-Confirm'
)

# 1) every phase preview with the full WS2 parameter set -> 0
foreach ($phase in @('Inventory', 'Plan', 'Apply', 'Verify', 'Rollback')) {
    Invoke-SmokeCase -Name "phase-$phase-full-params-whatif" -Expected @(0) -Argv (@('-ImageRoot', $fxRoot, '-Phase', $phase, '-WhatIf') + $common)
}

# 2) parameter refusals -> documented codes.
#    missing -ImageRoot is refused by PowerShell parameter binding itself
#    (Mandatory = $true on the OfflineRemediation set) before any script code
#    runs, so -File exits with the generic 1 - the same class as the WS1-only
#    binding rejections below, not a script-thrown ParamError (10).
Invoke-SmokeCase -Name 'missing-ImageRoot' -Expected @(1) -Argv (@('-Phase', 'Inventory', '-WhatIf'))
Invoke-SmokeCase -Name 'drive-root-ImageRoot' -Expected @(10) -Argv (@('-ImageRoot', 'C:\', '-Phase', 'Inventory', '-WhatIf'))
Invoke-SmokeCase -Name 'live-Windows-ImageRoot' -Expected @(10) -Argv (@('-ImageRoot', $env:SystemRoot, '-Phase', 'Inventory', '-WhatIf'))
Invoke-SmokeCase -Name 'fixture-without-hives' -Expected @(10) -Argv (@('-ImageRoot', $noHiveRoot, '-Phase', 'Inventory', '-WhatIf'))

# 3) malformed egress list is refused before any preview return (nonzero).
#    Built without the common -EgressBlockListPath so the refusal comes from
#    list validation, not a duplicate-parameter binding error.
$commonNoEgress = @($common)
for ($i = 0; $i -lt $commonNoEgress.Count; $i++) {
    if ($commonNoEgress[$i] -eq '-EgressBlockListPath') {
        $commonNoEgress = @($commonNoEgress[0..$i]) + @($commonNoEgress[($i + 2)..($commonNoEgress.Count - 1)])
        break
    }
}
Invoke-SmokeCase -Name 'malformed-egress-list' -Expected @(1, 10) -Argv (@('-ImageRoot', $fxRoot, '-Phase', 'Inventory', '-WhatIf', '-EgressBlockListPath', $badEgressPath) + $commonNoEgress)

# 4) WS1-only parameters on a WS2 invocation: parameter binding refuses them
#    (nonzero, script body never runs). Exact code is a binding error, not a
#    documented WS2 code - assert only that it can never be a silent success.
Invoke-SmokeCase -Name 'WS1-KitchenSink-on-WS2' -Expected @(1) -Argv (@('-ImageRoot', $fxRoot, '-Phase', 'Inventory', '-KitchenSink', '-WhatIf'))
Invoke-SmokeCase -Name 'WS1-Force-on-WS2' -Expected @(1) -Argv (@('-ImageRoot', $fxRoot, '-Phase', 'Inventory', '-Force', '-WhatIf'))

# --- cleanup ---
try { Remove-Item -LiteralPath $fxRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $noHiveRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }

if ($failures.Count -gt 0) {
    # Throw (not exit): this script runs in-process inside the CI step, where a
    # bare `exit 1` never reaches the step's try/catch and $LASTEXITCODE still
    # reflects the last native child (a refusal case), making the step fail
    # even when every assertion passed.
    throw ('WS2 CLI smoke FAILED: ' + ($failures -join ' | '))
}
Write-Host 'WS2 CLI smoke passed: all phase previews and refusal codes matched the README table.'
