#Requires -Version 5.1
<#
.SYNOPSIS
    WS2 servicing transaction end to end on a synthetic image, with real DISM and
    reg.exe (elevated; CI runner).

.DESCRIPTION
    Builds a small WIM holding hand-made SYSTEM and SOFTWARE hives and an
    Automatic-Device-Join task, then runs Inventory, Plan, Apply (commit and
    discard), Verify and Rollback as child processes, reads the committed image
    back independently, and exercises the refusal and cleanup paths. After every
    run there must be no mounted image and no loaded script hive.

    This proves the transaction mechanics only. The image is not Windows, so no
    result here is evidence that a policy takes effect. The real-image and boot
    gates stay unexecuted.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$product = Join-Path $repoRoot 'WIM-Servicer-2.0.0.ps1'
$dism = Join-Path $env:SystemRoot 'System32\dism.exe'
$reg = Join-Path $env:SystemRoot 'System32\reg.exe'
$work = Join-Path $env:TEMP ('ws2e2e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$failures = New-Object System.Collections.Generic.List[string]

function Invoke-Tool {
    param([string] $FilePath, [string[]] $Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $output = & $FilePath @Arguments 2>&1 | Out-String }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw ('{0} {1} failed ({2}): {3}' -f $FilePath, ($Arguments -join ' '), $LASTEXITCODE, $output) }
    return $output
}

function Get-Sha256 {
    param([string] $Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Assert-True {
    param([string] $Name, [bool] $Condition, [string] $Detail = '')
    if ($Condition) { Write-Host "E2E OK   $Name" }
    else {
        $script:failures.Add("$Name $Detail")
        Write-Host "E2E FAIL $Name $Detail" -ForegroundColor Red
    }
}

function Assert-NoResidue {
    param([string] $Name)
    $mounted = Invoke-Tool $dism @('/English', '/Get-MountedImageInfo')
    if ($mounted -match 'Mount Dir') { Assert-True "$Name leaves no mounted image" $false ($mounted -replace '\s+', ' ') }
    $hives = @((Invoke-Tool $reg @('query', 'HKLM')) -split "`r?`n" | Where-Object { $_ -match '\\OWH_' })
    if ($hives.Count -gt 0) { Assert-True "$Name leaves no loaded hive" $false ($hives -join ', ') }
}

# One child Windows PowerShell per run, so the process exit code is what is checked.
function Invoke-Phase {
    param([string] $Name, [int] $Expected, [string[]] $Arguments)
    $words = @($Arguments | ForEach-Object { if ($_ -match '^-[A-Za-z]') { $_ } else { "'" + ($_ -replace "'", "''") + "'" } })
    $command = "try { & '" + $product + "' " + ($words -join ' ') + '; exit $LASTEXITCODE } catch { Write-Host $_; exit 97 }'
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $captured = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $command 2>&1 | Out-String }
    finally { $ErrorActionPreference = $previous }
    $code = $LASTEXITCODE
    $tail = $captured -replace '\s+', ' '
    if ($tail.Length -gt 1500) { $tail = $tail.Substring($tail.Length - 1500) }
    Assert-True "$Name exits $Expected" ($code -eq $Expected) "(got $code): $tail"
    Assert-NoResidue $Name
}

function Get-JournalRecords {
    param([string] $WorkingCopy)
    $path = $WorkingCopy + '.TRANSACTIONS.jsonl'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json })
}

function New-Hives {
    param([string] $ConfigDirectory, [string] $DefaultUserHive)
    $key = 'HKCU\Software\WimServicerE2E-' + [guid]::NewGuid().ToString('N')
    try {
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\Select", '/v', 'Default', '/t', 'REG_DWORD', '/d', '1', '/f')
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Control\Session Manager", '/f')
        $null = Invoke-Tool $reg @('add', "$key\SYSTEM\ControlSet001\Services", '/f')
        $null = Invoke-Tool $reg @('add', "$key\SOFTWARE\Microsoft\Windows NT\CurrentVersion", '/v', 'ProductName', '/t', 'REG_SZ', '/d', 'WIM-Servicer synthetic', '/f')
        $null = Invoke-Tool $reg @('save', "$key\SYSTEM", (Join-Path $ConfigDirectory 'SYSTEM'), '/y')
        $null = Invoke-Tool $reg @('save', "$key\SOFTWARE", (Join-Path $ConfigDirectory 'SOFTWARE'), '/y')
        $null = Invoke-Tool $reg @('add', "$key\DefaultUser\Software", '/f')
        $null = Invoke-Tool $reg @('save', "$key\DefaultUser", $DefaultUserHive, '/y')
    }
    finally { $null = Invoke-Tool $reg @('delete', $key, '/f') }
}

try {
    # --- synthetic images ---------------------------------------------------
    $root = Join-Path $work 'image'
    $config = Join-Path $root 'Windows\System32\config'
    $taskDirectory = Join-Path $root 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join'
    New-Item -ItemType Directory -Path $config, $taskDirectory, (Join-Path $root 'Users\Default') | Out-Null
    New-Hives -ConfigDirectory $config -DefaultUserHive (Join-Path $root 'Users\Default\NTUSER.DAT')
    $taskRelative = 'Windows\System32\Tasks\Microsoft\Windows\Workplace Join\Automatic-Device-Join'
    Set-Content -LiteralPath (Join-Path $root $taskRelative) -Encoding Unicode -Value @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.6" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\Microsoft\Windows\Workplace Join\Automatic-Device-Join</URI>
  </RegistrationInfo>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions>
    <Exec>
      <Command>%SystemRoot%\System32\dsregcmd.exe</Command>
    </Exec>
  </Actions>
</Task>
'@
    $enrollRelative = 'Windows\System32\Tasks\Microsoft\Windows\EnterpriseMgmt\{0e2e0e2e-0000-4000-8000-000000000001}\Schedule #1 created by enrollment client'
    New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $root $enrollRelative)) | Out-Null
    Copy-Item -LiteralPath (Join-Path $root $taskRelative) -Destination (Join-Path $root $enrollRelative)
    # Real links a mounted image may carry: these must still never be followed.
    $outside = Join-Path $work 'outside'
    New-Item -ItemType Directory -Path $outside | Out-Null
    Set-Content -LiteralPath (Join-Path $outside 'secret.xml') -Value '<Task/>' -Encoding ASCII
    $null = Invoke-Tool $env:ComSpec @('/c', 'mklink', '/J', (Join-Path $root 'Windows\System32\Tasks\Escape'), $outside)
    $null = Invoke-Tool $env:ComSpec @('/c', 'mklink', (Join-Path $root 'Windows\System32\Tasks\linked.xml'), (Join-Path $outside 'secret.xml'))
    $source = Join-Path $work 'source.wim'
    # /NoRpFix keeps links that point outside the capture folder, as a hostile image would.
    $null = Invoke-Tool $dism @('/English', '/Capture-Image', "/ImageFile:$source", "/CaptureDir:$root", '/Name:ws2-e2e', '/CheckIntegrity', '/NoRpFix')
    $sourceSha = Get-Sha256 $source
    # TEMP-PROBE: how do mounts present captured links?
    $lines = New-Object System.Collections.Generic.List[string]
    $listing = Invoke-Tool $dism @('/English', '/List-Image', "/ImageFile:$source", '/Index:1')
    foreach ($match in ($listing -split "`r?`n" | Where-Object { $_ -match 'Escape|linked|Tasks\\$' })) { $lines.Add("list: $match") }
    foreach ($mode in @('optimized', 'plain')) {
        $probe = Join-Path $work ('probe-' + $mode)
        New-Item -ItemType Directory -Path $probe | Out-Null
        $mountArgs = @('/English', '/Mount-Image', "/ImageFile:$source", '/Index:1', "/MountDir:$probe", '/ReadOnly')
        if ($mode -eq 'optimized') { $mountArgs += '/Optimize' }
        $null = Invoke-Tool $dism $mountArgs
        try {
            $tasks = Join-Path $probe 'Windows\System32\Tasks'
            foreach ($child in @(Get-ChildItem -LiteralPath $tasks -Force)) { $lines.Add("$mode enum: $($child.Name) attr=$($child.Attributes) link=$($child.LinkType)") }
            foreach ($name in @('Escape', 'linked.xml')) {
                $path = Join-Path $tasks $name
                $exists = Test-Path -LiteralPath $path
                $attributes = try { [string][System.IO.File]::GetAttributes($path) } catch { $_.Exception.GetType().Name }
                $tag = try { (Invoke-Tool (Join-Path $env:SystemRoot 'System32\fsutil.exe') @('reparsepoint', 'query', $path)) -split "`r?`n" | Where-Object { $_ -match 'Tag value|Substitute Name|Print Name' } } catch { 'no reparse data' }
                $lines.Add("$mode direct $name exists=$exists attr=$attributes $($tag -join '; ')")
            }
        }
        finally { $null = Invoke-Tool $dism @('/English', '/Unmount-Image', "/MountDir:$probe", '/Discard') }
    }
    Write-Host ('::notice title=link probe::' + ($lines -join '%0A'))

    $bareRoot = Join-Path $work 'bare'
    New-Item -ItemType Directory -Path (Join-Path $bareRoot 'Windows') | Out-Null
    Set-Content -LiteralPath (Join-Path $bareRoot 'Windows\readme.txt') -Value 'no hives'
    $bare = Join-Path $work 'bare.wim'
    $null = Invoke-Tool $dism @('/English', '/Capture-Image', "/ImageFile:$bare", "/CaptureDir:$bareRoot", '/Name:bare', '/CheckIntegrity')

    $egress = Join-Path $work 'egress.json'
    Set-Content -LiteralPath $egress -Encoding ASCII -Value '[{"id":"e2e1","remote_addresses":["198.51.100.1"],"evidence":"ws2 e2e fixture"}]'
    $common = @('-ImageFile', $source, '-Index', '1', '-Confirm:$false')
    $gates = @('-OfflineRecoverySourceAvailable', '-AuthorizeOfflineApply', '-AuthorizeOfflinePolicyWrite')

    # --- Inventory and Plan ------------------------------------------------
    $inventoryCopy = Join-Path $work 'inventory.wim'
    Invoke-Phase 'Inventory' 0 (@('-Phase', 'Inventory', '-WorkingCopyPath', $inventoryCopy, '-OutputDirectory', (Join-Path $work 'inventory')) + $common)
    $inventoryJson = Join-Path $work 'inventory\ws2-offline-inventory.json'
    Assert-True 'Inventory writes its evidence' (Test-Path -LiteralPath $inventoryJson)
    $inventoryText = Get-Content -LiteralPath $inventoryJson -Raw
    $taskRecords = @(($inventoryText | ConvertFrom-Json).ScheduledTasks)
    foreach ($link in @('Escape', 'linked.xml')) {
        $skipped = @($taskRecords | Where-Object { ([string]$_.TaskFile).EndsWith('\Tasks\' + $link) -and $_.Status -eq 'SkippedReparsePoint' })
        Assert-True "Inventory records the link Tasks\$link and does not follow it" ($skipped.Count -eq 1) (($taskRecords | Select-Object TaskFile, Status | ConvertTo-Json -Compress))
    }
    Assert-True 'Inventory followed no link out of the image' (-not ($inventoryText -match 'secret\.xml'))
    $last = @(Get-JournalRecords $inventoryCopy) | Select-Object -Last 1
    Assert-True 'Inventory journal ends with the image discarded' ($last.RecordType -eq 'OutcomeCommitted' -and $last.ObservedState -eq 'Discarded') ($last | ConvertTo-Json -Compress)

    $planDirectory = Join-Path $work 'plan'
    Invoke-Phase 'Plan' 0 (@('-Phase', 'Plan', '-WorkingCopyPath', (Join-Path $work 'plan.wim'), '-OutputDirectory', $planDirectory, '-EgressBlockListPath', $egress) + $common)
    $planPath = Join-Path $planDirectory 'ws2-offline-plan.json'
    Assert-True 'Plan writes a plan' (Test-Path -LiteralPath $planPath)
    $planHash = Get-Sha256 $planPath

    # --- refusals before anything is copied -------------------------------
    $refused = Join-Path $work 'refused.wim'
    $applyArguments = @('-Phase', 'Apply', '-WorkingCopyPath', $refused, '-OutputDirectory', (Join-Path $work 'refused'), '-PlanPath', $planPath, '-EgressBlockListPath', $egress) + $common
    Invoke-Phase 'Apply without authorization' 12 ($applyArguments + @('-PlanHash', $planHash, '-OfflineRecoverySourceAvailable'))
    Invoke-Phase 'Apply with a wrong plan hash' 13 ($applyArguments + @('-PlanHash', ('0' * 64)) + $gates)
    Assert-True 'Refused Apply runs create nothing' (-not (Test-Path -LiteralPath $refused) -and -not (Test-Path -LiteralPath ($refused + '.TRANSACTIONS.jsonl')) -and -not (Test-Path -LiteralPath (Join-Path $work 'refused')))

    # --- Apply and commit --------------------------------------------------
    $serviced = Join-Path $work 'serviced.wim'
    $applyDirectory = Join-Path $work 'apply'
    $log = Join-Path $work 'apply.log'
    Invoke-Phase 'Apply' 0 (@('-Phase', 'Apply', '-WorkingCopyPath', $serviced, '-OutputDirectory', $applyDirectory, '-PlanPath', $planPath, '-PlanHash', $planHash, '-EgressBlockListPath', $egress, '-LogPath', $log) + $gates + $common)
    $record = Get-Content -LiteralPath (Join-Path $applyDirectory 'ws2-offline-transaction.json') -Raw | ConvertFrom-Json
    Assert-True 'Apply records a commit of this source' ($record.disposition -eq 'Committed' -and $record.source_image_sha256 -eq $sourceSha) ($record | ConvertTo-Json -Compress)
    Assert-True 'Apply records the committed image hash' ($record.committed_image_sha256 -eq (Get-Sha256 $serviced))
    $applied = Get-Content -LiteralPath (Join-Path $applyDirectory 'ws2-offline-apply.json') -Raw | ConvertFrom-Json
    Assert-True 'Apply policy readbacks pass' (@($applied.policies).Count -gt 0 -and @($applied.policies | Where-Object { -not $_.Passed }).Count -eq 0)
    Assert-True 'Apply egress readback passes' (@($applied.egress_block).Count -eq 1 -and [bool]$applied.egress_block[0].passed)
    Assert-True 'Apply disables the join task' ($applied.device_join_task.result -eq 'AppliedOffline') ([string]$applied.device_join_task.reason)
    Assert-True 'Apply writes its log' ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 0)
    $operations = @(Get-JournalRecords $serviced | Where-Object { $_.RecordType -eq 'OutcomeObserved' } | ForEach-Object { $_.ObservedState })
    Assert-True 'Apply journal observes unload before commit' (($operations -join ',') -match 'HiveUnloaded,HiveUnloaded,Committed') ($operations -join ',')

    # --- independent readback of the committed image ------------------------
    $check = Join-Path $work 'check'
    New-Item -ItemType Directory -Path $check | Out-Null
    $null = Invoke-Tool $dism @('/English', '/Mount-Image', "/ImageFile:$serviced", '/Index:1', "/MountDir:$check")
    try {
        $task = Get-Content -LiteralPath (Join-Path $check $taskRelative) -Raw
        Assert-True 'Committed image has the task disabled' ($task -match '<Enabled>false</Enabled>')
        $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SOFTWARE', (Join-Path $check 'Windows\System32\config\SOFTWARE'))
        try {
            $plan = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
            foreach ($row in @($plan.ApplicableReEnrollmentReduction)) {
                $relative = [string]$row.Path -replace '^HKLM:\\(SOFTWARE\\)?', ''
                $value = Invoke-Tool $reg @('query', "HKLM\WSE2E_SOFTWARE\$relative", '/v', [string]$row.Name)
                $match = [regex]::Match($value, 'REG_DWORD\s+0x([0-9a-fA-F]+)')
                Assert-True "Committed image holds $relative\$($row.Name)" ($match.Success -and [Convert]::ToInt64($match.Groups[1].Value, 16) -eq [int64]$row.Data) $value
            }
        }
        finally { $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SOFTWARE') }
        $null = Invoke-Tool $reg @('load', 'HKLM\WSE2E_SYSTEM', (Join-Path $check 'Windows\System32\config\SYSTEM'))
        try {
            $rules = Invoke-Tool $reg @('query', 'HKLM\WSE2E_SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules')
            Assert-True 'Committed image holds the egress rule' ($rules -match '198\.51\.100\.1') $rules
        }
        finally { $null = Invoke-Tool $reg @('unload', 'HKLM\WSE2E_SYSTEM') }
    }
    finally { $null = Invoke-Tool $dism @('/English', '/Unmount-Image', "/MountDir:$check", '/Discard') }

    # --- Verify and Rollback bound to the record ----------------------------
    Invoke-Phase 'Verify the committed image' 0 @('-Phase', 'Verify', '-ImageFile', $serviced, '-Index', '1', '-WorkingCopyPath', (Join-Path $work 'verify.wim'), '-OutputDirectory', $applyDirectory, '-Confirm:$false')
    Invoke-Phase 'Verify the source image' 12 @('-Phase', 'Verify', '-ImageFile', $source, '-Index', '1', '-WorkingCopyPath', (Join-Path $work 'verify-source.wim'), '-OutputDirectory', $applyDirectory, '-Confirm:$false')
    Invoke-Phase 'Rollback to the source' 0 (@('-Phase', 'Rollback', '-OutputDirectory', $applyDirectory) + $common)
    Invoke-Phase 'Rollback from the serviced image' 12 @('-Phase', 'Rollback', '-ImageFile', $serviced, '-Index', '1', '-OutputDirectory', $applyDirectory, '-Confirm:$false')

    # --- discard paths ------------------------------------------------------
    $discardDirectory = Join-Path $work 'discard'
    Invoke-Phase 'Apply with -Discard' 0 (@('-Phase', 'Apply', '-WorkingCopyPath', (Join-Path $work 'discarded.wim'), '-OutputDirectory', $discardDirectory, '-PlanPath', $planPath, '-PlanHash', $planHash, '-EgressBlockListPath', $egress, '-Discard') + $gates + $common)
    $record = Get-Content -LiteralPath (Join-Path $discardDirectory 'ws2-offline-transaction.json') -Raw | ConvertFrom-Json
    Assert-True 'Discarded Apply records no committed image' ($record.disposition -eq 'Discarded' -and $null -eq $record.committed_image_sha256)
    $bareCopy = Join-Path $work 'bare-copy.wim'
    Invoke-Phase 'Image without hives' 10 @('-Phase', 'Inventory', '-ImageFile', $bare, '-Index', '1', '-WorkingCopyPath', $bareCopy, '-Confirm:$false')
    $last = @(Get-JournalRecords $bareCopy) | Select-Object -Last 1
    Assert-True 'Failed run discards its mount' ($last.OperationIdentity -eq 'DiscardImage (cleanup)' -and $last.ObservedState -eq 'Discarded') ($last | ConvertTo-Json -Compress)

    # --- WS1 servicing commits through the same link guards -----------------
    $ws1Copy = Join-Path $work 'ws1.wim'
    $ws1Evidence = Join-Path $work 'ws1'
    New-Item -ItemType Directory -Path $ws1Evidence | Out-Null
    $ws1Log = Join-Path $ws1Evidence 'ws1.log'
    $ws1Manifest = Join-Path $ws1Evidence 'manifest.json'
    $before = $failures.Count
    Invoke-Phase 'WS1 servicing commit' 0 (@('-WorkingCopyPath', $ws1Copy, '-Backup', '-DisableEnrollmentTasks', '-SetOobeUnattendAnswers', '-EvidenceManifestPath', $ws1Manifest, '-LogPath', $ws1Log) + $common)
    if ($failures.Count -gt $before -and (Test-Path -LiteralPath $ws1Log)) {
        $errors = @(Get-Content -LiteralPath $ws1Log | Where-Object { $_ -match '\[(Error|Warning)\]' } | Select-Object -First 40)
        Write-Host ('::error title=WS1 log errors and warnings::' + ($errors -join '%0A'))
    }
    Assert-True 'WS1 manifest lists the written settings' (@(Select-String -LiteralPath $ws1Manifest -SimpleMatch '"kind":"setting"').Count -gt 0)
    $last = @(Get-JournalRecords $ws1Copy) | Select-Object -Last 1
    Assert-True 'WS1 journal ends with the image committed' ($last.RecordType -eq 'OutcomeCommitted' -and $last.ObservedState -eq 'Committed') ($last | ConvertTo-Json -Compress)
    $ws1Check = Join-Path $work 'ws1-check'
    New-Item -ItemType Directory -Path $ws1Check | Out-Null
    $null = Invoke-Tool $dism @('/English', '/Mount-Image', "/ImageFile:$ws1Copy", '/Index:1', "/MountDir:$ws1Check", '/ReadOnly')
    try {
        foreach ($relative in @($taskRelative, $enrollRelative)) {
            $text = Get-Content -LiteralPath (Join-Path $ws1Check $relative) -Raw
            Assert-True "WS1 disabled $relative" ($text -match '<Enabled>false</Enabled>') $text
        }
        Assert-True 'WS1 wrote the OOBE answer file' (Test-Path -LiteralPath (Join-Path $ws1Check 'Windows\Panther\unattend.xml'))
    }
    finally { $null = Invoke-Tool $dism @('/English', '/Unmount-Image', "/MountDir:$ws1Check", '/Discard') }

    Assert-True 'Source image is unchanged' ((Get-Sha256 $source) -eq $sourceSha)
    $outsideFiles = @(Get-ChildItem -LiteralPath $outside -Force)
    Assert-True 'Nothing outside the images was changed' ($outsideFiles.Count -eq 1 -and (Get-Content -LiteralPath (Join-Path $outside 'secret.xml') -Raw).Trim() -eq '<Task/>')
}
catch {
    # Job logs are not readable through the API; keep every recorded failure.
    $failures.Add(('harness stopped at line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message))
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) { throw ('WS2 transaction end-to-end FAILED: ' + ($failures -join ' | ')) }
Write-Host '::notice title=WS2 transaction end-to-end::synthetic image: inventory, plan, apply/commit, readback, verify, rollback, discard and cleanup paths, plus a WS1 commit, passed'
