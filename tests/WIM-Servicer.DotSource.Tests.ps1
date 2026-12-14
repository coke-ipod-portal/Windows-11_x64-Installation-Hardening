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

# Pester 5 runs It bodies outside this file scope; expose the helper globally.
function global:Invoke-WimPesterChild {
    param([string] $Executable, [string[]] $Arguments)
    $savedPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 treats redirected native stderr as ErrorRecords.
        # Expected refusals must reach assertions instead of terminating Pester.
        $ErrorActionPreference = 'Continue'
        $captured = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $global:LASTEXITCODE = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $savedPreference }
    return $captured
}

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
            $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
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

    It 'accepts every real catalogue path and rejects traversal/provider/unauthorized paths without a hive' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $wrapper = Join-Path $TestDrive 'catalogue-path-guard.ps1'
        $escapedProduct = $productPath.Replace("'", "''")
        $escapedCatalogue = $cataloguePath.Replace("'", "''")
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$document = Get-Content -LiteralPath '__CATALOGUE__' -Raw -Encoding UTF8 | ConvertFrom-Json
if (@($document.settings).Count -ne 159) { throw 'Shipped row count changed.' }
foreach ($row in $document.settings) {
    if (-not (Test-CatalogueRegistryPath -Path $row.path)) { throw "Real catalogue path refused: $($row.id) $($row.path)" }
}
$catalog = @(Get-PolicyCatalog)
if ($catalog.Count -ne 94) { throw "Default catalogue unexpectedly changed: $($catalog.Count) (expected 90 sourced static + 4 parameter rows)" }
foreach ($blocked in @('W1-0147','W1-0151','W1-0152','W1-0153','W1-0157')) {
    if (@($catalog | Where-Object { $_.CatalogueId -eq $blocked }).Count -ne 0) { throw "Default catalogue included blocked/opt-in row $blocked" }
}
if (@($catalog | Where-Object { $_.CatalogueId -eq 'W1-0146' }).Count -ne 1) { throw 'Sourced Workplace Join policy missing.' }
$bad = @('Policies\Microsoft\..\Escape', 'Policies\Microsoft\Bad/Child', 'HKLM:\SOFTWARE\Policies\Microsoft', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE', '\Policies\Microsoft', 'C:\Policies\Microsoft', 'Microsoft\Unreviewed', 'Policies\OtherVendor', 'Policies\WindowsNotepad\Child', 'Microsoft\Windows\CurrentVersion\Policies\Paint\Child', 'Policies\Microsoft\Bad*', 'Policies\Microsoft\\Child')
foreach ($path in $bad) {
    if (Test-CatalogueRegistryPath -Path $path) { throw "Unsafe catalogue path accepted: $path" }
}
[Console]::WriteLine('CATALOGUE_GUARD_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $escapedProduct).Replace('__CATALOGUE__', $escapedCatalogue)
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'CATALOGUE_GUARD_OK' }).Count | Should -Be 1
    }

    It 'rejects mixing LiveRemediation parameters with OfflineImage parameters in either direction' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $productPath -PathType Leaf)) { throw 'WIM product script missing.' }
        if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) { throw 'Windows PowerShell executable missing.' }

        # Live-only Phase plus an OfflineImage-only ImageFile must fail in parameter
        # binding before the script can reach its guarded operation body.
        $global:LASTEXITCODE = 0
        $mixedLiveOffline = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Phase', 'Inventory', '-ImageFile', $productPath))
        $liveOfflineExit = $LASTEXITCODE
        $mixedLiveOfflineText = ($mixedLiveOffline -join ' ') -replace '\s+', ' '
        $liveOfflineExit | Should -Not -Be 0
        $mixedLiveOfflineText | Should -Match 'Parameter set cannot be resolved'
        $mixedLiveOfflineText | Should -Not -Match 'WS2 preview Inventory'

        # OfflineImage-only Index plus a LiveRemediation-only output path must also
        # fail in binding. The existing directory is passed only as data; no operation
        # executes; the live branch must not run.
        $global:LASTEXITCODE = 0
        $mixedOfflineLive = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Index', '1', '-OutputDirectory', $global:WimDotSourceRepoRoot))
        $offlineLiveExit = $LASTEXITCODE
        $mixedOfflineLiveText = ($mixedOfflineLive -join ' ') -replace '\s+', ' '
        $offlineLiveExit | Should -Not -Be 0
        $mixedOfflineLiveText | Should -Match 'Parameter set cannot be resolved'
        $mixedOfflineLiveText | Should -Not -Match 'WS2 preview Inventory'

        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        $global:LASTEXITCODE = 0
        $mixedCatalogue = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Phase', 'Inventory', '-CataloguePath', $cataloguePath))
        $catalogueExit = $LASTEXITCODE
        $catalogueText = ($mixedCatalogue -join ' ') -replace '\s+', ' '
        $catalogueExit | Should -Not -Be 0
        $catalogueText | Should -Match 'Parameter set cannot be resolved'
        $catalogueText | Should -Not -Match 'WS2 preview Inventory'

        # Negative control: a valid LiveRemediation-only invocation passes binding
        # and reaches the guarded no-enumeration preview, distinguishing that from a
        # parameter cross-context failure.
        $global:LASTEXITCODE = 0
        $validLive = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Phase', 'Inventory', '-WhatIf'))
        $validLiveText = ($validLive -join ' ') -replace '\s+', ' '
        $validLiveText | Should -Match 'WS2 preview Inventory'
        $validLiveText | Should -Match 'no endpoint was accessed'

        # The explicit reduction phase is a valid phase name but remains behind an
        # explicit no-write authorization boundary.
        $global:LASTEXITCODE = 0
        $validReduction = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Phase', 'ReEnrollmentReduction'))
        $validReductionText = ($validReduction -join ' ') -replace '\s+', ' '
        $validReductionText | Should -Match 'WS2 phase refused before output or system changes'
        $validReductionText | Should -Match 'AuthorizeLivePolicyWrite'
        $global:LASTEXITCODE = 0
    }
}


Describe 'WS2 canonical rollback and local discovery contracts' {
    It 'keeps rollback reports, hash checks, and native calls truthful with mocked fixtures' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'ws2-rollback-contract'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'rollback.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$script:RunId = 'RUN-rollback-test'
$global:Ws2MockCalls = 0
function Start-Process {
    [CmdletBinding()]
    param([string] $FilePath, [string[]] $ArgumentList, [switch] $NoNewWindow, [switch] $PassThru, [switch] $Wait)
    $global:Ws2MockCalls++
    return [pscustomobject]@{ ExitCode = if ($env:WS2_MOCK_FAIL -eq '1') { 7 } else { 0 } }
}
function New-TestCase {
    param([string] $Name, [string] $Kind, [string] $Header, [string] $ExtraHeader, [switch] $Mismatch)
    $root = Join-Path '__OUT__' $Name
    $backups = Join-Path $root 'backups'
    $null = New-Item -ItemType Directory -Path $backups -Force
    $log = Join-Path $root 'event.jsonl'
    $results = @()
    if ($Kind) {
        $path = Join-Path $backups ('fixture.' + $Kind)
        if ($Kind -eq 'reg') { $content = "Windows Registry Editor Version 5.00`r`n`r`n[$Header]`r`n"; if ($ExtraHeader) { $content += "`r`n  [$ExtraHeader]  `r`n" }; [System.IO.File]::WriteAllText($path, $content, [System.Text.Encoding]::Unicode) }
        else { [System.IO.File]::WriteAllText($path, 'public certificate fixture', (New-Object System.Text.UTF8Encoding($false))) }
        $hash = Get-Sha256FileHex -Path $path
        if ($Mismatch) { $hash = '0' * 64 }
        $results += @{ Outcome = 'removed'; Backup = $path; BackupSha256 = $hash; Locator = 'HKLM:\SOFTWARE\Microsoft\Enrollments\11111111-1111-1111-1111-111111111111'; NativePath = 'HKLM\SOFTWARE\Microsoft\Enrollments\11111111-1111-1111-1111-111111111111' }
    }
    $manifest = Join-Path $root 'apply-results.json'
    [System.IO.File]::WriteAllText($manifest, (@{ Results = @($results) } | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    return @{ Root = $root; Log = $log }
}
$header = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments\11111111-1111-1111-1111-111111111111'
$empty = New-TestCase -Name 'empty'
$emptyResult = Invoke-Rollback -OutputDirectory $empty.Root -LogPath $empty.Log -Confirm:$false
if ($emptyResult.Restored -ne 0 -or $emptyResult.Failed -ne 0 -or $emptyResult.Unrestorable.Count -ne 0) { throw 'Empty rollback counts were wrong.' }
if (-not (Test-Path -LiteralPath (Join-Path $empty.Root 'rollback.json'))) { throw 'Empty rollback report missing.' }
if (-not (Test-Path -LiteralPath $empty.Log)) { throw 'Empty rollback event log missing.' }
$good = New-TestCase -Name 'good' -Kind 'reg' -Header $header
$goodResult = Invoke-Rollback -OutputDirectory $good.Root -LogPath $good.Log -Confirm:$false
if ($goodResult.Restored -ne 1 -or $goodResult.Failed -ne 0 -or $global:Ws2MockCalls -ne 1) {
    $diagnostic = if (Test-Path -LiteralPath $good.Log) { Get-Content -LiteralPath $good.Log -Raw } else { '' }
    throw "Verified registry rollback did not call mocked native import exactly once (restored=$($goodResult.Restored), failed=$($goodResult.Failed), calls=$global:Ws2MockCalls). $diagnostic"
}
$public = New-TestCase -Name 'public' -Kind 'cer'
$publicResult = Invoke-Rollback -OutputDirectory $public.Root -LogPath $public.Log -Confirm:$false
if ($publicResult.Restored -ne 0 -or $publicResult.Unrestorable.Count -ne 1) { throw 'Public certificate rollback was not honestly classified.' }
$bad = New-TestCase -Name 'bad-hash' -Kind 'reg' -Header $header -Mismatch
$badResult = Invoke-Rollback -OutputDirectory $bad.Root -LogPath $bad.Log -Confirm:$false
if ($badResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'Hash mismatch reached native import or was not counted as failure.' }
$wrong = New-TestCase -Name 'wrong-target' -Kind 'reg' -Header 'HKEY_LOCAL_MACHINE\SOFTWARE\Other'
$wrongResult = Invoke-Rollback -OutputDirectory $wrong.Root -LogPath $wrong.Log -Confirm:$false
if ($wrongResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'Mismatched backup target reached native import.' }
$mixed = New-TestCase -Name 'mixed-hive' -Kind 'reg' -Header $header -ExtraHeader 'HKEY_CURRENT_USER\SOFTWARE\Other'
$mixedResult = Invoke-Rollback -OutputDirectory $mixed.Root -LogPath $mixed.Log -Confirm:$false
if ($mixedResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'An unrelated hive in a backup reached native import.' }
$deletion = New-TestCase -Name 'deletion' -Kind 'reg' -Header $header -ExtraHeader ('-' + $header + '\Child')
$deletionResult = Invoke-Rollback -OutputDirectory $deletion.Root -LogPath $deletion.Log -Confirm:$false
if ($deletionResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'A deletion directive in a backup reached native import.' }
$spaced = New-TestCase -Name 'spaced-deletion' -Kind 'reg' -Header $header -ExtraHeader (' -' + $header + '\Child')
$spacedResult = Invoke-Rollback -OutputDirectory $spaced.Root -LogPath $spaced.Log -Confirm:$false
if ($spacedResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'An indented/spaced deletion directive reached native import.' }
$emptyHeader = New-TestCase -Name 'empty-header' -Kind 'reg' -Header $header -ExtraHeader ' '
$emptyResult = Invoke-Rollback -OutputDirectory $emptyHeader.Root -LogPath $emptyHeader.Log -Confirm:$false
if ($emptyResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 1) { throw 'An empty registry header reached native import.' }
$env:WS2_MOCK_FAIL = '1'
$failed = New-TestCase -Name 'native-failed' -Kind 'reg' -Header $header
$failedResult = Invoke-Rollback -OutputDirectory $failed.Root -LogPath $failed.Log -Confirm:$false
if ($failedResult.Failed -ne 1 -or $global:Ws2MockCalls -ne 2) { throw 'Native failure was not counted.' }
$before = Get-Sha256FileHex -Path (Join-Path $good.Root 'rollback.json')
$logBefore = Get-Sha256FileHex -Path $good.Log
$null = Invoke-Rollback -OutputDirectory $good.Root -LogPath $good.Log -WhatIf
if ((Get-Sha256FileHex -Path (Join-Path $good.Root 'rollback.json')) -ne $before -or (Get-Sha256FileHex -Path $good.Log) -ne $logBefore) { throw 'Rollback preview altered evidence.' }
[Console]::WriteLine('ROLLBACK_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__OUT__', $isolated.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'ROLLBACK_MOCK_OK' }).Count | Should -Be 1
    }

    It 'enumerates direct and GUID task descendants and treats join state as local hints' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'ws2-discovery-contract'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'discovery.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$global:Ws2TaskPaths = @()
function Get-ScheduledTask {
    [CmdletBinding()]
    param([string[]] $TaskPath)
    $global:Ws2TaskPaths = @($TaskPath)
    $parent = [pscustomobject]@{ TaskPath = '\Microsoft\Windows\EnterpriseMgmt\'; TaskName = 'Parent'; State = 'Ready' }
    $child = [pscustomobject]@{ TaskPath = '\Microsoft\Windows\EnterpriseMgmt\11111111-1111-1111-1111-111111111111\'; TaskName = 'Child'; State = 'Ready' }
    $outside = [pscustomobject]@{ TaskPath = '\Other\'; TaskName = 'Ignore'; State = 'Ready' }
    return @($parent, $child, $child, $outside)
}
function Test-Path {
    [CmdletBinding()]
    param([string] $LiteralPath)
    return ($LiteralPath -like 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -or $LiteralPath -like 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin')
}
function Get-ChildItem {
    [CmdletBinding()]
    param([string] $LiteralPath)
    return @([pscustomobject]@{ Name = 'synthetic-child' })
}
function Get-CimInstance {
    [CmdletBinding()]
    param([string] $ClassName)
    return [pscustomobject]@{ PartOfDomain = $true }
}
function Start-Process { [CmdletBinding()] param(); throw 'Discovery must not invoke a native or network-capable diagnostic.' }
$tasks = @(Get-EnrollmentScheduledTaskInventory)
if ($tasks.Count -ne 2 -or $global:Ws2TaskPaths.Count -ne 2 -or $global:Ws2TaskPaths[1] -ne '\Microsoft\Windows\EnterpriseMgmt\*') { throw 'Task parent/child discovery or de-duplication failed.' }
if ($tasks[1].Locator -notmatch '<redacted id>#[a-f0-9]{12}') { throw 'Task GUID was not redacted.' }
$join = Get-EntraJoinState
if ($join.Parsed.WorkplaceJoined -notlike '*current-user key only*' -or $join.Parsed.DomainJoined -notlike 'YES*' -or $join.Parsed.DeviceAuthStatus -notlike '*not collected*') { throw 'Join context or network boundary was misreported.' }
[Console]::WriteLine('DISCOVERY_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'DISCOVERY_MOCK_OK' }).Count | Should -Be 1
    }
}

Describe 'WS1 offline risk manifest and phase outcomes' {
    It 'writes reserved manifests from ordered and ordinary run dictionaries' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'ws1-manifest-dictionary'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'manifest.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$script:EvidenceRows = [System.Collections.ArrayList]::new()
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]::new()
$orderedPath = Join-Path '__OUT__' 'ordered.jsonl'
$ordinaryPath = Join-Path '__OUT__' 'ordinary.jsonl'
$stream = [System.IO.File]::Open($orderedPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
$stream.Dispose()
$run = [ordered]@{ schema = 'ws1-evidence-manifest/1'; run_id = 'ordered-fixture' }
Write-EvidenceManifest -ManifestPath $orderedPath -Run $run -Confirm:$false
$ordered = @(Get-Content -LiteralPath $orderedPath -Encoding UTF8)
if ($ordered.Count -ne 1) { throw 'Ordered manifest envelope was empty or duplicated.' }
$orderedEnvelope = $ordered[0] | ConvertFrom-Json
if ($orderedEnvelope.run_id -ne 'ordered-fixture' -or $orderedEnvelope.schema -ne 'ws1-evidence-manifest/1') { throw 'Ordered manifest envelope values were lost.' }
Write-EvidenceManifest -ManifestPath $ordinaryPath -Run @{ run_id = 'ordinary-fixture' } -Confirm:$false
$ordinary = @(Get-Content -LiteralPath $ordinaryPath -Encoding UTF8)
if ($ordinary.Count -ne 1 -or ($ordinary[0] | ConvertFrom-Json).run_id -ne 'ordinary-fixture') { throw 'Ordinary hashtable manifest envelope was not written.' }
[Console]::WriteLine('MANIFEST_DICTIONARY_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__OUT__', $isolated.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'MANIFEST_DICTIONARY_OK' }).Count | Should -Be 1
    }

    It 'serializes passing and failing risk checks and distinguishes discard, commit and empty selection' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'ws1-phase-contract'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'phases.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$script:EvidenceRows = [System.Collections.ArrayList]::new()
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]::new()
$base = @{ RunCompleted = $true; Committed = $true; Discarded = $false; VerificationEnabled = $true; VerificationPassed = $true; SourceHashRecorded = $true; WorkingCopyHashVerified = $true; HivesUnloaded = $true; MountClean = $true; RecoverySourceAvailable = $true; ReductionAttempted = $true; ValuesSelected = $true }
$pass = @(Get-OfflineNestedWs2PhaseResults @base)
$risk = @($pass | Where-Object { $_.phase -eq 'RiskGate' })[0]
if ($risk.status -ne 'Planned' -or $risk.checks.Count -ne 9 -or @($risk.checks.Values | Where-Object { -not $_ }).Count -ne 0) { throw 'Passing offline risk checks were not exact.' }
$verify = @($pass | Where-Object { $_.phase -eq 'Verify' })[0]
$rollback = @($pass | Where-Object { $_.phase -eq 'Rollback' })[0]
if ($verify.status -ne 'Applied' -or $rollback.status -ne 'NotApplicable') { throw 'Commit/verify phase results were wrong.' }
$manifest = Join-Path '__OUT__' 'passing.jsonl'
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]@($pass)
Write-EvidenceManifest -ManifestPath $manifest -Run @{ runId = 'fixture' } -Confirm:$false
$serialized = @(Get-Content -LiteralPath $manifest -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
$serializedRisk = @($serialized | Where-Object { $_.PSObject.Properties.Name -contains 'phase' -and $_.phase -eq 'RiskGate' })[0]
if (@($serializedRisk.checks.PSObject.Properties).Count -ne 9 -or $serializedRisk.checks.source_hash_recorded -ne $true -or $serializedRisk.checks.recovery_source_available -ne $true) { throw 'Passing risk checks were not serialized.' }
$base.Committed = $false; $base.Discarded = $true; $base.HivesUnloaded = $false; $base.RecoverySourceAvailable = $false
$fail = @(Get-OfflineNestedWs2PhaseResults @base)
$risk = @($fail | Where-Object { $_.phase -eq 'RiskGate' })[0]
if ($risk.status -ne 'Blocked' -or $risk.checks.hive_cleanup_complete -ne $false -or $risk.checks.recovery_source_available -ne $false -or $risk.reason -notlike '*hive_cleanup_complete*' -or $risk.reason -notlike '*recovery_source_available*') { throw 'Failing offline risk checks were not exact.' }
$rollback = @($fail | Where-Object { $_.phase -eq 'Rollback' })[0]
if ($rollback.status -ne 'Discarded') { throw 'Completed discard was not distinguished from applied rollback.' }
$script:NestedWs2PhaseResults = [System.Collections.ArrayList]@($fail)
$manifest = Join-Path '__OUT__' 'failing.jsonl'
Write-EvidenceManifest -ManifestPath $manifest -Run @{ runId = 'fixture' } -Confirm:$false
$serialized = @(Get-Content -LiteralPath $manifest -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
$serializedRisk = @($serialized | Where-Object { $_.PSObject.Properties.Name -contains 'phase' -and $_.phase -eq 'RiskGate' })[0]
if ($serializedRisk.checks.hive_cleanup_complete -ne $false -or $serializedRisk.checks.recovery_source_available -ne $false -or $serializedRisk.checks.commit_or_discard_resolved -ne $true) { throw 'Failing risk checks were not serialized exactly.' }
$base.Discarded = $false; $base.HivesUnloaded = $true; $base.RecoverySourceAvailable = $true; $base.ReductionAttempted = $false; $base.ValuesSelected = $false
$empty = @(Get-OfflineNestedWs2PhaseResults @base)
$reduction = @($empty | Where-Object { $_.phase -eq 'ReEnrollmentReduction' })[0]
$verify = @($empty | Where-Object { $_.phase -eq 'Verify' })[0]
if ($reduction.status -ne 'NotApplicable' -or $verify.status -ne 'NotApplicable') { throw 'Empty selection was not reported as not applicable.' }
$base.RunCompleted = $false; $base.ValuesSelected = $true
$interrupted = @(Get-OfflineNestedWs2PhaseResults @base)
$verify = @($interrupted | Where-Object { $_.phase -eq 'Verify' })[0]
if ($verify.status -ne 'Blocked') { throw 'Interrupted verification was not blocked.' }
[Console]::WriteLine('OFFLINE_PHASE_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__OUT__', $isolated.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'OFFLINE_PHASE_MOCK_OK' }).Count | Should -Be 1
    }
}

Describe 'WS1 strict preview suppresses native DISM index inspection' {
    It 'does not invoke native index functions during preview and retains real validation' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $wrapper = Join-Path $TestDrive 'strict-preview.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$global:Ws1IndexMockCalls = 0
function Get-ImageIndexList { [CmdletBinding()] param([string] $WimPath); $global:Ws1IndexMockCalls++ }
function Test-ImageIndexValid { [CmdletBinding()] param([string] $WimPath, [int] $ImageIndex); $global:Ws1IndexMockCalls++ }
function Invoke-NativeCommand { [CmdletBinding()] param([string] $FilePath, [string[]] $ArgumentList, [string] $Description); $global:Ws1IndexMockCalls++; throw 'Native command reached strict preview.' }
function Read-Host { [CmdletBinding()] param([string] $Prompt); $global:Ws1IndexMockCalls++; throw 'Unexpected interactive prompt in strict preview.' }
$index = Resolve-ImageIndex -WimPath 'fixture.wim' -RequestedIndex 1 -WhatIf
if ($index -ne 1 -or $global:Ws1IndexMockCalls -ne 0) { throw 'Explicit preview index invoked a native/index helper.' }
$refused = $false
try { $null = Resolve-ImageIndex -WimPath 'fixture.wim' -RequestedIndex 0 -WhatIf } catch { if ($_.Exception.Message -like '*Preview requires -Index with a positive value*') { $refused = $true } else { throw } }
if (-not $refused -or $global:Ws1IndexMockCalls -ne 0) { throw 'Preview without an index prompted or invoked native inspection.' }
$index = Resolve-ImageIndex -WimPath 'fixture.wim' -RequestedIndex 1
if ($index -ne 1 -or $global:Ws1IndexMockCalls -ne 2) { throw 'Real servicing did not retain index list and validation calls.' }
[Console]::WriteLine('STRICT_PREVIEW_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'STRICT_PREVIEW_MOCK_OK' }).Count | Should -Be 1
    }
}

Describe 'WS1 catalogue snapshot binds planning and apply evidence' {
    It 'uses one explicit file snapshot and refuses invalid paths without native operations' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'catalogue-snapshot'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'snapshot.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$copy = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path '__OUT__' 'operator catalogue.json'))
$default = Read-OfflineCatalogueSnapshot
$shipped = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath('__CATALOGUE__')
if ($default.Path -ne $shipped -or $default.Sha256 -ne (Get-FileHash -LiteralPath $shipped -Algorithm SHA256 -ErrorAction Stop).Hash -or $default.SchemaVersion -ne '1') { throw 'Default did not select the adjacent shipped catalogue.' }
Copy-Item -LiteralPath '__CATALOGUE__' -Destination $copy -ErrorAction Stop
$expectedHash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256 -ErrorAction Stop).Hash
$snapshot = Read-OfflineCatalogueSnapshot -Path $copy
if ($snapshot.Path -ne $copy -or $snapshot.Sha256 -ne $expectedHash -or $snapshot.SchemaVersion -ne '1') { throw 'Catalogue path/hash/schema did not come from the explicit file.' }
$first = @(Get-PolicyCatalog -Snapshot $snapshot)
if ($first.Count -ne 94 -or $script:CatalogueSelectedCount -ne $first.Count) { throw 'Explicit catalogue did not retain the reviewed default selection.' }
[System.IO.File]::WriteAllText($copy, '{ invalid', [System.Text.Encoding]::UTF8)
$second = @(Get-PolicyCatalog -Snapshot $snapshot)
if ($second.Count -ne $first.Count -or $second[0].CatalogueId -ne $first[0].CatalogueId -or $snapshot.Sha256 -ne $expectedHash -or $script:CatalogueSelectedCount -ne $second.Count) { throw 'A changed file replaced the captured catalogue snapshot or reset its verification count.' }
$script:CatalogueSnapshot = $snapshot
$implicit = & {
    function Read-OfflineCatalogueSnapshot { [CmdletBinding()] param([string] $Path); throw 'Implicit catalogue load reread the file.' }
    @(Get-PolicyCatalog)
}
if ($implicit.Count -ne $first.Count -or $implicit[0].CatalogueId -ne $first[0].CatalogueId) { throw 'Implicit catalogue load did not reuse the captured snapshot.' }
$invalid = $false
try { $null = Read-OfflineCatalogueSnapshot -Path $copy } catch { if ($_.Exception.Message -like '*is not valid JSON*') { $invalid = $true } else { throw } }
if (-not $invalid) { throw 'Changed invalid catalogue was accepted by a fresh snapshot.' }
$missing = $false
try { $null = Read-OfflineCatalogueSnapshot -Path (Join-Path '__OUT__' 'missing.json') } catch { if ($_.Exception.Message -like '*Offline-policy catalogue not found*') { $missing = $true } else { throw } }
if (-not $missing) { throw 'Missing catalogue was silently replaced by the default.' }
$wrongExtension = $false
try { $null = Read-OfflineCatalogueSnapshot -Path (Join-Path '__OUT__' 'wrong.txt') } catch { if ($_.Exception.Message -like '*CataloguePath must name a .json file*') { $wrongExtension = $true } else { throw } }
if (-not $wrongExtension) { throw 'Non-JSON extension was accepted.' }
$whitespace = $false
try { $null = Read-OfflineCatalogueSnapshot -Path '   ' } catch { if ($_.Exception.Message -like '*CataloguePath must not contain only whitespace*') { $whitespace = $true } else { throw } }
if (-not $whitespace) { throw 'Whitespace catalogue path silently selected the default.' }
$arrayPath = Join-Path '__OUT__' 'array.json'
[System.IO.File]::WriteAllText($arrayPath, '[{"schema_version":1,"settings":[]}]', [System.Text.Encoding]::UTF8)
$array = $false
try { $null = Read-OfflineCatalogueSnapshot -Path $arrayPath } catch { if ($_.Exception.Message -like '*must be a JSON object*') { $array = $true } else { throw } }
if (-not $array) { throw 'A top-level array was accepted as a catalogue object.' }
$directory = Join-Path '__OUT__' 'directory.json'
New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
$container = $false
try { $null = Read-OfflineCatalogueSnapshot -Path $directory } catch { if ($_.Exception.Message -like '*Offline-policy catalogue not found*') { $container = $true } else { throw } }
if (-not $container) { throw 'A directory named .json was accepted as a catalogue leaf.' }
$noSettings = Join-Path '__OUT__' 'no-settings.json'
[System.IO.File]::WriteAllText($noSettings, '{"schema_version":1}', [System.Text.Encoding]::UTF8)
$missingSettings = $false
try { $null = Get-PolicyCatalog -Snapshot (Read-OfflineCatalogueSnapshot -Path $noSettings) } catch { if ($_.Exception.Message -like "*is missing 'settings'*" ) { $missingSettings = $true } else { throw } }
if (-not $missingSettings) { throw 'A catalogue object without settings was not explicitly refused.' }
$wrongSchema = Join-Path '__OUT__' 'schema.json'
[System.IO.File]::WriteAllText($wrongSchema, '{"schema_version":2,"settings":[]}', [System.Text.Encoding]::UTF8)
$schemaRefused = $false
try { $null = Get-PolicyCatalog -Snapshot (Read-OfflineCatalogueSnapshot -Path $wrongSchema) } catch { if ($_.Exception.Message -like '*declares schema_version 2*') { $schemaRefused = $true } else { throw } }
if (-not $schemaRefused) { throw 'Unsupported schema version was not refused.' }
$stringSchema = Join-Path '__OUT__' 'string-schema.json'
[System.IO.File]::WriteAllText($stringSchema, '{"schema_version":"1","settings":[]}', [System.Text.Encoding]::UTF8)
$badSchemaType = $false
try { $null = Get-PolicyCatalog -Snapshot (Read-OfflineCatalogueSnapshot -Path $stringSchema) } catch { if ($_.Exception.Message -like '*non-integer schema_version*') { $badSchemaType = $true } else { throw } }
if (-not $badSchemaType) { throw 'A string schema_version was accepted.' }
$wrongSettings = Join-Path '__OUT__' 'wrong-settings.json'
[System.IO.File]::WriteAllText($wrongSettings, '{"schema_version":1,"settings":{}}', [System.Text.Encoding]::UTF8)
$badSettingsType = $false
try { $null = Get-PolicyCatalog -Snapshot (Read-OfflineCatalogueSnapshot -Path $wrongSettings) } catch { if ($_.Exception.Message -like "*'settings' must be an array*" ) { $badSettingsType = $true } else { throw } }
if (-not $badSettingsType) { throw 'A non-array settings member was accepted.' }
$reparse = & {
    function Get-Item {
        [CmdletBinding()]
        param([string] $LiteralPath, [switch] $Force)
        if ($LiteralPath -eq $copy) { return [pscustomobject]@{ Attributes = [System.IO.FileAttributes]::ReparsePoint } }
        return Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force
    }
    try { $null = Read-OfflineCatalogueSnapshot -Path $copy } catch { if ($_.Exception.Message -like '*CataloguePath path contains a reparse-point directory*') { return $true } else { throw } }
    return $false
}
if (-not $reparse) { throw 'A reparse-point catalogue leaf was not refused.' }
$provider = $false
try { $null = Read-OfflineCatalogueSnapshot -Path 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\fixture.json' } catch { if ($_.Exception.Message -like '*FileSystem provider*') { $provider = $true } else { throw } }
if (-not $provider) { throw 'Non-filesystem catalogue provider was accepted.' }
$live = $false
try { Assert-NotWs1Parameters -BoundParameters @{ CataloguePath = $copy } } catch { if ($_.Exception.Message -like "*WS2 refuses WS1 parameter '-CataloguePath'*" ) { $live = $true } else { throw } }
if (-not $live) { throw 'WS2 accepted an offline catalogue path.' }
[Console]::WriteLine('CATALOGUE_SNAPSHOT_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__CATALOGUE__', $cataloguePath.Replace("'", "''")).Replace('__OUT__', $isolated.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'CATALOGUE_SNAPSHOT_MOCK_OK' }).Count | Should -Be 1
    }
}


Describe 'WS2 exact IR console warning' {
    It 'prints the exact operator wording and preserves the tenant boundary without an operation' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $specPath = Join-Path $global:WimDotSourceRepoRoot 'SPEC_WS2.md'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $wrapper = Join-Path $TestDrive 'ir-warning.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$spec = [System.IO.File]::ReadAllText('__SPEC__')
$expected = [regex]::Match($spec, '(?m)^This is not a complete APT response\..*$').Value
if ([string]::IsNullOrWhiteSpace($expected)) { throw 'SPEC warning was not located.' }
$captured = @(& { Show-IrWarning } 6>&1 | ForEach-Object { $_.ToString() })
$warning = @(); $collect = $false
foreach ($line in $captured) {
    $trimmed = $line.Trim()
    if ($trimmed.StartsWith('This is ', [System.StringComparison]::Ordinal)) { $collect = $true }
    if ($trimmed.StartsWith('This tool ', [System.StringComparison]::Ordinal)) { break }
    if ($collect) { $warning += $trimmed }
}
$actual = [regex]::Replace(($warning -join ' '), '\s+', ' ').Trim()
$expected = [regex]::Replace($expected, '\s+', ' ').Trim()
if (-not [string]::Equals($actual, $expected, [System.StringComparison]::Ordinal)) { throw "IR warning differs: $actual" }
if ([string]::Equals($actual.Replace('containment stopgap', 'optional fallback'), $expected, [System.StringComparison]::Ordinal)) { throw 'IR warning negative control accepted a paraphrase.' }
if (@($captured | Where-Object { $_ -like '*NEVER contacts, authenticates to, probes, or modifies tenant/attacker*' }).Count -ne 1) { throw 'Separate tenant boundary missing.' }
[Console]::WriteLine('IR_WARNING_EXACT_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__SPEC__', $specPath.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'IR_WARNING_EXACT_OK' }).Count | Should -Be 1
    }
}


Describe 'WS1 offline provisioning package metadata inventory' {
    It 'bounds immediate package metadata, redacts names and never opens contents or follows links' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-0.1.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $root = Join-Path $TestDrive 'provisioning-inventory'
        New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $root 'inventory.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$root = '__ROOT__'
$missing = @(Get-OfflineProvisioningPackageInventory -ImageRoot $root)
if (@($missing | Where-Object { $_.Status -eq 'MissingOrInaccessible' }).Count -ne 1) { throw 'Missing package root was not reported.' }
$packageRoot = Join-Path $root 'Windows\Provisioning\Packages'
New-Item -ItemType Directory -Path $packageRoot -Force -ErrorAction Stop | Out-Null
$empty = @(Get-OfflineProvisioningPackageInventory -ImageRoot $root)
if (@($empty | Where-Object { $_.Status -eq 'EmptyDirectory' }).Count -ne 1) { throw 'Empty package directory was not reported.' }
[System.IO.File]::WriteAllText((Join-Path $packageRoot 'ignored.txt'), 'fixture', [System.Text.Encoding]::UTF8)
$none = @(Get-OfflineProvisioningPackageInventory -ImageRoot $root)
if (@($none | Where-Object { $_.Status -eq 'NoPackageEntries' }).Count -ne 1) { throw 'Non-package entries were not distinguished from absence.' }
$packageFile = Join-Path $packageRoot 'fixture.PPKG'
[System.IO.File]::WriteAllText($packageFile, 'synthetic package bytes', [System.Text.Encoding]::UTF8)
New-Item -ItemType Directory -Path (Join-Path $packageRoot 'folder.ppkg') -ErrorAction Stop | Out-Null
function Get-FileHashSha256Hex { throw 'Package contents must not be hashed/opened.' }
function Get-Content { throw 'Package contents must not be read.' }
$rows = @(Get-OfflineProvisioningPackageInventory -ImageRoot $root)
$package = @($rows | Where-Object { $_.Status -eq 'PackagePresent' })
if ($package.Count -ne 1) { throw 'Immediate .ppkg leaf was not observed.' }
if ($package[0].Locator -notlike '*<redacted id>#*' -or $package[0].Locator -like '*fixture*') { throw 'Raw package filename leaked.' }
if ($package[0].ContentsRead -ne $false -or $package[0].Attribution -ne 'unknown') { throw 'Package attribution/content boundary changed.' }
if ($package[0].Length -ne (Get-Item -LiteralPath $packageFile).Length) { throw 'Package metadata length mismatch.' }
if (@($rows | Where-Object { $_.Status -eq 'UnexpectedType' }).Count -ne 1) { throw 'Directory named .ppkg was traversed or not reported.' }
$limited = @(Get-OfflineProvisioningPackageInventory -ImageRoot $root -MaximumEntries 1)
$limit = @($limited | Where-Object { $_.Status -eq 'LimitReached' })
if ($limit.Count -ne 1 -or $limit[0].EntriesInspected -ne 1) { throw 'Entry limit was not enforced/reported.' }
$reparse = @(& {
    function Get-ChildItem {
        [CmdletBinding()]
        param([string] $LiteralPath, [switch] $Force)
        return [pscustomobject]@{ Name = 'link.ppkg'; PSIsContainer = $false; Attributes = [System.IO.FileAttributes]::ReparsePoint; Length = 1 }
    }
    Get-OfflineProvisioningPackageInventory -ImageRoot $root
})
if (@($reparse | Where-Object { $_.Status -eq 'SkippedReparsePoint' -and $_.Locator -like '*<redacted id>#*' }).Count -ne 1) { throw 'Package reparse point was followed or not reported.' }
$ancestor = @(& {
    function Get-Item {
        [CmdletBinding()]
        param([string] $LiteralPath, [switch] $Force)
        if ($LiteralPath -eq (Join-Path $root 'Windows')) { return [pscustomobject]@{ PSProvider = [pscustomobject]@{ Name = 'FileSystem' }; PSIsContainer = $true; Attributes = [System.IO.FileAttributes]::ReparsePoint } }
        return Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force
    }
    Get-OfflineProvisioningPackageInventory -ImageRoot $root
})
if (@($ancestor | Where-Object { $_.Status -eq 'SkippedReparsePoint' -and $_.Locator -eq 'Windows' }).Count -ne 1) { throw 'Package-root ancestor reparse point was followed or not reported.' }
[Console]::WriteLine('PROVISIONING_INVENTORY_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__ROOT__', $root.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'PROVISIONING_INVENTORY_OK' }).Count | Should -Be 1
    }
}
