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
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $wrapper = Join-Path $TestDrive 'catalogue-path-guard.ps1'
        $escapedProduct = $productPath.Replace("'", "''")
        $escapedCatalogue = $cataloguePath.Replace("'", "''")
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$document = Get-Content -LiteralPath '__CATALOGUE__' -Raw -Encoding UTF8 | ConvertFrom-Json
if (@($document.settings).Count -ne 177) { throw 'Shipped row count changed.' }
foreach ($row in $document.settings) {
    if (-not (Test-CatalogueRegistryPath -Path $row.path)) { throw "Real catalogue path refused: $($row.id) $($row.path)" }
}
$catalog = @(Get-PolicyCatalog)
if ($catalog.Count -ne 96) { throw "Default catalogue unexpectedly changed: $($catalog.Count) (expected 92 sourced static + 4 parameter rows)" }
foreach ($blocked in @('W1-0147','W1-0151','W1-0152','W1-0153','W1-0157','W1-0161')) {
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

    It 'rejects crossing OfflineImage and mounted-WIM parameter sets, and permits only a valid mounted-WIM preview' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if (-not (Test-Path -LiteralPath $productPath -PathType Leaf)) { throw 'WIM product script missing.' }
        if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) { throw 'Windows PowerShell executable missing.' }
        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        function Assert-OfflineContextMixRejected {
            param([Parameter(Mandatory = $true)][string[]] $ContextArguments)
            $global:LASTEXITCODE = 0
            $childArguments = [string[]]@('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath) + $ContextArguments
            $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments $childArguments)
            $text = ($output -join ' ') -replace '\s+', ' '
            $global:LASTEXITCODE | Should -Not -Be 0
            $text | Should -Match 'Parameter set cannot be resolved'
            $text | Should -Not -Match 'WS2 offline preview'
        }
        Assert-OfflineContextMixRejected -ContextArguments @('-Phase', 'Inventory', '-ImageFile', $productPath, '-Index', '1', '-Backup')
        Assert-OfflineContextMixRejected -ContextArguments @('-SkipEdge', '-OutputDirectory', $global:WimDotSourceRepoRoot)
        Assert-OfflineContextMixRejected -ContextArguments @('-Phase', 'Inventory', '-CataloguePath', $cataloguePath)

        # Negative control: a valid WS2 parameter set reaches only the no-write preview.
        # WhatIf never reads the image, so a synthetic .wim is enough; it and its
        # folder must be byte-identical afterwards.
        $previewRoot = Join-Path $TestDrive 'ws2-preview-fixture'
        New-Item -ItemType Directory -Path $previewRoot -Force -ErrorAction Stop | Out-Null
        $previewImage = Join-Path $previewRoot 'install.wim'
        [System.IO.File]::WriteAllText($previewImage, 'synthetic image fixture', [System.Text.Encoding]::ASCII)
        $beforePreview = @(Get-ChildItem -LiteralPath $previewRoot -Recurse -Force | Sort-Object FullName | ForEach-Object {
            $relative = $_.FullName.Substring($previewRoot.Length).TrimStart('\\')
            if ($_.PSIsContainer) { $relative + '|directory' }
            else { $relative + '|file|' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
        })
        $global:LASTEXITCODE = 0
        $valid = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-ImageFile', $previewImage, '-Index', '1', '-WorkingCopyPath', (Join-Path $previewRoot 'whim.wim'), '-Phase', 'Inventory', '-WhatIf'))
        $validText = ($valid -join ' ') -replace '\s+', ' '
        $validText | Should -Match 'WS2 offline preview'
        $validText | Should -Match 'No hives loaded, no writes performed'
        $validText | Should -Not -Match 'live preview'
        $afterPreview = @(Get-ChildItem -LiteralPath $previewRoot -Recurse -Force | Sort-Object FullName | ForEach-Object {
            $relative = $_.FullName.Substring($previewRoot.Length).TrimStart('\\')
            if ($_.PSIsContainer) { $relative + '|directory' }
            else { $relative + '|file|' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
        })
        ($afterPreview -join "`n") | Should -Be ($beforePreview -join "`n")

        # A phase still requires an image; removed live-only names fail validation.
        $global:LASTEXITCODE = 0
        $withoutImage = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath, '-Phase', 'Inventory', '-Index', '1', '-WhatIf'))
        $global:LASTEXITCODE | Should -BeGreaterThan 0
        ($withoutImage -join ' ') | Should -Not -Match 'WS2 offline preview'
        foreach ($retiredArguments in @(
                @('-ImageRoot', 'C:\offline-test-mount', '-Phase', 'Inventory', '-WhatIf'),
                @('-ImageFile', $previewImage, '-Index', '1', '-Phase', 'ReEnrollmentReduction', '-WhatIf'))) {
            $global:LASTEXITCODE = 0
            $retired = @(Invoke-WimPesterChild -Executable $powershell -Arguments (@('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $productPath) + $retiredArguments))
            $global:LASTEXITCODE | Should -BeGreaterThan 0
            ($retired -join ' ') | Should -Not -Match 'WS2 offline preview'
        }
    }
}


Describe 'In-file call signatures' {
    It 'passes only declared parameters to every function the script defines' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($productPath, [ref] $tokens, [ref] $errors)
        @($errors).Count | Should -Be 0
        $declared = @{}
        foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $parameters = @()
            if ($definition.Parameters) { $parameters += $definition.Parameters }
            if ($definition.Body.ParamBlock) { $parameters += $definition.Body.ParamBlock.Parameters }
            $declared[$definition.Name] = @($parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        }
        $common = @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm')
        $problems = @()
        foreach ($command in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $command.GetCommandName()
            if (-not $name -or -not $declared.ContainsKey($name)) { continue }
            foreach ($element in $command.CommandElements) {
                if ($element -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
                if ($declared[$name] -contains $element.ParameterName -or $common -contains $element.ParameterName) { continue }
                $problems += 'line {0}: {1} -{2}' -f $element.Extent.StartLineNumber, $name, $element.ParameterName
            }
        }
        ($problems -join '; ') | Should -BeNullOrEmpty
    }
}

Describe 'offline hive aliases' {
    It 'accepts the SYSTEM, SOFTWARE and Default-User aliases and refuses any other key' {
        . (Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1')
        foreach ($name in @($script:SystemHiveName, $script:SoftwareHiveName, $script:DefaultUserHiveName)) {
            Test-OfflineHiveNamePresent -HiveName $name | Should -BeFalse
        }
        { Test-OfflineHiveNamePresent -HiveName 'SOFTWARE' } | Should -Throw '*Unexpected hive name*'
    }

    It 'records the first WS1 nested phase into an empty sink' {
        . (Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1')
        $sink = New-Object System.Collections.ArrayList
        Add-Ws1NestedPhaseRecord -Sink $sink -Phase 'Inventory' -Result 'Inventoried' -Reason 'fixture'
        $sink.Count | Should -Be 1
    }
}

Describe 'WS1 offline risk manifest and phase outcomes' {
    It 'writes reserved manifests from ordered and ordinary run dictionaries' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
# Rows exactly as the servicing loop builds them (hashtables without BlockedReason).
$null = $script:EvidenceRows.Add(@{ Hive = 'SOFTWARE'; Path = 'P'; Name = 'N'; Type = 'REG_DWORD'; Desired = 1; Before = $null; BeforeKind = $null; After = 1; AfterKind = 'DWord'; Passed = $true; CatalogueId = 'c'; Claims = @(); Label = 'l'; Goal = 'g'; RuntimeValidation = 'r'; Applicability = 'a' })
$rowPath = Join-Path '__OUT__' 'rows.jsonl'
Write-EvidenceManifest -ManifestPath $rowPath -Run @{ run_id = 'rows-fixture' } -Confirm:$false
$rowRecords = @(Get-Content -LiteralPath $rowPath -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
if ($rowRecords.Count -ne 2 -or $rowRecords[1].kind -ne 'setting' -or $rowRecords[1].blocked_reason -ne '') { throw 'Setting row was not serialized.' }
# A NotApplicable enrollment record carries no before/after hashes.
$script:EnrollmentTaskResults = @([pscustomobject]@{ task = 'Microsoft\Windows\EnterpriseMgmt'; claim = 'C-0030'; result = 'NotApplicable'; reason = 'none'; passed = $true })
$enrollPath = Join-Path '__OUT__' 'enroll.jsonl'
Write-EvidenceManifest -ManifestPath $enrollPath -Run @{ run_id = 'enroll-fixture' } -Confirm:$false
$enrollRecords = @(Get-Content -LiteralPath $enrollPath -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
if ($enrollRecords.Count -ne 3 -or $enrollRecords[2].result -ne 'NotApplicable' -or $null -ne $enrollRecords[2].before) { throw 'NotApplicable enrollment record was not serialized.' }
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
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
if ($risk.status -ne 'Eligible' -or $risk.checks.Count -ne 9 -or @($risk.checks.Values | Where-Object { -not $_ }).Count -ne 0) { throw 'Passing offline risk checks were not exact.' }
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
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
if ($first.Count -ne 96 -or $script:CatalogueSelectedCount -ne $first.Count) { throw 'Explicit catalogue did not retain the reviewed default selection.' }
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
$liveRegistry = $false
try { Assert-NotWs1Parameters -BoundParameters @{ ClassRegistryPath = $copy } } catch { if ($_.Exception.Message -like "*WS2 refuses WS1 parameter '-ClassRegistryPath'*" ) { $liveRegistry = $true } else { throw } }
if (-not $liveRegistry) { throw 'WS2 accepted a component-class registry path.' }
$registryShipped = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath('__REGISTRY__')
$registryDefault = Read-ClassRegistrySnapshot
$registryExpectedRows = @((Get-Content -LiteralPath $registryShipped -Raw -Encoding UTF8 | ConvertFrom-Json).classes).Count
if ($registryDefault.Path -ne $registryShipped -or $registryDefault.Sha256 -ne (Get-FileHash -LiteralPath $registryShipped -Algorithm SHA256 -ErrorAction Stop).Hash -or $registryDefault.SchemaVersion -ne 'classes/1' -or $registryDefault.RowCount -ne $registryExpectedRows) { throw 'Default did not select the adjacent shipped component-class registry.' }
$registryMissing = $false
try { $null = Read-ClassRegistrySnapshot -Path (Join-Path '__OUT__' 'missing-registry.json') } catch { if ($_.Exception.Message -like '*Component-class registry not found*') { $registryMissing = $true } else { throw } }
if (-not $registryMissing) { throw 'Missing class registry was silently accepted.' }
$registryWrongSchema = Join-Path '__OUT__' 'registry-schema.json'
[System.IO.File]::WriteAllText($registryWrongSchema, '{"schema":"other/1","classes":[]}', [System.Text.Encoding]::UTF8)
$registrySchema = $false
try { $null = Read-ClassRegistrySnapshot -Path $registryWrongSchema } catch { if ($_.Exception.Message -like '*declares schema*') { $registrySchema = $true } else { throw } }
if (-not $registrySchema) { throw 'Unsupported registry schema was not refused.' }
$registryNoRows = Join-Path '__OUT__' 'registry-empty.json'
[System.IO.File]::WriteAllText($registryNoRows, '{"schema":"classes/1","classes":[]}', [System.Text.Encoding]::UTF8)
$registryEmpty = $false
try { $null = Read-ClassRegistrySnapshot -Path $registryNoRows } catch { if ($_.Exception.Message -like '*contains no class rows*') { $registryEmpty = $true } else { throw } }
if (-not $registryEmpty) { throw 'A registry without class rows was accepted.' }
$registryNotObject = Join-Path '__OUT__' 'registry-array.json'
[System.IO.File]::WriteAllText($registryNotObject, '[{"schema":"classes/1"}]', [System.Text.Encoding]::UTF8)
$registryArray = $false
try { $null = Read-ClassRegistrySnapshot -Path $registryNotObject } catch { if ($_.Exception.Message -like '*must be a JSON object*') { $registryArray = $true } else { throw } }
if (-not $registryArray) { throw 'A top-level array was accepted as a class registry.' }
[Console]::WriteLine('CATALOGUE_SNAPSHOT_MOCK_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__CATALOGUE__', $cataloguePath.Replace("'", "''")).Replace('__REGISTRY__', (Join-Path $global:WimDotSourceRepoRoot 'catalog\classes.json').Replace("'", "''")).Replace('__OUT__', $isolated.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'CATALOGUE_SNAPSHOT_MOCK_OK' }).Count | Should -Be 1
    }
}


Describe 'WS1 default-user catalogue rows and hive/scope contract' {
    It 'selects HKCU rows as default-user and refuses hive/scope mismatches' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
        $cataloguePath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-Catalogue.json'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $isolated = Join-Path $TestDrive 'default-user-catalogue'
        New-Item -ItemType Directory -Path $isolated -ErrorAction Stop | Out-Null
        $wrapper = Join-Path $isolated 'defaultuser.ps1'
        $badCatalogue = Join-Path $isolated 'bad-scope.json'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$catalogue = Get-Content -LiteralPath '__CATALOGUE__' -Raw -Encoding UTF8 | ConvertFrom-Json
$userRows = @($catalogue.settings | Where-Object { [string]$_.hive -eq 'HKCU' })
if ($userRows.Count -ne 8) { throw "Expected 8 HKCU rows, found $($userRows.Count)." }
foreach ($row in $userRows) {
    if ([string]$row.scope -ne 'default-user') { throw "HKCU row $($row.id) scope is $($row.scope)." }
}
$snapshot = Read-OfflineCatalogueSnapshot -Path '__CATALOGUE__'
$selected = @(Get-PolicyCatalog -Snapshot $snapshot)
$userSelected = @($selected | Where-Object { [string]$_.Hive -eq 'HKCU' })
if ($userSelected.Count -ne 8) { throw "Expected 8 selected user-scope rows, found $($userSelected.Count)." }
foreach ($row in $userSelected) {
    if ([string]$row.Scope -ne 'default-user') { throw "Selected HKCU row $($row.CatalogueId) lost default-user scope." }
    if ([string]$row.Hive -ne 'HKCU') { throw "Selected row $($row.CatalogueId) hive is $($row.Hive)." }
}
# Build the negative control after the positive checks: flip one HKCU row's scope to
# machine and write it without a BOM so the shipped snapshot reader accepts the bytes.
$corrupt = Get-Content -LiteralPath '__CATALOGUE__' -Raw -Encoding UTF8 | ConvertFrom-Json
$flipped = $false
foreach ($row in $corrupt.settings) {
    if ([string]$row.hive -eq 'HKCU' -and -not $flipped) {
        $row.scope = 'machine'
        $flipped = $true
    }
}
if (-not $flipped) { throw 'Shipped catalogue has no HKCU row to corrupt for the negative control.' }
$json = $corrupt | ConvertTo-Json -Depth 32
[System.IO.File]::WriteAllText('__BAD__', $json, (New-Object System.Text.UTF8Encoding($false)))
$badSnapshot = Read-OfflineCatalogueSnapshot -Path '__BAD__'
$threw = $false
try {
    $null = @(Get-PolicyCatalog -Snapshot $badSnapshot)
}
catch {
    if ($_.Exception.Message -like '*pairs hive HKCU with scope*') { $threw = $true } else { throw }
}
if (-not $threw) { throw 'HKCU row with machine scope was not refused by hive/scope coupling.' }
[Console]::WriteLine('DEFAULT_USER_CATALOGUE_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''")).Replace('__CATALOGUE__', $cataloguePath.Replace("'", "''")).Replace('__BAD__', $badCatalogue.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'DEFAULT_USER_CATALOGUE_OK' }).Count | Should -Be 1
    }
}


Describe 'WS2 mounted-image incident-response warning' {
    It 'prints the required IR caution and states that WS2 only services a mounted image copy it makes itself' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $wrapper = Join-Path $TestDrive 'ir-warning.ps1'
        $wrapperText = @'
$ErrorActionPreference = 'Stop'
. '__PRODUCT__'
$captured = @(& { Show-IrWarning } 6>&1 | ForEach-Object { $_.ToString() })
$text = [regex]::Replace(($captured -join ' '), '\s+', ' ')
foreach ($required in @('This is not a complete APT response.', 'authorized incident-response plan', 'qualified forensic preservation', 'out-of-band communications', 'credential/secret rotation', 'professional IR escalation', 'reimaging from trusted media', 'only services an offline image copy that it mounts itself', 'NEVER contacts,')) {
    if ($text -notlike "*$required*") { throw "Required IR warning text missing: $required" }
}
if ($text -match 'This tool only targets a live endpoint') { throw 'Negative control: incorrect live scope accepted.' }
[Console]::WriteLine('IR_WARNING_SCOPE_OK')
'@
        $wrapperText = $wrapperText.Replace('__PRODUCT__', $productPath.Replace("'", "''"))
        [System.IO.File]::WriteAllText($wrapper, $wrapperText, [System.Text.Encoding]::UTF8)
        $global:LASTEXITCODE = 0
        $output = @(Invoke-WimPesterChild -Executable $powershell -Arguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wrapper))
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        @($output | Where-Object { $_ -eq 'IR_WARNING_SCOPE_OK' }).Count | Should -Be 1
    }
}


Describe 'WS1 offline provisioning package metadata inventory' {
    It 'bounds immediate package metadata, redacts names and never opens contents or follows links' {
        $productPath = Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1'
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
$redactedName = Get-RedactedIdentifierValue -Value 'fixture.PPKG' -Kind 'Id'
$expectedDigest = (Get-Sha256StringHex -Text 'fixture.PPKG').Substring(0, 12)
if ($redactedName -ne ('<redacted id>#{0}' -f $expectedDigest) -or $redactedName -like '*fixture*') { throw 'Identifier redaction is not stable or disclosed the raw value.' }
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

Describe 'DISM provisioned-package listing' {
    It 'reads the PackageName lines of DISM /English output' {
        . (Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1')
        $lines = @(
            'Deployment Image Servicing and Management tool',
            '',
            'DisplayName : Microsoft.CompanyPortal',
            'Version : 11.2.1551.0',
            'Architecture : neutral',
            'ResourceId : ~',
            'PackageName : Microsoft.CompanyPortal_11.2.1551.0_neutral_~_8wekyb3d8bbwe',
            'Regions :',
            '',
            'DisplayName : Microsoft.GetHelp',
            'PackageName : Microsoft.GetHelp_10.1706.13331.0_neutral_~_8wekyb3d8bbwe',
            '',
            'The operation completed successfully.')
        $names = @(Get-DismAppxPackageName -Lines $lines)
        $names.Count | Should -Be 2
        @($names | Where-Object { $_ -like 'Microsoft.CompanyPortal_*' }).Count | Should -Be 1
    }

    It 'matches the live DISM listing of this host' {
        . (Join-Path $global:WimDotSourceRepoRoot 'WIM-Servicer-2.0.0.ps1')
        $lines = @(& $script:DismExe /English /Online /Get-ProvisionedAppxPackages 2>&1 | ForEach-Object { [string]$_ })
        $labelled = @($lines | Where-Object { $_ -match '^\s*DisplayName\s*:' })
        if ($LASTEXITCODE -ne 0 -or $labelled.Count -eq 0) {
            Set-ItResult -Skipped -Because "this host lists no provisioned packages (DISM exit $LASTEXITCODE)"
            return
        }
        @(Get-DismAppxPackageName -Lines $lines).Count | Should -Be $labelled.Count
    }
}
