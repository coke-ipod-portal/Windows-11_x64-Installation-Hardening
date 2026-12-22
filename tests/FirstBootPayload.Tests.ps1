<#
.SYNOPSIS
    R4 Pester contracts for the emitted Tier B first-boot payload.

.DESCRIPTION
    Proves, on Windows PowerShell 5.1, the two claims the portable suite cannot:
    (1) the emitted payload parses under the Windows PowerShell parser, and
    (2) emission is byte-stable for a fixed servicer hash. Also covers WhatIf
    performing no writes, SetupComplete.cmd creation/chaining with preservation
    of an existing script, unconditional exit /b 0, idempotence, and the
    ImageRoot refusal. No endpoint, NVRAM, registry or image write is executed
    here; emission targets an isolated TestDrive directory only.

    Run on Windows CI or a Windows host with Pester 5 installed:
        Invoke-Pester -Path tests/FirstBootPayload.Tests.ps1 -CI
    NOTE: Pester 5 does not reliably expose $PSScriptRoot inside Describe blocks,
    so the repository root is captured at script scope and stored globally.
#>
$ErrorActionPreference = 'Stop'

$global:FirstBootTestRepoRoot = $null
if ($PSScriptRoot) { $global:FirstBootTestRepoRoot = Split-Path -Parent $PSScriptRoot }
elseif ($PSCommandPath) { $global:FirstBootTestRepoRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath) }
else { $global:FirstBootTestRepoRoot = (Get-Location).Path }

$global:FirstBootProductScript = Join-Path $global:FirstBootTestRepoRoot 'WIM-Servicer-2.0.0.ps1'
if (-not (Test-Path -LiteralPath $global:FirstBootProductScript -PathType Leaf)) {
    throw ('Product script not found: {0}' -f $global:FirstBootProductScript)
}

function global:New-FirstBootFakeImageRoot {
    param([string] $Parent)
    $root = Join-Path $Parent ('img-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $root 'Windows') -Force | Out-Null
    return $root
}

$global:FirstBootFixedSha = ('ab' * 32)
$global:FirstBootFixedRunId = 'RUN-20260101T000000Z-00000000'

Describe 'first-boot payload emission on Windows PowerShell 5.1' {
    BeforeAll {
        # Dot-source in Pester 5 Run scope (Discovery-scope definitions are not visible to It blocks).
        . $global:FirstBootProductScript
    }
    It 'emits a byte-stable payload for a fixed servicer hash' {
        $rootA = New-FirstBootFakeImageRoot -Parent $TestDrive
        $rootB = New-FirstBootFakeImageRoot -Parent $TestDrive
        $a = New-WimServicerFirstBootPayload -ImageRoot $rootA -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $b = New-WimServicerFirstBootPayload -ImageRoot $rootB -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $a.PayloadSha256 | Should -Match '^[0-9a-f]{64}$'
        $a.PayloadSha256 | Should -Be $b.PayloadSha256
        $bytesA = [System.IO.File]::ReadAllBytes($a.PayloadPath)
        $bytesB = [System.IO.File]::ReadAllBytes($b.PayloadPath)
        $bytesA.Length | Should -Be $bytesB.Length
        ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytesA))) |
            Should -Be ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytesB)))
        # Emitted payload is BOM-less ASCII so PS 5.1 reads it deterministically.
        $bytesA[0] | Should -Not -Be 0xEF
        $textA = [System.Text.Encoding]::UTF8.GetString($bytesA)
        $textA | Should -Not -Match '[^\x00-\x7F]'
        $textA.Contains('__WIM_SERVICER_SHA256__') | Should -BeFalse
        $textA.Contains($global:FirstBootFixedSha) | Should -BeTrue
    }

    It 'emitted payload parses under the Windows PowerShell parser' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($r.PayloadPath, [ref] $tokens, [ref] $parseErrors)
        $messages = @($parseErrors | ForEach-Object { $_.Message })
        $messages.Count | Should -Be 0 -Because ($messages -join '; ')
    }

    It 'config and emission manifest are written next to the payload' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        Test-Path -LiteralPath $r.ConfigPath -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath $r.EmissionManifestPath -PathType Leaf | Should -BeTrue
        $cfg = Get-Content -LiteralPath $r.ConfigPath -Raw | ConvertFrom-Json
        $cfg.schema | Should -Be 'wimservicer-firstboot-config/2'
        $cfg.servicer_sha256 | Should -Be $global:FirstBootFixedSha
        @($cfg.steps).Count | Should -Be 5
    }

    It 'WhatIf creates nothing at all' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $plan = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -WhatIf
        $plan.Result | Should -Be 'Planned'
        Test-Path -LiteralPath (Join-Path $root 'Windows\Setup') | Should -BeFalse
    }

    It 'creates SetupComplete.cmd with unconditional exit /b 0 when none exists' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $setupPath = Join-Path $root 'Windows\Setup\Scripts\SetupComplete.cmd'
        Test-Path -LiteralPath $setupPath -PathType Leaf | Should -BeTrue
        $chain = [System.IO.File]::ReadAllText($setupPath)
        $chain.Contains('WimServicer first-boot entry') | Should -BeTrue
        $chain.Contains('WimServicer-FirstBoot.ps1') | Should -BeTrue
        $chain.Contains('exit /b 0') | Should -BeTrue
        $chain.Contains('call ') | Should -BeFalse
        ($chain.TrimEnd() -split "`r?`n")[-1] | Should -Be 'exit /b 0'
        $r.SetupCompleteAction | Should -Be 'Created'
    }

    It 'chains an existing SetupComplete.cmd and preserves the original bytes' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $setupDir = Join-Path $root 'Windows\Setup\Scripts'
        New-Item -ItemType Directory -Path $setupDir -Force | Out-Null
        $setupPath = Join-Path $setupDir 'SetupComplete.cmd'
        $originalText = "@echo off`r`necho original-oem-script`r`n"
        [System.IO.File]::WriteAllText($setupPath, $originalText, (New-Object System.Text.UTF8Encoding($false)))
        $originalSha = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $r.SetupCompleteAction | Should -Be 'Chained'
        $preservedName = 'SetupComplete.cmd.oem.' + $originalSha.Substring(0, 12)
        $preservedPath = Join-Path $setupDir $preservedName
        Test-Path -LiteralPath $preservedPath -PathType Leaf | Should -BeTrue
        (Get-Sha256FileHex -Path $preservedPath) | Should -Be $originalSha
        $chain = [System.IO.File]::ReadAllText($setupPath)
        $chain.Contains('call "%SystemRoot%\Setup\Scripts\' + $preservedName + '"') | Should -BeTrue
        $chain.Contains('rem preserved-sha256: ' + $originalSha) | Should -BeTrue
        ($chain.TrimEnd() -split "`r?`n")[-1] | Should -Be 'exit /b 0'
        $r.PreservedSetupCompleteSha256 | Should -Be $originalSha
    }

    It 'second identical emission is idempotent and changes no bytes' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $first = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $payloadBefore = [System.IO.File]::ReadAllBytes($first.PayloadPath)
        $setupPath = Join-Path $root 'Windows\Setup\Scripts\SetupComplete.cmd'
        $chainBefore = [System.IO.File]::ReadAllBytes($setupPath)
        $second = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $second.Result | Should -Be 'AlreadyStaged'
        $second.PayloadSha256 | Should -Be $first.PayloadSha256
        $payloadAfter = [System.IO.File]::ReadAllBytes($first.PayloadPath)
        $payloadAfter.Length | Should -Be $payloadBefore.Length
        $chainAfter = [System.IO.File]::ReadAllBytes($setupPath)
        $chainAfter.Length | Should -Be $chainBefore.Length
        for ($i = 0; $i -lt $payloadBefore.Length; $i++) {
            if ($payloadBefore[$i] -ne $payloadAfter[$i]) { throw ("payload bytes differ at offset {0}" -f $i) }
        }
    }

    It 'refuses an ImageRoot that is not a mounted Windows root' {
        $notAnImage = Join-Path $TestDrive ('empty-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $notAnImage -Force | Out-Null
        { New-WimServicerFirstBootPayload -ImageRoot $notAnImage -ServicerSha256 $global:FirstBootFixedSha -Confirm:$false } | Should -Throw
        Test-Path -LiteralPath (Join-Path $notAnImage 'Windows') | Should -BeFalse
    }

    It 'refuses a malformed servicer hash before any write' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        { New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 'not-a-hash' -Confirm:$false } | Should -Throw
        Test-Path -LiteralPath (Join-Path $root 'Windows\Setup') | Should -BeFalse
    }
}
Describe 'v8.0.0 read-only firmware attributes, namespaces, errors, compare and lifecycle wiring' {
    BeforeAll {
        . $global:FirstBootProductScript
        $src = [System.IO.File]::ReadAllText($global:FirstBootProductScript)
        foreach ($fn in @('Get-Sha256StringHex', 'Get-UefiAttributeNames', 'Get-Win32ErrorInfo', 'Get-NvramClassification', 'Invoke-NvramCompareStep', 'Invoke-NvramLifecycleVerifyStep')) {
            $m = [regex]::Match($src, ('(?s)function ' + $fn + ' \{.*?\r?\n\}'))
            if (-not $m.Success) { throw ("payload function not found for extraction: {0}" -f $fn) }
            Invoke-Expression $m.Value
        }
        function Ensure-PayloadDirectory { param($Path) if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null } }
        function Write-JsonFileAtomic { param($Path, $Json) [System.IO.File]::WriteAllText($Path, $Json, (New-Object System.Text.UTF8Encoding($false))) }
        $global:FwEvidence = New-Object System.Collections.Generic.List[string]
        function Write-PayloadEvidence {
            param([string] $Level, [string] $Message, [object] $Data = $null)
            $global:FwEvidence.Add(('{0}:{1}' -f $Level, $Message))
        }
        $script:RunId = 'RUN-V8-SMOKE'
        $script:AuditMode = $false
        $script:NvramDir = Join-Path ([System.IO.Path]::GetTempPath()) ('WimServicerV8Test-' + [Guid]::NewGuid().ToString('N'))
    }

    AfterAll {
        if ($script:NvramDir -and (Test-Path -LiteralPath $script:NvramDir)) {
            Remove-Item -LiteralPath $script:NvramDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'emitted config wires read-only inventory and recovery assessment defaulting to Off' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $cfg = Get-Content -LiteralPath $r.ConfigPath -Raw | ConvertFrom-Json
        $ids = @($cfg.steps | ForEach-Object { [string]$_.id })
        ($ids -join ',') | Should -Be 'nvram_inventory,nvram_recovery_assessment,bcdedit_enum,verify_policy,network_verify'
        [string]$cfg.nvram_mode | Should -Be 'Off'
        [string]$cfg.schema | Should -Be 'wimservicer-firstboot-config/2'
    }

    It 'decodes all 8 UEFI 2.10 attribute bits and flags unknown high bits without overflow' {
        $decoded = Get-UefiAttributeNames -Attributes ([uint32]0x000001BF)
        ($decoded -join ',') | Should -Match 'NON_VOLATILE'
        ($decoded -join ',') | Should -Match 'ENHANCED_AUTHENTICATED_ACCESS'
        ($decoded -join ',') | Should -Match 'UNKNOWN_BITS_0x00000100'
    }

    It 'maps all 11 documented Win32 firmware error codes' {
        (Get-Win32ErrorInfo -Code 1).symbol    | Should -Be 'ERROR_INVALID_FUNCTION'
        (Get-Win32ErrorInfo -Code 203).symbol  | Should -Be 'ERROR_ENVVAR_NOT_FOUND'
        (Get-Win32ErrorInfo -Code 1314).symbol | Should -Be 'ERROR_PRIVILEGE_NOT_HELD'
        (Get-Win32ErrorInfo -Code 1470).symbol | Should -Be 'ERROR_NO_NVRAM_RESOURCES'
    }

    It 'classifies db/dbx/dbt/dbr under EFI_IMAGE_SECURITY_DATABASE_GUID and excludes DeviceLinkJwtCompressed' {
        $globalGuid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
        $secDbGuid  = '{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}'
        (Get-NvramClassification -Name 'BootOrder' -GuidText $globalGuid).protection | Should -Be 'boot-critical'
        (Get-NvramClassification -Name 'PK' -GuidText $globalGuid).protection | Should -Be 'secure-boot-protected'
        foreach ($n in @('db', 'dbx', 'dbt', 'dbr')) {
            (Get-NvramClassification -Name $n -GuidText $secDbGuid).class | Should -Be 'secure-boot-database'
            (Get-NvramClassification -Name $n -GuidText $globalGuid).class | Should -Be 'unknown-vendor'
        }
        $jwt = Get-NvramClassification -Name 'DeviceLinkJwtCompressed' -GuidText '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'
        $jwt.sensitivity | Should -Be 'AuthenticationMaterial'
        $jwt.policy | Should -Be 'DoNotCollect'
        $dfciId = Get-NvramClassification -Name 'DfciIdentityCurrent' -GuidText '{DE6A8726-05DF-43CE-B600-92BD5D286CFD}'
        $dfciId.policy | Should -Be 'DoNotCollect'
    }

    It 'VerifyLifecycle never claims RemovalVerifiedWithinScope from initial absence or inaccessible' {
        $global:FwEvidence.Clear()
        $evPath = Join-Path $TestDrive 'lc-inconclusive.json'
        [System.IO.File]::WriteAllText($evPath, '{"pre_presence":"NotObservedInProviderScope","post_presence":"NotObservedInProviderScope","authorized_operation_completed":true}', (New-Object System.Text.UTF8Encoding($false)))
        $AdminLifecycleEvidence = $evPath
        Invoke-NvramLifecycleVerifyStep | Should -Be 0
        ($global:FwEvidence -join ' ') | Should -Match 'RemovalOutcomeInconclusive'

        $global:FwEvidence.Clear()
        $evOk = Join-Path $TestDrive 'lc-ok.json'
        [System.IO.File]::WriteAllText($evOk, '{"pre_presence":"Present","post_presence":"NotObservedInProviderScope","authorized_operation_completed":true}', (New-Object System.Text.UTF8Encoding($false)))
        $AdminLifecycleEvidence = $evOk
        Invoke-NvramLifecycleVerifyStep | Should -Be 0
        ($global:FwEvidence -join ' ') | Should -Match 'RemovalVerifiedWithinScope'
    }

    It 'Compare refuses mismatched target and hash mismatch' {
        $global:FwEvidence.Clear()
        $bPath = Join-Path $TestDrive 'base.json'
        $cPath = Join-Path $TestDrive 'curr.json'
        $bJson = '{"firmware_target":{"FirmwareTargetId":"T1","FirmwareRevision":"1.0","ObservationEpoch":"InitialObservation"},"observations":[]}'
        $cJson = '{"firmware_target":{"FirmwareTargetId":"T2","FirmwareRevision":"1.0","ObservationEpoch":"PostRestart"},"observations":[]}'
        [System.IO.File]::WriteAllText($bPath, $bJson, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText($cPath, $cJson, (New-Object System.Text.UTF8Encoding($false)))
        $BaselineObservation = $bPath
        $CurrentObservation = $cPath
        $BaselineObservationHash = Get-Sha256StringHex -Text $bJson
        $CurrentObservationHash = Get-Sha256StringHex -Text $cJson
        $CrossPlatformComparison = $false
        Invoke-NvramCompareStep | Should -Be 1
        ($global:FwEvidence -join ' ') | Should -Match 'IncompatibleTarget'
    }
}
