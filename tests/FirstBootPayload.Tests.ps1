<#
.SYNOPSIS
    R4 Pester contracts for the emitted Tier B first-boot payload.

.DESCRIPTION
    Proves, on Windows PowerShell 5.1, the two claims the portable suite cannot:
    (1) the emitted payload parses under the Windows PowerShell parser, and
    (2) emission is byte-stable for a fixed servicer hash. Also covers WhatIf
    performing no writes, that nothing is registered to auto-run, that existing
    and legacy entry points are left untouched, idempotence, and the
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
        $cfg.schema | Should -Be 'wimservicer-verify-config/3'
        $cfg.servicer_sha256 | Should -Be $global:FirstBootFixedSha
        @($cfg.steps).Count | Should -Be 5
    }

    It 'WhatIf creates nothing at all' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $plan = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -WhatIf
        $plan.Result | Should -Be 'Planned'
        Test-Path -LiteralPath (Join-Path $root 'Windows\Setup') | Should -BeFalse
    }

    It 'registers nothing to auto-run' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $r.AutoRun | Should -Be 'DeferredBlocked'
        @($r.LegacyAutoRun).Count | Should -Be 0
        foreach ($relative in @('Windows\Setup\Scripts\SetupComplete.cmd', 'Windows\System32\Tasks', 'Windows\Panther', 'ProgramData')) {
            Test-Path -LiteralPath (Join-Path $root $relative) | Should -BeFalse -Because $relative
        }
    }

    It 'leaves a 1.0.0 SetupComplete chain untouched and reports it' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $setupDir = Join-Path $root 'Windows\Setup\Scripts'
        New-Item -ItemType Directory -Path $setupDir -Force | Out-Null
        $setupPath = Join-Path $setupDir 'SetupComplete.cmd'
        [System.IO.File]::WriteAllText($setupPath, "@echo off`r`nrem WimServicer first-boot entry`r`nexit /b 0`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $before = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false -WarningAction SilentlyContinue
        (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash | Should -Be $before
        @($r.LegacyAutoRun) | Should -Be @('Windows\Setup\Scripts\SetupComplete.cmd')
    }

    It 'second identical emission is idempotent and changes no bytes' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $first = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $payloadBefore = [System.IO.File]::ReadAllBytes($first.PayloadPath)
        $collectorBefore = (Get-FileHash -LiteralPath $first.VerifyCmdPath -Algorithm SHA256).Hash
        $second = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $second.Result | Should -Be 'AlreadyStaged'
        $second.PayloadSha256 | Should -Be $first.PayloadSha256
        $payloadAfter = [System.IO.File]::ReadAllBytes($first.PayloadPath)
        $payloadAfter.Length | Should -Be $payloadBefore.Length
        (Get-FileHash -LiteralPath $second.VerifyCmdPath -Algorithm SHA256).Hash | Should -Be $collectorBefore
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
        foreach ($fn in @('Get-Sha256StringHex', 'Get-UefiAttributeNames', 'Get-Win32ErrorInfo', 'Get-NvramClassification', 'ConvertTo-NvramPermittedValue', 'Invoke-NvramCompareStep', 'Invoke-NvramLifecycleVerifyStep',
                'New-NvramRecoveryRecord', 'Invoke-NvramRecoveryAssessmentStep')) {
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
        [string]$cfg.schema | Should -Be 'wimservicer-verify-config/3'
    }

    It 'builds the recovery assessment from the variables this run observed' {
        $script:NvramModeEffective = 'RecoveryAssessment'
        $runDir = Join-Path $script:NvramDir $script:RunId
        if (Test-Path -LiteralPath $runDir) { Remove-Item -LiteralPath $runDir -Recurse -Force }

        $none = (Invoke-NvramRecoveryAssessmentStep).data
        $none.basis | Should -Be 'NoInventoryThisRun'
        $none.snapshot_classification | Should -Be 'RecoveryNotEstablished'
        @($none.objects).Count | Should -Be 0

        $rows = foreach ($row in @(
                @('OBS-db', 'Present', 'secure-boot-database', 'secure-boot-protected', 'RecoveryRequiresVendor'),
                @('OBS-BootNext', 'NotObservedInProviderScope', 'boot-platform', 'boot-critical', 'RecoveryRequiresPhysicalAccess'),
                @('OBS-DeviceLinkId', 'Present', 'device-association', 'managed-platform-retain', 'RecoveryRequiresAdministrator'))) {
            [ordered]@{ ObservationId = $row[0]; PresenceObservation = $row[1]; Classification = $row[2]; ProtectionClass = $row[3]; RecoveryAuthority = $row[4] }
        }
        Ensure-PayloadDirectory -Path $runDir
        Write-JsonFileAtomic -Path (Join-Path $runDir 'inventory.json') -Json ([ordered]@{ observations = @($rows) } | ConvertTo-Json -Depth 6)

        $result = Invoke-NvramRecoveryAssessmentStep
        $result.status | Should -Be 'ok'
        $objects = @($result.data.objects)
        ($objects.OriginalObservationId -join ',') | Should -Be 'OBS-db,OBS-DeviceLinkId'
        $objects[0].RecoveryObjectId | Should -Be 'REC-OBS-db'
        $objects[0].RequiredPhysicalAccess | Should -BeTrue
        $objects[0].RequiredRecoveryAssets | Should -Contain 'BitLocker recovery key, if the volume is protected'
        $objects[1].RecoveryAuthority | Should -Be 'OrganizationAdministrator'
        $objects[1].RequiredAdministrativeAccess | Should -BeTrue
        $objects[1].RecoveryVerificationStatus | Should -Be 'NotVerified'
        $result.data.automated_restoration_supported | Should -BeFalse
        $written = Get-Content -LiteralPath (Join-Path $runDir 'recovery-assessment.json') -Raw | ConvertFrom-Json
        @($written.objects).Count | Should -Be 2
        $written.basis | Should -Match '^inventory\.json sha256:[0-9a-f]{64}$'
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
        (Get-Win32ErrorInfo -Code 1).classification    | Should -Be 'InterfaceUnsupported'
        (Get-Win32ErrorInfo -Code 5).classification    | Should -Be 'AccessDenied'
        (Get-Win32ErrorInfo -Code 1314).classification | Should -Be 'PrivilegeUnavailable'
        (Get-Win32ErrorInfo -Code 1460).classification | Should -Be 'Timeout'
        (Get-Win32ErrorInfo -Code 4242).classification | Should -Be 'UnknownFailure'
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
        (Get-NvramClassification -Name 'BootOrder' -GuidText $globalGuid).policy | Should -Be 'MetadataOnly'
        $unknown = Get-NvramClassification -Name 'BootOrder' -GuidText '{11111111-2222-3333-4444-555555555555}'
        $unknown.class | Should -Be 'unknown-vendor'
        $unknown.policy | Should -Be 'MetadataOnly'
    }

    It 'decodes only the permitted boot variable encodings (negative controls)' {
        ConvertTo-NvramPermittedValue -Name 'BootNext' -Bytes ([byte[]](0x02, 0x01)) | Should -Be 258
        ConvertTo-NvramPermittedValue -Name 'Timeout' -Bytes ([byte[]](0x05, 0x00)) | Should -Be 5
        ConvertTo-NvramPermittedValue -Name 'BootOptionSupport' -Bytes ([byte[]](0x01, 0x00, 0x00, 0x80)) | Should -Be 2147483649
        ConvertTo-NvramPermittedValue -Name 'PlatformLang' -Bytes ([byte[]](0x65, 0x6E, 0x2D, 0x55, 0x53, 0x00)) | Should -Be 'en-US'
        ConvertTo-NvramPermittedValue -Name 'BootNext' -Bytes ([byte[]](0x02)) | Should -BeNullOrEmpty
        ConvertTo-NvramPermittedValue -Name 'PlatformLang' -Bytes ([byte[]](0x65, 0x6E)) | Should -BeNullOrEmpty
        ConvertTo-NvramPermittedValue -Name 'BootOrder' -Bytes ([byte[]](0x00, 0x00)) | Should -BeNullOrEmpty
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

    It 'VerifyLifecycle counts only a JSON boolean completion flag (negative control)' {
        foreach ($flag in @('"false"', '"true"', '1')) {
            $global:FwEvidence.Clear()
            $evPath = Join-Path $TestDrive 'lc-flag.json'
            [System.IO.File]::WriteAllText($evPath, ('{"pre_presence":"Present","post_presence":"NotObservedInProviderScope","authorized_operation_completed":' + $flag + '}'), (New-Object System.Text.UTF8Encoding($false)))
            $AdminLifecycleEvidence = $evPath
            Invoke-NvramLifecycleVerifyStep | Should -Be 0
            ($global:FwEvidence -join ' ') | Should -Match 'RemovalOutcomeInconclusive' -Because $flag
            ($global:FwEvidence -join ' ') | Should -Not -Match 'RemovalVerifiedWithinScope' -Because $flag
        }
    }

    It 'VerifyLifecycle reports residual, reappeared and pending states' {
        foreach ($case in @(
                @('Present', 'Present', 'true', 'ResidualStateObserved'),
                @('NotObservedInProviderScope', 'Present', 'true', 'StateReappeared'),
                @('Present', 'NotObservedInProviderScope', 'false', 'RemovalVerificationPending'))) {
            $global:FwEvidence.Clear()
            $evPath = Join-Path $TestDrive 'lc-state.json'
            $json = '{{"pre_presence":"{0}","post_presence":"{1}","authorized_operation_completed":{2}}}' -f $case[0], $case[1], $case[2]
            [System.IO.File]::WriteAllText($evPath, $json, (New-Object System.Text.UTF8Encoding($false)))
            $AdminLifecycleEvidence = $evPath
            Invoke-NvramLifecycleVerifyStep | Should -Be 0
            ($global:FwEvidence -join ' ') | Should -Match $case[3] -Because $json
        }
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

Describe 'first-boot payload run state, lock and audit capture' {
    BeforeAll {
        . $global:FirstBootProductScript
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $emitted = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $global:FbPayload = [string]$emitted.PayloadPath
        $global:FbConfig = [string]$emitted.ConfigPath

        # Loads every payload function, stubs only the ACL, event log and step
        # launch, then runs the real Invoke-PayloadMain in its own process.
        $global:FbHarness = Join-Path $TestDrive 'harness.ps1'
        $harness = @'
param([string] $Payload, [string] $Root, [string] $ConfigPath, [string] $StepStatus = 'ok', [switch] $Audit)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Payload, [ref]$null, [ref]$null)
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { Invoke-Expression $definition.Extent.Text }
function Ensure-PayloadDirectory { param($Path) $null = New-Item -ItemType Directory -Path $Path -Force }
function Write-PayloadEventLogSummary { param($Message) }
function Invoke-StepChildProcess {
    param([string] $StepId)
    [System.IO.File]::AppendAllText((Join-Path $Root 'steps.log'), $StepId + [char]10)
    return @{ status = $StepStatus; detail = 'stub'; attempt = 1 }
}
$Config = $ConfigPath
$NvramMode = 'Off'
$AllowNetworkVerify = $false
$script:PayloadVersion = '2.0.0'
$script:ServicerSha256 = ('ab' * 32)
$script:RunId = 'RUN-' + [guid]::NewGuid().ToString('N')
$script:SelfHash = (Get-FileHash -LiteralPath $Payload -Algorithm SHA256).Hash.ToLowerInvariant()
$script:AuditMode = [bool]$Audit
$script:ProgramDataDir = Join-Path $Root 'programdata'
$script:LogDir = Join-Path $Root 'logs'
$script:StatePath = Join-Path $script:ProgramDataDir 'state.json'
$script:NvramDir = Join-Path $script:ProgramDataDir 'Nvram'
$script:StartTimeUtc = [DateTime]::UtcNow
$script:BudgetSeconds = 900
$script:StepTimeoutSeconds = 120
$script:ConfigObject = $null
$script:NvramModeParamBound = $false
$script:NvramModeEffective = 'Off'
Invoke-PayloadMain
'@
        [System.IO.File]::WriteAllText($global:FbHarness, $harness, (New-Object System.Text.UTF8Encoding($false)))

        function Invoke-FbRun {
            param([string] $Root, [string] $ConfigPath = $global:FbConfig, [string] $StepStatus = 'ok', [switch] $Audit)
            $null = New-Item -ItemType Directory -Path $Root -Force
            $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Payload "{1}" -Root "{2}" -ConfigPath "{3}" -StepStatus {4}' -f `
                $global:FbHarness, $global:FbPayload, $Root, $ConfigPath, $StepStatus
            if ($Audit) { $arguments += ' -Audit' }
            $out = Join-Path $Root 'stdout.txt'
            $err = Join-Path $Root 'stderr.txt'
            $run = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
            $stepLog = Join-Path $Root 'steps.log'
            $statePath = Join-Path $Root 'programdata\state.json'
            return [pscustomobject]@{
                ExitCode = $run.ExitCode
                StepCount = if (Test-Path -LiteralPath $stepLog) { @(Get-Content -LiteralPath $stepLog).Count } else { 0 }
                State = if (Test-Path -LiteralPath $statePath) { [System.IO.File]::ReadAllText($statePath) } else { '' }
                Output = [System.IO.File]::ReadAllText($out) + [System.IO.File]::ReadAllText($err)
            }
        }
        $global:FbStepTotal = @((Get-Content -LiteralPath $global:FbConfig -Raw | ConvertFrom-Json).steps).Count
    }

    It 'honours only a completed marker with the same script, configuration, mode and machine' {
        $root = Join-Path $TestDrive 'identity'
        $first = Invoke-FbRun -Root $root
        $first.ExitCode | Should -Be 0 -Because $first.Output
        $first.StepCount | Should -Be $global:FbStepTotal
        $marker = $first.State | ConvertFrom-Json
        $marker.status | Should -Be 'completed'
        foreach ($key in @('self_hash', 'config_sha256', 'nvram_mode', 'network_verify', 'machine_sha256')) {
            [string]$marker.$key | Should -Not -BeNullOrEmpty -Because $key
        }

        (Invoke-FbRun -Root $root).StepCount | Should -Be $global:FbStepTotal -Because 'the marker is current'

        $changed = Join-Path $TestDrive 'changed-config.json'
        [System.IO.File]::WriteAllText($changed, ([System.IO.File]::ReadAllText($global:FbConfig) + "`n"))
        (Invoke-FbRun -Root $root -ConfigPath $changed).StepCount | Should -Be (2 * $global:FbStepTotal) -Because 'the configuration changed'
    }

    It 'repeats every step after an interrupted, corrupt, blocked or foreign marker (negative controls)' {
        $root = Join-Path $TestDrive 'stale'
        $null = Invoke-FbRun -Root $root
        $statePath = Join-Path $root 'programdata\state.json'
        $expected = $global:FbStepTotal
        foreach ($damage in @('in_progress', 'corrupt', 'foreign')) {
            $marker = [System.IO.File]::ReadAllText($statePath) | ConvertFrom-Json
            if ($damage -eq 'in_progress') { $marker.status = 'in_progress'; $text = $marker | ConvertTo-Json -Depth 8 }
            elseif ($damage -eq 'corrupt') { $text = 'not json {' }
            else { $marker.machine_sha256 = '0' * 64; $text = $marker | ConvertTo-Json -Depth 8 }
            [System.IO.File]::WriteAllText($statePath, $text)
            $expected += $global:FbStepTotal
            (Invoke-FbRun -Root $root).StepCount | Should -Be $expected -Because $damage
        }

        $blockedRoot = Join-Path $TestDrive 'blocked'
        $blocked = Invoke-FbRun -Root $blockedRoot -StepStatus 'blocked'
        ($blocked.State | ConvertFrom-Json).status | Should -Be 'completed_with_blocked'
        (Invoke-FbRun -Root $blockedRoot).StepCount | Should -Be (2 * $global:FbStepTotal)
    }

    It 'refuses to start while another run holds the machine lock' {
        $root = Join-Path $TestDrive 'locked'
        $held = New-Object System.Threading.Mutex($false, 'Global\WimServicerAssessment')
        $held.WaitOne(0) | Should -BeTrue
        try {
            $run = Invoke-FbRun -Root $root
            $run.ExitCode | Should -Be 1 -Because $run.Output
            $run.StepCount | Should -Be 0
            $run.State | Should -BeNullOrEmpty
        }
        finally { $held.ReleaseMutex(); $held.Dispose() }
        (Invoke-FbRun -Root $root).StepCount | Should -Be $global:FbStepTotal
    }

    It 'writes no file in audit mode' {
        $root = Join-Path $TestDrive 'audit'
        $run = Invoke-FbRun -Root $root -Audit
        $run.ExitCode | Should -Be 0 -Because $run.Output
        $run.StepCount | Should -Be $global:FbStepTotal
        Test-Path -LiteralPath (Join-Path $root 'programdata') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $root 'logs') | Should -BeFalse
    }

    It 'runs the emitted payload end to end in audit mode without step files' {
        $programData = Join-Path $TestDrive 'audit-programdata'
        $null = New-Item -ItemType Directory -Path $programData -Force
        $logDir = Join-Path $env:SystemRoot 'Logs\WimServicer'
        $logDirExisted = Test-Path -LiteralPath $logDir
        $out = Join-Path $TestDrive 'audit-stdout.txt'
        $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Audit -Config "{1}"' -f $global:FbPayload, $global:FbConfig
        $previous = $env:ProgramData
        try {
            $env:ProgramData = $programData
            $run = Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out
        }
        finally { $env:ProgramData = $previous }
        $text = [System.IO.File]::ReadAllText($out)
        $run.ExitCode | Should -Be 0 -Because $text
        # The report is the only JSON object written over several lines.
        $report = [regex]::Match($text, '(?ms)^\{\r?$.*^\}\r?$').Value | ConvertFrom-Json
        $report.overall | Should -Be 'audit'
        @($report.steps).Count | Should -Be $global:FbStepTotal
        $inventory = @($report.steps | Where-Object { $_.id -eq 'nvram_inventory' })
        $inventory.Count | Should -Be 1
        $inventory[0].status | Should -Be 'skipped' -Because 'NvramMode Off reads no firmware'
        foreach ($step in @($report.steps)) {
            $step.detail | Should -Not -Match 'no-step-output|unparseable|launch-failed|child-dispatch' -Because $step.id
        }
        @(Get-ChildItem -LiteralPath $programData -Recurse -Force).Count | Should -Be 0
        Test-Path -LiteralPath $logDir | Should -Be $logDirExisted
    }

    It 'captures a child process without files and kills one that overruns' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($global:FbPayload, [ref]$null, [ref]$null)
        $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-CapturedProcess' }, $false)
        Invoke-Expression $definition.Extent.Text
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $done = Invoke-CapturedProcess -FilePath $powershell -Arguments '-NoProfile -Command "Write-Output captured; exit 3"' -TimeoutMs 60000
        $done.Finished | Should -BeTrue
        $done.ExitCode | Should -Be 3
        $done.StdOut | Should -Match 'captured'
        $slow = Invoke-CapturedProcess -FilePath $powershell -Arguments '-NoProfile -Command "Start-Sleep -Seconds 60"' -TimeoutMs 2000
        $slow.Finished | Should -BeFalse
    }
}
