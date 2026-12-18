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

$global:FirstBootProductScript = Join-Path $global:FirstBootTestRepoRoot 'WIM-Servicer-0.7.0.ps1'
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
        $cfg.schema | Should -Be 'wimservicer-firstboot-config/1'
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
Describe 'NVRAM NT enumeration parsing and step wiring' {
    BeforeAll {
        # Same run-scope dot-source as the emission Describe: Pester 5 Describes
        # do not share functions loaded by another Describe's BeforeAll.
        . $global:FirstBootProductScript
        # Extract only the pure record parser from the payload here-string and load it;
        # no firmware API is called by these tests, only synthetic buffers are parsed.
        $src = [System.IO.File]::ReadAllText($global:FirstBootProductScript)
        $m = [regex]::Match($src, '(?s)function ConvertFrom-NtEnumBuffer \{.*?\r?\n\}')
        if (-not $m.Success) { throw 'ConvertFrom-NtEnumBuffer not found in product script' }
        Invoke-Expression $m.Value
    }

    It 'parses VARIABLE_NAME_AND_VALUE records: name, guid, attributes and value' {
        $name1 = [System.Text.Encoding]::Unicode.GetBytes('BootOrder' + [char]0)
        $vo1 = [uint32](32 + $name1.Length)
        $val1 = [byte[]]@(1, 2, 3, 4)
        $rec1 = New-Object byte[] ([int]($vo1 + $val1.Length))
        [BitConverter]::GetBytes([uint32]$rec1.Length).CopyTo($rec1, 0)
        [BitConverter]::GetBytes($vo1).CopyTo($rec1, 4)
        [BitConverter]::GetBytes([uint32]$val1.Length).CopyTo($rec1, 8)
        [BitConverter]::GetBytes([uint32]7).CopyTo($rec1, 12)
        ([guid]'8BE4DF61-93CA-11D2-AA0D-00E098032B8C').ToByteArray().CopyTo($rec1, 16)
        $name1.CopyTo($rec1, 32)
        $val1.CopyTo($rec1, [int]$vo1)

        $name2 = [System.Text.Encoding]::Unicode.GetBytes('DeviceLinkId' + [char]0)
        $vo2 = [uint32](32 + $name2.Length)
        $rec2 = New-Object byte[] ([int]$vo2)
        [BitConverter]::GetBytes([uint32]0).CopyTo($rec2, 0)
        [BitConverter]::GetBytes($vo2).CopyTo($rec2, 4)
        [BitConverter]::GetBytes([uint32]0).CopyTo($rec2, 8)
        [BitConverter]::GetBytes([uint32]7).CopyTo($rec2, 12)
        ([guid]'B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7').ToByteArray().CopyTo($rec2, 16)
        $name2.CopyTo($rec2, 32)

        $buf = New-Object byte[] ($rec1.Length + $rec2.Length)
        $rec1.CopyTo($buf, 0)
        $rec2.CopyTo($buf, $rec1.Length)
        $parsed = ConvertFrom-NtEnumBuffer -Buffer $buf -Length ([uint32]$buf.Length)
        @($parsed).Count | Should -Be 2
        @($parsed)[0].name | Should -Be 'BootOrder'
        @($parsed)[0].guid | Should -Be '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
        @($parsed)[0].attributes | Should -Be 7
        @(@($parsed)[0].value).Count | Should -Be 4
        @(@($parsed)[0].value)[3] | Should -Be 4
        @($parsed)[0].source | Should -Be 'nt-enumerate'
        @($parsed)[1].name | Should -Be 'DeviceLinkId'
        @($parsed)[1].guid | Should -Be '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'
        @(@($parsed)[1].value).Count | Should -Be 0
    }

    It 'throws when a record value runs past the buffer instead of trusting a bad parse' {
        $bad = New-Object byte[] 40
        [BitConverter]::GetBytes([uint32]0).CopyTo($bad, 0)
        [BitConverter]::GetBytes([uint32]32).CopyTo($bad, 4)
        [BitConverter]::GetBytes([uint32]64).CopyTo($bad, 8)
        [BitConverter]::GetBytes([uint32]7).CopyTo($bad, 12)
        ([guid]'8BE4DF61-93CA-11D2-AA0D-00E098032B8C').ToByteArray().CopyTo($bad, 16)
        { ConvertFrom-NtEnumBuffer -Buffer $bad -Length ([uint32]$bad.Length) } | Should -Throw
    }

    It 'throws when a record value offset points inside the header' {
        $bad = New-Object byte[] 64
        [BitConverter]::GetBytes([uint32]16).CopyTo($bad, 4)
        { ConvertFrom-NtEnumBuffer -Buffer $bad -Length ([uint32]$bad.Length) } | Should -Throw
    }

    It 'emitted config wires dump before cleanup before bcdedit with EnrollmentOnly default' {
        $root = New-FirstBootFakeImageRoot -Parent $TestDrive
        $r = New-WimServicerFirstBootPayload -ImageRoot $root -ServicerSha256 $global:FirstBootFixedSha -RunId $global:FirstBootFixedRunId -Confirm:$false
        $cfg = Get-Content -LiteralPath $r.ConfigPath -Raw | ConvertFrom-Json
        $ids = @($cfg.steps | ForEach-Object { [string]$_.id })
        ($ids -join ',') | Should -Be 'nvram_dump,nvram_cleanup,bcdedit_enum,verify_policy,network_verify'
        [string]$cfg.nvram_mode | Should -Be 'EnrollmentOnly'
    }
}

Describe 'payload NVRAM classification/decision tables + restore refusals (P4-14, P4-15)' {
    BeforeAll {
        $src = Get-Content -LiteralPath $global:FirstBootProductScript -Raw
        # Extract only the pure payload functions needed here (same pattern as the
        # ConvertFrom-NtEnumBuffer extraction above); restore-mode dependencies that
        # would touch firmware or disk are stubbed below.
        foreach ($fn in @('Get-Sha256StringHex', 'Get-NvramClassification', 'Get-NvramDeletionDecision', 'Invoke-NvramRestoreMode')) {
            $m = [regex]::Match($src, ('(?s)function ' + $fn + ' \{.*?\r?\n\}'))
            if (-not $m.Success) { throw ("payload function not found for extraction: {0}" -f $fn) }
            Invoke-Expression $m.Value
        }
        function Initialize-NvramApi { $true }
        function Enable-NvramPrivilege { $true }
        function Disable-NvramPrivilege { }
        function Get-Win32ErrorName { param($Code) 'STUB' }
        function Ensure-PayloadDirectory { param($Path) }
        function Write-JsonFileAtomic { param($Path, $Json) }
        $global:RestoreEvidence = New-Object System.Collections.Generic.List[string]
        function Write-PayloadEvidence {
            param([string] $Level, [string] $Message, [object] $Data = $null)
            $global:RestoreEvidence.Add(('{0}:{1}' -f $Level, $Message))
        }
        $script:RunId = 'RUN-SMOKE'
        $script:PayloadVersion = '0.3.0'
        $script:SelfHash = 'smoke'
        $script:AuditMode = $false
        $script:LogDir = 'C:\Windows\Logs\WimServicer'
        $script:ProgramDataDir = 'C:\ProgramData\WimServicer'

        function New-SmokeDump {
            param([string] $Dir, [string] $Sha, [string] $Classification, [string] $Name)
            $binName = ($Name + '.bin')
            $binPath = Join-Path $Dir $binName
            [System.IO.File]::WriteAllBytes($binPath, [byte[]](1, 2, 3, 4))
            $binSha = (Get-FileHash -LiteralPath $binPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $dump = [ordered]@{
                variables = @(
                    [ordered]@{
                        name = $Name; guid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
                        attributes = 7; size = 4; sha256 = $binSha
                        classification = $Classification; bin_file = $binName
                    }
                )
            }
            $dumpPath = Join-Path $Dir 'dump.json'
            $json = ($dump | ConvertTo-Json -Depth 6)
            [System.IO.File]::WriteAllBytes($dumpPath, [System.Text.Encoding]::UTF8.GetBytes($json))
            $dumpSha = (Get-FileHash -LiteralPath $dumpPath -Algorithm SHA256).Hash.ToLowerInvariant()
            return @{ Dump = $dumpPath; Hash = $(if ($Sha -eq 'MATCH') { $dumpSha } else { $Sha }) }
        }
    }

    It 'table-driven classification: boot-critical, secure-boot, enrollment-candidate, unknown' {
        $globalGuid = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
        $cases = @(
            @{ Name = 'BootOrder';  Guid = $globalGuid;  Expect = 'boot-critical' },
            @{ Name = 'Boot0001';   Guid = $globalGuid;  Expect = 'boot-critical' },
            @{ Name = 'PK';         Guid = $globalGuid;  Expect = 'secure-boot' },
            @{ Name = 'DeviceLinkId'; Guid = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'; Expect = 'enrollment-candidate' },
            @{ Name = 'Whatever';   Guid = $globalGuid;  Expect = 'unknown' }
        )
        foreach ($case in $cases) {
            Get-NvramClassification -Name $case.Name -GuidText $case.Guid |
                Should -Be $case.Expect -Because ("{0} @ {1}" -f $case.Name, $case.Guid)
        }
    }

    It 'table-driven deletion decision: Off/EnrollmentOnly never, Aggressive only for the two classes' {
        $cases = @(
            @{ Class = 'enrollment-candidate'; Mode = 'Off';            Expect = $false },
            @{ Class = 'enrollment-candidate'; Mode = 'EnrollmentOnly'; Expect = $true },
            @{ Class = 'enrollment-candidate'; Mode = 'Aggressive';     Expect = $true },
            @{ Class = 'secure-boot';          Mode = 'Off';            Expect = $false },
            @{ Class = 'secure-boot';          Mode = 'EnrollmentOnly'; Expect = $false },
            @{ Class = 'secure-boot';          Mode = 'Aggressive';     Expect = $true },
            @{ Class = 'boot-critical';        Mode = 'Aggressive';     Expect = $false },
            @{ Class = 'unknown';              Mode = 'Aggressive';     Expect = $false }
        )
        foreach ($case in $cases) {
            Get-NvramDeletionDecision -Classification $case.Class -Mode $case.Mode |
                Should -Be $case.Expect -Because ("{0}/{1}" -f $case.Class, $case.Mode)
        }
    }

    It 'restore refuses without an operator-supplied dump hash (P2-8)' {
        $global:RestoreEvidence.Clear()
        $d = New-SmokeDump -Dir $TestDrive -Sha 'MATCH' -Classification 'enrollment-candidate' -Name 'SmokeVar'
        $RestoreNvram = $d.Dump
        $RestoreNvramHash = ''
        $script:AuditMode = $false
        Invoke-NvramRestoreMode | Should -Be 1
        ($global:RestoreEvidence -join ' ') | Should -Match 'RestoreNvramHash is required'
    }

    It 'restore refuses a dump whose hash does not match the operator value (P2-8)' {
        $global:RestoreEvidence.Clear()
        $d = New-SmokeDump -Dir $TestDrive -Sha ('ab' * 32) -Classification 'enrollment-candidate' -Name 'SmokeVar2'
        $RestoreNvram = $d.Dump
        $RestoreNvramHash = 'cd' * 32
        $script:AuditMode = $false
        Invoke-NvramRestoreMode | Should -Be 1
        ($global:RestoreEvidence -join ' ') | Should -Match 'does not match -RestoreNvramHash'
    }

    It 'restore refuses boot-critical variables even with a valid hash (P2-8)' {
        $global:RestoreEvidence.Clear()
        $d = New-SmokeDump -Dir $TestDrive -Sha 'MATCH' -Classification 'boot-critical' -Name 'BootOrder'
        $RestoreNvram = $d.Dump
        $RestoreNvramHash = $d.Hash
        $script:AuditMode = $false
        Invoke-NvramRestoreMode | Should -Be 1
        ($global:RestoreEvidence -join ' ') | Should -Match 'restore refused \(boot-critical variable\)'
    }

    It 'restore refuses a bin whose bytes do not match the recorded value hash (P1-5)' {
        $global:RestoreEvidence.Clear()
        $d = New-SmokeDump -Dir $TestDrive -Sha 'MATCH' -Classification 'enrollment-candidate' -Name 'SmokeVar3'
        # Corrupt the bin AFTER the dump recorded its hash.
        $binPath = Join-Path $TestDrive 'SmokeVar3.bin'
        [System.IO.File]::WriteAllBytes($binPath, [byte[]](9, 9, 9, 9))
        $RestoreNvram = $d.Dump
        $RestoreNvramHash = $d.Hash
        $script:AuditMode = $false
        Invoke-NvramRestoreMode | Should -Be 1
        ($global:RestoreEvidence -join ' ') | Should -Match 'bin sha256 mismatch'
    }

    It 'audit mode runs without an operator hash and never writes (negative control)' {
        $global:RestoreEvidence.Clear()
        $d = New-SmokeDump -Dir $TestDrive -Sha 'MATCH' -Classification 'enrollment-candidate' -Name 'SmokeVar4'
        $RestoreNvram = $d.Dump
        $RestoreNvramHash = ''
        $script:AuditMode = $true
        try {
            Invoke-NvramRestoreMode | Should -Be 0
            ($global:RestoreEvidence -join ' ') | Should -Match 'restore audit'
        }
        finally { $script:AuditMode = $false }
    }
}
